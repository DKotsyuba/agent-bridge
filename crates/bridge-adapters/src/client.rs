//! Clients of the adapter channel: the hook command and the cross-process
//! root-caller attestor.
//!
//! Both verify the channel before trusting it: the socket's directory must
//! be private to this user and the listening peer must run as this user.
//! The hook side never blocks its harness for long and never fails it:
//! the command can display a warning and the harness continues. Bridge keeps the
//! event (an unconfirmed reply is a retained unknown outcome, never a
//! re-offer).
//!
//! With opt-in Pull ([`ChannelClient::run_hook_with_pull`]) the hook offers
//! its generation, checks any plan the daemon answers against its own event,
//! runs the planned producers with [`pull`] and reports the results on the same
//! connection before the ordinary reply. Without the offer nothing changes.
//!
//! OpenCode has no hook process contract of its own: Bridge's plugin starts the
//! command and applies its reply inside the session. Printing there proves
//! nothing, so [`ChannelClient::run_opencode_hook`] confirms a context reply
//! only after the plugin answers [`APPLIED`].

pub mod pull;

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use bridge_core::Harness;
use serde::Serialize;

use crate::os;
use crate::registry::{
    CallerAttestor, CorrelationError, PresentedMeta, SealedProof, VerifiedCaller,
};
use crate::server::pull::{
    HookReply, PULL_OFFER_V1, PullHookRequest, PullOffer, decode_hook_reply,
};
use crate::server::{ChannelRequest, ChannelResponse, is_busy, sha256_hex};

/// Connection to the daemon after the first exchange: the reply, the stream for
/// writing and the buffered reader for later lines.
type Exchanged<T> = (T, UnixStream, BufReader<UnixStream>);

/// Ordinary native hook input limit, in bytes.
pub const MAX_HOOK_INPUT_BYTES: usize = 64 * 1024;

/// Local input limit for an opted-in primary Run receipt event, in bytes.
const MAX_RUN_HOOK_INPUT_BYTES: usize = 1024 * 1024;

/// Local input limit for a Codex `PreToolUse` carrying `tool_input` or
/// `PostToolUse` carrying `tool_response`, with or without Pull; neither value
/// ever reaches the channel.
const MAX_CODEX_TOOL_BYTES: usize = 4 * 1024 * 1024;

/// Read ceiling before the event is known. The client checks eligibility for
/// the larger budget after decoding and before contacting the daemon.
pub fn hook_input_read_limit(harness: Harness, generation: Option<u64>) -> usize {
    if harness == Harness::CODEX {
        MAX_CODEX_TOOL_BYTES
    } else if generation.is_some() && harness == Harness::CLAUDE_CODE {
        MAX_RUN_HOOK_INPUT_BYTES
    } else {
        MAX_HOOK_INPUT_BYTES
    }
}

/// Keeps the opt-in generation only for harnesses that support Pull.
fn pull_generation(harness: Harness, generation: Option<u64>) -> Option<u64> {
    generation.filter(|_| {
        matches!(
            harness,
            Harness::CLAUDE_CODE | Harness::CODEX | Harness::OPENCODE
        )
    })
}

/// The line with which Bridge's OpenCode plugin confirms, on the hook's stdin,
/// that it put the printed context into the session.
pub const APPLIED: &str = "applied\n";

/// Largest response line accepted from the channel.
const MAX_RESPONSE_BYTES: usize = 512 * 1024;

/// A verified connection target.
#[derive(Debug, Clone)]
pub struct ChannelClient {
    /// The channel socket path.
    socket: PathBuf,
    /// Connect/read/write timeout.
    timeout: Duration,
}

/// What one hook run did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookRun {
    /// Admitted; nothing printed.
    Admitted,
    /// A Bridge context reply was printed, flushed and confirmed.
    Injected,
    /// A `PreToolUse` reply carrying a hook token was printed and flushed.
    Tokened,
    /// Nothing printed: the channel refused (class, detail).
    Refused(String, String),
    /// A local failure prevented a complete or confirmed reply.
    Failed(String),
}

impl ChannelClient {
    /// A client for `socket` with a per-operation `timeout`.
    pub fn new(socket: impl Into<PathBuf>, timeout: Duration) -> Self {
        ChannelClient {
            socket: socket.into(),
            timeout,
        }
    }

    /// Connects and verifies the channel: private directory owned by this
    /// user, listener running as this user. Connect uses the operation timeout,
    /// including when the Unix listener's accept queue is full.
    fn connect(&self) -> std::io::Result<UnixStream> {
        let own = os::process_facts(std::process::id())
            .and_then(|facts| facts.uid)
            .ok_or_else(|| std::io::Error::other("own uid unreadable"))?;
        let directory = self
            .socket
            .parent()
            .ok_or_else(|| std::io::Error::other("socket has no directory"))?;
        let metadata = std::fs::symlink_metadata(directory)?;
        if !metadata.is_dir() || metadata.uid() != own || metadata.mode() & 0o077 != 0 {
            return Err(std::io::Error::other("channel directory is not private"));
        }
        let stream = os::connect_unix(&self.socket, std::time::Instant::now() + self.timeout)?;
        let peer = os::peer_identity(&stream)?;
        if peer.uid != own {
            return Err(std::io::Error::other(
                "channel listener runs as another user",
            ));
        }
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;
        Ok(stream)
    }

    /// Sends one request and reads one response.
    ///
    /// A typed busy refusal ([`crate::server::BUSY_CODE`]) means the channel
    /// was at capacity and never read the request, so repeating it unchanged
    /// cannot duplicate anything: it is repeated with a short backoff for as
    /// long as one operation timeout lasts, then reported to the caller as the
    /// refusal it is. This is what lets a `PreToolUse` hook, which the harness
    /// runs once per native call, still deliver its token to the same call
    /// after a burst. Every other failure (a reset, EOF or timeout after the
    /// request was written is uncertain) is returned at once and never retried.
    fn exchange(&self, request: &ChannelRequest) -> std::io::Result<Exchanged<ChannelResponse>> {
        let mut request = request;
        let ((reply, stream, reader), _) = self.exchange_with(
            &mut request,
            |_, _| {},
            |line| serde_json::from_str(line).map(HookReply::Channel),
        )?;
        match reply {
            HookReply::Channel(response) => Ok((response, stream, reader)),
            HookReply::Plan(_) => Err(std::io::Error::other("unexpected pull plan")),
        }
    }

    /// [`Self::exchange`] for any request line, with the first response line
    /// decoded by `decode`; the busy refusal is recognized and repeated the
    /// same way. Before each repeat, `retried` updates `request` with the
    /// milliseconds since the first attempt started, read from the monotonic
    /// clock just before the new connection (saturating), so a daemon timing
    /// that connection from its own accept never counts an interval twice. The
    /// first attempt is sent exactly as given.
    ///
    /// Also returns where the answered attempt's unreported time begins: the
    /// first attempt's start, or the end of the milliseconds its request
    /// reported. Everything after it, connecting and waiting for accept
    /// included, is unknown to the daemon.
    fn exchange_with<R: Serialize>(
        &self,
        request: &mut R,
        retried: fn(&mut R, u64),
        decode: fn(&str) -> serde_json::Result<HookReply>,
    ) -> std::io::Result<(Exchanged<HookReply>, Instant)> {
        let started = Instant::now();
        let mut unreported = started;
        // Spread concurrent clients (one process each) so they do not return together.
        let mut backoff = Duration::from_millis(40 + u64::from(std::process::id() % 40));
        loop {
            let exchange = self.exchange_once(&*request, decode)?;
            let busy = matches!(&exchange.0,
                HookReply::Channel(ChannelResponse::Refused { class, detail })
                if is_busy(class, detail));
            if !busy || started.elapsed() + backoff >= self.timeout {
                return Ok((exchange, unreported));
            }
            std::thread::sleep(backoff);
            backoff = (backoff * 2).min(Duration::from_millis(400));
            let spent = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            retried(request, spent);
            unreported = started
                .checked_add(Duration::from_millis(spent))
                .unwrap_or_else(Instant::now);
        }
    }

    /// One connection, one request, one response decoded by `decode`.
    fn exchange_once(
        &self,
        request: &impl Serialize,
        decode: fn(&str) -> serde_json::Result<HookReply>,
    ) -> std::io::Result<Exchanged<HookReply>> {
        let mut stream = self.connect()?;
        write_line(&mut stream, request)?;
        let mut reader = BufReader::new(stream.try_clone()?);
        let text = read_response(&mut reader)?;
        let response = decode(&text).map_err(std::io::Error::other)?;
        Ok((response, stream, reader))
    }

    /// Offers pull with `generation` for one hook event and, when the daemon
    /// answers with a plan, completes it on the same connection: checks it
    /// ([`pull::plan_jobs`]), runs its producers within the plan deadline
    /// ([`pull::run_pulls_until`]), sends `pull_complete` and reads the reply
    /// that follows. Returns the ordinary reply either way.
    ///
    /// A refused plan runs nothing and sends nothing: the connection is closed,
    /// so the daemon abandons the plan. After a plan only `ok`, `inject` and a
    /// refusal are accepted; a hook token belongs to unplanned events only.
    ///
    /// A retry after a typed busy refusal reports the time already spent
    /// (`spent_ms`), so the daemon plans only what is left of the host's hook
    /// timeout; a daemon without that field serves the retry without pull.
    ///
    /// The daemon times the answered attempt from its own accept, so the time
    /// that attempt spent connecting and queued before accept is missing from
    /// the plan. The runs therefore end by the plan deadline counted from where
    /// the reported time ended, not from the plan's receipt: never past the
    /// daemon's bound, and without charging `spent_ms` twice. This also charges
    /// the daemon's own accept-to-plan time a second time: a few milliseconds
    /// normally, up to the busy grace while connections wait for a slot. A
    /// plan of any length runs while a whole millisecond of it is left, each
    /// request cut to what is left; with nothing left, no producer starts and
    /// every one is reported timed out at once, so the ordinary reply still
    /// follows.
    ///
    /// Only the reduced `payload` ([`registry_payload`]) is sent; the plan is
    /// checked and projected against the hook's own `local` payload. Expanded
    /// local inputs must fit the ordinary 64 KiB budget on the channel,
    /// including the largest possible retry metadata and newline.
    fn offer_pull(
        &self,
        harness: Harness,
        payload: serde_json::Value,
        local: &serde_json::Value,
        generation: u64,
        expanded: bool,
    ) -> std::io::Result<Exchanged<ChannelResponse>> {
        let mut request = PullHookRequest {
            harness,
            payload,
            pull: PullOffer {
                v: PULL_OFFER_V1,
                generation,
                spent_ms: None,
            },
        };
        if expanded {
            request.pull.spent_ms = Some(u64::MAX);
            let size = serde_json::to_vec(&request)
                .map_err(std::io::Error::other)?
                .len();
            if size >= MAX_HOOK_INPUT_BYTES {
                return Err(std::io::Error::other("hook admission frame too large"));
            }
            request.pull.spent_ms = None;
        }
        let ((reply, mut stream, mut reader), unreported) = self.exchange_with(
            &mut request,
            |request, spent| request.pull.spent_ms = Some(spent),
            decode_hook_reply,
        )?;
        let plan = match reply {
            HookReply::Channel(response) => return Ok((response, stream, reader)),
            HookReply::Plan(plan) => plan,
        };
        let mut jobs = pull::plan_jobs(&plan, harness, local).map_err(std::io::Error::other)?;
        let end = unreported
            .checked_add(Duration::from_millis(plan.deadline_ms.into()))
            .unwrap_or(unreported);
        let outcomes = pull::run_pulls_until(&mut jobs, end).map_err(std::io::Error::other)?;
        let complete = ChannelRequest::PullComplete {
            event_key: plan.event_key.clone(),
            results: pull::plan_results(&plan, outcomes),
        };
        write_line(&mut stream, &complete)?;
        let text = read_response(&mut reader)?;
        match serde_json::from_str(&text).map_err(std::io::Error::other)? {
            response @ (ChannelResponse::Ok
            | ChannelResponse::Inject { .. }
            | ChannelResponse::Refused { .. }) => Ok((response, stream, reader)),
            _ => Err(std::io::Error::other("unexpected reply after pull")),
        }
    }

    /// Runs one hook event: forwards only the registry fields of the native
    /// payload (`hook_event_name`, `session_id` and the other fields the
    /// registry reads; prompts, tool input and output, working directory and
    /// other native fields stay local), and when the
    /// channel hands a context reply, writes it to `out`, flushes, and only
    /// then confirms with the digest of exactly what was written. When it hands
    /// a hook token instead, writes the `PreToolUse` reply whose
    /// `updatedInput` is the payload's own `tool_input` plus the token (built
    /// here, so the daemon never receives or echoes tool input).
    ///
    /// A write or flush failure is never confirmed (Bridge records an
    /// unknown outcome). The payload must be a JSON object of at most
    /// [`MAX_HOOK_INPUT_BYTES`], except for a Codex `PreToolUse` carrying
    /// `tool_input` or `PostToolUse` carrying `tool_response`: up to 4 MiB,
    /// strict JSON, with the reduced channel frame still within
    /// [`MAX_HOOK_INPUT_BYTES`]. Such an expanded event never takes a hook
    /// token: a token reply to it prints nothing and reports
    /// [`HookRun::Failed`].
    pub fn run_hook(&self, harness: Harness, input: &[u8], out: &mut dyn Write) -> HookRun {
        self.hook(harness, input, out, None, None)
    }

    /// One OpenCode hook event started by Bridge's own plugin, with a pull
    /// offer when `generation` is set. A context reply is printed and flushed
    /// like any other, but confirmed only when the next line of `applied` is
    /// exactly [`APPLIED`]. Any other line or end of input (a plugin that
    /// ignores replies, a crash, a reply past its deadline) reports
    /// [`HookRun::Failed`] and leaves the outcome unknown.
    pub fn run_opencode_hook(
        &self,
        input: &[u8],
        out: &mut dyn Write,
        applied: &mut dyn BufRead,
        generation: Option<u64>,
    ) -> HookRun {
        self.hook(Harness::OPENCODE, input, out, generation, Some(applied))
    }

    /// [`Self::run_hook`] that also offers opt-in Pull with the hook-set
    /// `generation`. Only built-in harnesses offer it; any other harness
    /// runs exactly as [`Self::run_hook`]. A daemon without pull, or one that
    /// plans nothing for this event, answers as without the offer. When it
    /// answers with a plan, the plan's producers run as this user before the
    /// ordinary reply is handled, after the hook checked the plan against its
    /// own event (`pull::plan_jobs`); a refused or failed plan prints nothing
    /// and reports [`HookRun::Failed`]. A primary Run `PostToolUse` with a
    /// nonblank call ID can carry up to 1 MiB of local input, and a Codex
    /// `PreToolUse` carrying `tool_input` or any other `PostToolUse` carrying
    /// `tool_response` up to 4 MiB, all keeping the ordinary channel budget.
    pub fn run_hook_with_pull(
        &self,
        harness: Harness,
        input: &[u8],
        out: &mut dyn Write,
        generation: u64,
    ) -> HookRun {
        self.hook(harness, input, out, Some(generation), None)
    }

    /// One hook event, with a pull offer when `generation` is set and the
    /// harness has pull. Expanded events are checked before any exchange. An
    /// OpenCode context reply needs `applied` to be confirmed.
    fn hook(
        &self,
        harness: Harness,
        input: &[u8],
        out: &mut dyn Write,
        generation: Option<u64>,
        applied: Option<&mut dyn BufRead>,
    ) -> HookRun {
        if input.len() > hook_input_read_limit(harness, generation) {
            return HookRun::Failed("hook payload too large".into());
        }
        let expanded = input.len() > MAX_HOOK_INPUT_BYTES;
        let mut payload: serde_json::Value = if expanded {
            let limit = hook_input_read_limit(harness, generation);
            let Some(value) = pull::run_bind::strict_hook_object(input, limit) else {
                return HookRun::Failed("invalid expanded hook JSON".into());
            };
            // An opted-in Run receipt keeps its own, smaller limit.
            let eligible = if generation.is_some() && pull::run_bind::is_receipt_event(&value) {
                input.len() <= MAX_RUN_HOOK_INPUT_BYTES
            } else {
                let local = match value["hook_event_name"].as_str() {
                    Some("PreToolUse") => "tool_input",
                    Some("PostToolUse") => "tool_response",
                    _ => return HookRun::Failed("hook payload too large".into()),
                };
                harness == Harness::CODEX && value.get(local).is_some()
            };
            if !eligible {
                return HookRun::Failed("hook payload too large".into());
            }
            value
        } else {
            match serde_json::from_slice(input) {
                Ok(value @ serde_json::Value::Object(_)) => value,
                _ => return HookRun::Failed("hook payload is not a JSON object".into()),
            }
        };
        let mut wire = registry_payload(&payload);
        if harness == Harness::CODEX {
            select_child_transcript(&payload, &mut wire);
        }
        let offer = pull_generation(harness, generation);
        let exchanged = match offer {
            None => {
                let request = ChannelRequest::Hook {
                    harness,
                    payload: wire,
                };
                if expanded
                    && serde_json::to_vec(&request)
                        .map_or(true, |line| line.len() >= MAX_HOOK_INPUT_BYTES)
                {
                    return HookRun::Failed("hook admission frame too large".into());
                }
                self.exchange(&request)
            }
            Some(generation) => {
                if !expanded {
                    pull::run_bind::discard_ambiguous_receipt(input, &mut payload);
                }
                self.offer_pull(harness, wire, &payload, generation, expanded)
            }
        };
        let (response, mut stream, _reader) = match exchanged {
            Ok(exchange) => exchange,
            Err(error) => return HookRun::Failed(error.to_string()),
        };
        match response {
            ChannelResponse::Ok => HookRun::Admitted,
            ChannelResponse::Refused { class, detail } => HookRun::Refused(class, detail),
            ChannelResponse::Inject { stdout, digest } => {
                if sha256_hex(stdout.as_bytes()) != digest {
                    return HookRun::Failed("reply digest mismatch; nothing printed".into());
                }
                if out
                    .write_all(stdout.as_bytes())
                    .and_then(|()| out.write_all(b"\n"))
                    .and_then(|()| out.flush())
                    .is_err()
                {
                    return HookRun::Failed("stdout write or flush failed".into());
                }
                if harness == Harness::OPENCODE && !applied.is_some_and(is_applied) {
                    return HookRun::Failed("the plugin did not confirm the context".into());
                }
                let mut line = match serde_json::to_vec(&ChannelRequest::Flushed { digest }) {
                    Ok(line) => line,
                    Err(error) => return HookRun::Failed(error.to_string()),
                };
                line.push(b'\n');
                match stream.write_all(&line).and_then(|()| stream.flush()) {
                    Ok(()) => HookRun::Injected,
                    Err(error) => HookRun::Failed(error.to_string()),
                }
            }
            ChannelResponse::CallToken { token } => {
                if expanded {
                    return HookRun::Failed("unexpected channel response".into());
                }
                // Kept locally for a hook-token reply.
                let tool_input = payload.get("tool_input").cloned();
                let mut input = match tool_input {
                    None => serde_json::Map::new(),
                    Some(serde_json::Value::Object(input)) => input,
                    Some(_) => return HookRun::Failed("tool_input is not an object".into()),
                };
                input.insert(
                    crate::registry::CALL_TOKEN_ARGUMENT.into(),
                    serde_json::Value::String(token.as_str().into()),
                );
                let reply = serde_json::json!({
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "updatedInput": input,
                    }
                });
                match out
                    .write_all(reply.to_string().as_bytes())
                    .and_then(|()| out.write_all(b"\n"))
                    .and_then(|()| out.flush())
                {
                    Ok(()) => HookRun::Tokened,
                    Err(_) => HookRun::Failed("stdout write or flush failed".into()),
                }
            }
            ChannelResponse::Caller { .. } => HookRun::Failed("unexpected channel response".into()),
        }
    }
}

/// Whether the next line of `input` is exactly [`APPLIED`].
fn is_applied(input: &mut dyn BufRead) -> bool {
    let mut line = Vec::new();
    input
        .take(APPLIED.len() as u64)
        .read_until(b'\n', &mut line)
        .is_ok()
        && line == APPLIED.as_bytes()
}

/// Codex may send the parent rollout in transcript_path. Only project the
/// child's own rollout into this field. The daemon independently checks store
/// containment and the session metadata before accepting a wake proof.
fn select_child_transcript(native: &serde_json::Value, wire: &mut serde_json::Value) {
    let Some(id) = native["agent_id"].as_str().filter(|id| !id.is_empty()) else {
        return;
    };
    let suffix = format!("-{id}.jsonl");
    let path = ["agent_transcript_path", "transcript_path"]
        .into_iter()
        .filter_map(|key| native[key].as_str())
        .find(|p| std::path::Path::new(p).is_absolute() && p.ends_with(&suffix));
    wire["transcript_path"] = path.into();
}

/// Native hook fields the registry reads, copied to the channel with their
/// original JSON values and types (a malformed value still fails admission).
const REGISTRY_FIELDS: [&str; 8] = [
    "hook_event_name",
    "session_id",
    "agent_id",
    "tool_use_id",
    "tool_name",
    "notification_type",
    "transcript_path",
    "source",
];

/// The only hook payload that leaves the hook process: each
/// [`REGISTRY_FIELDS`] entry the native payload has, unchanged, plus
/// `agent_transcript_path: true` when the native value is present and not
/// null. That marker is all the daemon reads of the child transcript path (a
/// non-null child-context marker). Codex child rollout selection follows separately. Prompts, tool
/// input and output, `cwd`, `turn_id`, `agent_type` and every other field are
/// never sent.
fn registry_payload(payload: &serde_json::Value) -> serde_json::Value {
    let mut wire: serde_json::Map<String, serde_json::Value> = REGISTRY_FIELDS
        .iter()
        .filter_map(|field| Some(((*field).to_owned(), payload.get(*field)?.clone())))
        .collect();
    if payload
        .get("agent_transcript_path")
        .is_some_and(|value| !value.is_null())
    {
        wire.insert("agent_transcript_path".into(), true.into());
    }
    serde_json::Value::Object(wire)
}

/// Writes `request` as one JSON line and flushes it.
fn write_line(stream: &mut UnixStream, request: &impl Serialize) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(request).map_err(std::io::Error::other)?;
    line.push(b'\n');
    stream.write_all(&line)?;
    stream.flush()
}

/// Reads one newline-terminated response line of at most
/// [`MAX_RESPONSE_BYTES`].
fn read_response(reader: &mut BufReader<UnixStream>) -> std::io::Result<String> {
    let mut text = String::new();
    reader
        .by_ref()
        .take(MAX_RESPONSE_BYTES as u64 + 1)
        .read_line(&mut text)?;
    if text.len() > MAX_RESPONSE_BYTES || !text.ends_with('\n') {
        return Err(std::io::Error::other("malformed channel response"));
    }
    Ok(text)
}

/// The cross-process [`CallerAttestor`]: asks the Bridge daemon's
/// registry to attest the caller of one MCP request.
///
/// The daemon identifies *this* process by kernel peer credentials; the
/// presented metadata alone attests nothing. Two compositions exist:
///
/// - **Frontend.** A harness-launched MCP server (a marked harness's own
///   descendant) presents native `_meta` with [`CallerAttestor::attest`],
///   or with [`RegistryAttestor::attest_sealed`] to also receive a sealed
///   single-use proof of the result.
/// - **Relay.** A process that is not a harness descendant (the restricted
///   MCP's root daemon) receives that proof from its frontend over its own
///   transport and presents [`PresentedMeta::sealed`]; the registry admits
///   it only from a configured relay build, once, within
///   [`crate::registry::SEALED_PROOF_TTL_MS`], while the binding is
///   unchanged. The relay learns exactly the facts the registry stored —
///   never labels the frontend chose.
#[derive(Debug, Clone)]
pub struct RegistryAttestor {
    /// Channel client.
    client: ChannelClient,
    /// Largest accepted age of the joined record at the consumer's clock.
    max_age_ms: u64,
}

impl RegistryAttestor {
    /// An attestor for the channel at `socket`.
    pub fn new(socket: &Path, timeout: Duration, max_age_ms: u64) -> Self {
        RegistryAttestor {
            client: ChannelClient::new(socket, timeout),
            max_age_ms,
        }
    }

    /// Frontend attestation that also returns a sealed proof to forward to
    /// a relay. Refuses like [`CallerAttestor::attest`]; a sealed `meta`
    /// cannot be resealed.
    pub fn attest_sealed(
        &self,
        meta: &PresentedMeta,
        now_ms: u64,
    ) -> Result<(VerifiedCaller, SealedProof), CorrelationError> {
        let (caller, proof) = self.request(meta, true, now_ms)?;
        let proof =
            proof.ok_or_else(|| CorrelationError::Unavailable("no sealed proof issued".into()))?;
        Ok((caller, proof))
    }

    /// One attestation exchange and its validation.
    fn request(
        &self,
        meta: &PresentedMeta,
        seal: bool,
        now_ms: u64,
    ) -> Result<(VerifiedCaller, Option<SealedProof>), CorrelationError> {
        let (response, _, _) = self
            .client
            .exchange(&ChannelRequest::Attest {
                meta: meta.clone(),
                seal,
            })
            .map_err(|error| CorrelationError::Unavailable(error.to_string()))?;
        match response {
            ChannelResponse::Caller {
                address,
                role,
                native_id,
                epoch,
                observed_at_ms,
                channel,
                relayed,
                proof,
            } => {
                if observed_at_ms > now_ms.saturating_add(60_000)
                    || now_ms.saturating_sub(observed_at_ms) > self.max_age_ms
                {
                    return Err(CorrelationError::Stale("caller record age".into()));
                }
                let caller =
                    VerifiedCaller::new(address, role, native_id, epoch, observed_at_ms, channel);
                Ok((
                    if relayed {
                        caller.into_relayed()
                    } else {
                        caller
                    },
                    proof,
                ))
            }
            ChannelResponse::Refused { class, detail } => {
                Err(CorrelationError::from_wire(&class, detail))
            }
            _ => Err(CorrelationError::Unavailable(
                "unexpected channel response".into(),
            )),
        }
    }
}

impl CallerAttestor for RegistryAttestor {
    /// Asks the registry; refuses on any channel failure, a refusal, or a
    /// record older than `max_age_ms` (or from the future) at `now_ms`.
    fn attest(
        &self,
        meta: &PresentedMeta,
        now_ms: u64,
    ) -> Result<VerifiedCaller, CorrelationError> {
        self.request(meta, false, now_ms).map(|(caller, _)| caller)
    }
}

#[cfg(test)]
mod tests {
    //! Hook-side opt-in Pull against a scripted stand-in daemon on a private
    //! socket: the offer, plan checks, producer runs, `pull_complete`, and the
    //! unchanged plain, legacy and hook-token paths. No real daemon or harness.
    use super::*;
    use crate::server::pull::{PlannedPull, PullPlan};
    use bridge_protocol::pull::{PullActor, PullEvent, PullMode, PullProtocol, PullRequestV1};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::thread::JoinHandle;

    /// Without a Codex tool result, expanded input reaches admission only for
    /// an opted-in primary Run event, within both its local limit and its
    /// serialized channel budget.
    #[test]
    fn expanded_run_input_keeps_both_limits() {
        let client = ChannelClient::new("", Duration::from_secs(1));
        let event = serde_json::json!({
            "hook_event_name": "PostToolUse",
            "session_id": "session-1",
            "tool_name": "mcp__agent-run__start",
            "tool_use_id": "call-1",
        });
        let run = |harness, generation, input: &[u8]| {
            client.hook(harness, input, &mut std::io::sink(), generation, None)
        };
        let run_codex = |input: &[u8]| run(Harness::CODEX, Some(1), input);
        let too_large = HookRun::Failed("hook payload too large".into());
        let reached_admission = HookRun::Failed("socket has no directory".into());

        let mut input = serde_json::to_vec_pretty(&event).unwrap();
        input.resize(MAX_RUN_HOOK_INPUT_BYTES, b' ');
        for harness in [Harness::CODEX, Harness::CLAUDE_CODE] {
            assert_eq!(run(harness, Some(1), &input), reached_admission);
            assert_eq!(run(harness, None, &input), too_large);
        }
        assert_eq!(run(Harness::OPENCODE, Some(1), &input), too_large);
        input.push(b' ');
        assert_eq!(run_codex(&input), too_large);

        for (field, value) in [
            ("hook_event_name", "PreToolUse"),
            ("tool_name", "mcp__other__start"),
            ("tool_use_id", " \t"),
            ("agent_id", ""),
            ("agent_transcript_path", "child.jsonl"),
        ] {
            let mut unrelated = event.clone();
            unrelated[field] = value.into();
            let mut input = serde_json::to_vec(&unrelated).unwrap();
            input.resize(MAX_HOOK_INPUT_BYTES + 1, b' ');
            assert_eq!(run_codex(&input), too_large, "{field}");
        }

        let mut oversized_selector = event.clone();
        oversized_selector["session_id"] = "x".repeat(MAX_HOOK_INPUT_BYTES).into();
        let input = serde_json::to_vec(&oversized_selector).unwrap();
        assert_eq!(
            run_codex(&input),
            HookRun::Failed("hook admission frame too large".into())
        );
    }

    /// A Codex tool input or result has a separate local ceiling with strict
    /// JSON decoding, with or without Pull, and no expansion for other events
    /// or harnesses. A Run receipt event under Pull keeps its 1 MiB limit.
    #[test]
    fn codex_tool_bounds() {
        let client = ChannelClient::new("", Duration::from_secs(1));
        let run = |harness, generation, input: &[u8]| {
            client.hook(harness, input, &mut std::io::sink(), generation, None)
        };
        let too_large = HookRun::Failed("hook payload too large".into());
        let reached_admission = HookRun::Failed("socket has no directory".into());
        let padded = |event: &str, size| {
            let mut data = event.as_bytes().to_vec();
            data.resize(size, b' ');
            data
        };
        let result = r#"{"hook_event_name":"PostToolUse","tool_name":"exec","tool_response":"ok"}"#;
        let receipt = r#"{"hook_event_name":"PostToolUse","tool_name":"mcp__agent_run__start","tool_use_id":"call-1","tool_response":"ok"}"#;
        let call = r#"{"hook_event_name":"PreToolUse","tool_name":"exec","tool_input":{}}"#;
        for generation in [None, Some(12)] {
            let codex = |data: &[u8]| run(Harness::CODEX, generation, data);
            let mut data = padded(result, MAX_CODEX_TOOL_BYTES);
            assert_eq!(codex(&data), reached_admission);
            data.push(b' ');
            assert_eq!(codex(&data), too_large);
            let mut data = padded(call, MAX_CODEX_TOOL_BYTES);
            assert_eq!(codex(&data), reached_admission);
            data.push(b' ');
            assert_eq!(codex(&data), too_large);
            for harness in [Harness::CLAUDE_CODE, Harness::OPENCODE] {
                for event in [result, call] {
                    let data = padded(event, MAX_HOOK_INPUT_BYTES + 1);
                    assert_eq!(run(harness, generation, &data), too_large);
                }
            }
            for other in [
                r#"{"hook_event_name":"PreToolUse","tool_response":"ok"}"#,
                r#"{"hook_event_name":"PostToolUse"}"#,
                r#"{"hook_event_name":"PostToolUse","tool_input":{}}"#,
                r#"{"hook_event_name":"UserPromptSubmit","tool_input":{}}"#,
            ] {
                assert_eq!(codex(&padded(other, MAX_HOOK_INPUT_BYTES + 1)), too_large);
            }
            for bad in [
                r#"{"hook_event_name":"PostToolUse","tool_response":1,"tool_response":2}"#,
                r#"{"hook_event_name":"PostToolUse","tool_response":"#,
                r#"{"hook_event_name":"PreToolUse","tool_input":{"a":1,"a":2}}"#,
            ] {
                assert_eq!(
                    codex(&padded(bad, MAX_HOOK_INPUT_BYTES + 1)),
                    HookRun::Failed("invalid expanded hook JSON".into())
                );
            }
        }
        let over = padded(receipt, MAX_RUN_HOOK_INPUT_BYTES + 1);
        assert_eq!(run(Harness::CODEX, Some(12), &over), too_large);
        assert_eq!(run(Harness::CODEX, None, &over), reached_admission);
    }

    /// A fresh private directory (mode 0700) under `TMPDIR`.
    fn scratch() -> PathBuf {
        let entropy = os::random_bytes().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "p{:x}",
            u32::from_le_bytes(entropy[..4].try_into().unwrap())
        ));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    /// A stand-in daemon serving one connection: for each entry of `replies`
    /// it reads one request line and, when the entry is `Some`, answers it;
    /// then it reads to end of input. Returns every request line it read.
    fn daemon(dir: &Path, replies: Vec<Option<String>>) -> JoinHandle<Vec<String>> {
        let listener = UnixListener::bind(dir.join("s")).unwrap();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let mut lines = Vec::new();
            for reply in replies.into_iter().chain(std::iter::repeat(None)) {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                lines.push(line.trim_end().to_owned());
                if let Some(reply) = reply {
                    writer.write_all(format!("{reply}\n").as_bytes()).unwrap();
                }
            }
            lines
        })
    }

    /// A Codex `SessionStart` payload with a prompt that is never projected.
    fn payload() -> Vec<u8> {
        serde_json::json!({
            "hook_event_name": "SessionStart",
            "session_id": "session-1",
            "source": "startup",
            "prompt": "private prompt",
        })
        .to_string()
        .into_bytes()
    }

    /// A one-producer `pull_plan` line whose producer, a shell script, checks
    /// that it got its projected session and no prompt, touches `marker` and
    /// answers `ok` with one item.
    fn plan_line(marker: &Path) -> String {
        let reply = r#"{"protocol":"bridge.pull.v1","request_id":"ev-1:alpha","status":"ok","items":[{"kind":"note","text":"pulled"}],"diag":{"code":"ok","ms":1}}"#;
        let script = format!(
            r#"input=$(cat); : > "$1"; case "$input" in *prompt*) exit 8;; *'"session_id":"session-1"'*) printf '%s\n' '{reply}';; esac"#
        );
        let sh = std::fs::canonicalize("/bin/sh").unwrap();
        let plan = PullPlan {
            event_key: "ev-1".into(),
            deadline_ms: 3000,
            pulls: vec![PlannedPull {
                producer: "alpha".into(),
                argv: vec![
                    sh.to_str().unwrap().into(),
                    "-c".into(),
                    script,
                    "producer".into(),
                    marker.to_str().unwrap().into(),
                ],
                fields: vec!["session_id".into(), "prompt".into()],
                request: PullRequestV1 {
                    protocol: PullProtocol::V1,
                    request_id: "ev-1:alpha".into(),
                    mode: PullMode::Deliver,
                    deadline_ms: 2000,
                    max_bytes: 1024,
                    event: PullEvent {
                        name: "SessionStart".into(),
                        source: Some("startup".into()),
                    },
                    actor: PullActor {
                        address: "local/codex/store-a/session-1".into(),
                        harness: "codex".into(),
                        role: "root".into(),
                        context_gen: 1,
                    },
                    last_delivered: None,
                    native: serde_json::Map::new(),
                },
            }],
        };
        let mut value = serde_json::to_value(&plan).unwrap();
        value["result"] = "pull_plan".into();
        value.to_string()
    }

    /// An `inject` line for `stdout` with its digest.
    fn inject_line(stdout: &str) -> String {
        serde_json::json!({"result": "inject", "stdout": stdout, "digest": sha256_hex(stdout.as_bytes())})
            .to_string()
    }

    /// A client of the stand-in daemon in `dir`.
    fn client(dir: &Path) -> ChannelClient {
        ChannelClient::new(dir.join("s"), Duration::from_secs(5))
    }

    /// Offer, plan, producer run, `pull_complete` on the same connection, then
    /// the ordinary `inject` printed and confirmed with `flushed`.
    #[test]
    fn a_plan_runs_and_completes_before_the_inject() {
        let dir = scratch();
        let marker = dir.join("ran");
        let stdout = r#"{"hookSpecificOutput":{"additionalContext":"pulled"}}"#;
        let served = daemon(
            &dir,
            vec![Some(plan_line(&marker)), Some(inject_line(stdout)), None],
        );
        let mut out = Vec::new();
        let run = client(&dir).run_hook_with_pull(Harness::CODEX, &payload(), &mut out, 7);
        let lines = served.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(run, HookRun::Injected);
        assert_eq!(out, format!("{stdout}\n").into_bytes());
        assert_eq!(lines.len(), 3);
        let offer: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(offer["op"], "hook");
        assert_eq!(offer["pull"], serde_json::json!({"v": 1, "gen": 7}));
        let complete: serde_json::Value = serde_json::from_str(&lines[1]).unwrap();
        assert_eq!(complete["op"], "pull_complete");
        assert_eq!(complete["event_key"], "ev-1");
        let result = &complete["results"][0];
        assert_eq!(result["producer"], "alpha");
        assert_eq!(result["reply"]["items"][0]["text"], "pulled");
        assert!(result.get("failure").is_none());
        let flushed: serde_json::Value = serde_json::from_str(&lines[2]).unwrap();
        assert_eq!(flushed["op"], "flushed");
        assert_eq!(flushed["digest"], sha256_hex(stdout.as_bytes()));
    }

    /// An immediate 50 ms plan, shorter than the daemon's planning floor,
    /// still runs: its producer is told a deadline cut to at most those 50 ms,
    /// replies in time, and `pull_complete` carries that reply.
    #[test]
    fn a_plan_below_the_planning_floor_still_runs() {
        let dir = scratch();
        let seen = dir.join("request");
        let mut plan: serde_json::Value = serde_json::from_str(&plan_line(&seen)).unwrap();
        plan["deadline_ms"] = 50.into();
        plan["pulls"][0]["request"]["deadline_ms"] = 50.into();
        let reply = r#"{"protocol":"bridge.pull.v1","request_id":"ev-1:alpha","status":"empty","diag":{"code":"ok","ms":1}}"#;
        plan["pulls"][0]["argv"][2] = format!(
            r#"IFS= read -r line && printf '%s\n' "$line" > "$1" && printf '%s\n' '{reply}'"#
        )
        .into();
        let ok = r#"{"result":"ok"}"#.to_owned();
        let served = daemon(&dir, vec![Some(plan.to_string()), Some(ok), None]);
        let mut out = Vec::new();
        let run = client(&dir).run_hook_with_pull(Harness::CODEX, &payload(), &mut out, 7);
        let lines = served.join().unwrap();
        let request = std::fs::read_to_string(&seen);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(run, HookRun::Admitted);
        let request: serde_json::Value =
            serde_json::from_str(&request.expect("producer recorded the request")).unwrap();
        let told = request["deadline_ms"].as_u64().unwrap();
        assert!((1..=50).contains(&told), "{told}");
        let complete: serde_json::Value = serde_json::from_str(&lines[1]).unwrap();
        assert_eq!(complete["op"], "pull_complete");
        assert_eq!(complete["results"][0]["reply"]["status"], "empty");
    }

    /// A daemon without pull (or without a plan for the event) answers the
    /// offer like any hook, and a plain hook carries no offer at all.
    #[test]
    fn without_a_plan_the_hook_is_unchanged() {
        for offered in [true, false] {
            let dir = scratch();
            let served = daemon(&dir, vec![Some(r#"{"result":"ok"}"#.into())]);
            let mut out = Vec::new();
            let run = if offered {
                client(&dir).run_hook_with_pull(Harness::CODEX, &payload(), &mut out, 7)
            } else {
                client(&dir).run_hook(Harness::CODEX, &payload(), &mut out)
            };
            let lines = served.join().unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
            assert_eq!(run, HookRun::Admitted);
            assert!(out.is_empty());
            assert_eq!(lines.len(), 1);
            let hook: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
            assert_eq!(hook.get("pull").is_some(), offered);
        }
    }

    /// A stand-in daemon that answers its first connection with the typed busy
    /// refusal after `delay`, and its second with `ok`; returns the request
    /// line of each.
    fn busy_then_ok(dir: &Path, delay: Duration) -> JoinHandle<Vec<String>> {
        let listener = UnixListener::bind(dir.join("s")).unwrap();
        let busy = serde_json::to_string(&ChannelResponse::Refused {
            class: crate::server::BUSY_CLASS.into(),
            detail: crate::server::BUSY_CODE.into(),
        })
        .unwrap();
        std::thread::spawn(move || {
            [(delay, busy), (Duration::ZERO, r#"{"result":"ok"}"#.into())]
                .into_iter()
                .map(|(delay, reply)| {
                    let (stream, _) = listener.accept().unwrap();
                    let mut writer = stream.try_clone().unwrap();
                    let mut line = String::new();
                    BufReader::new(stream).read_line(&mut line).unwrap();
                    std::thread::sleep(delay);
                    writer.write_all(format!("{reply}\n").as_bytes()).unwrap();
                    line.trim_end().to_owned()
                })
                .collect()
        })
    }

    /// A typed busy refusal is retried on a fresh connection: a plain hook
    /// repeats its request byte for byte, and an offered pull repeats its
    /// first offer (which has no `spent_ms`) plus the milliseconds already
    /// spent, at least the time the refusal took.
    #[test]
    fn only_a_retried_offer_reports_the_time_spent() {
        for offered in [false, true] {
            let dir = scratch();
            let served = busy_then_ok(&dir, Duration::from_millis(200));
            let mut out = Vec::new();
            let run = if offered {
                client(&dir).run_hook_with_pull(Harness::CODEX, &payload(), &mut out, 7)
            } else {
                client(&dir).run_hook(Harness::CODEX, &payload(), &mut out)
            };
            let lines = served.join().unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
            assert_eq!(run, HookRun::Admitted);
            if !offered {
                assert_eq!(lines[0], lines[1]);
                continue;
            }
            let first: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
            let mut retry: serde_json::Value = serde_json::from_str(&lines[1]).unwrap();
            assert_eq!(first["pull"], serde_json::json!({"v": 1, "gen": 7}));
            let spent = retry["pull"]["spent_ms"].as_u64().unwrap();
            assert!(spent >= 200, "{spent}");
            retry["pull"].as_object_mut().unwrap().remove("spent_ms");
            assert_eq!(retry, first);
        }
    }

    /// A profile-only harness never offers pull, even when asked to.
    #[test]
    fn a_profile_only_harness_never_offers_pull() {
        let dir = scratch();
        let served = daemon(&dir, vec![Some(r#"{"result":"ok"}"#.into())]);
        let mut out = Vec::new();
        let harness = Harness::parse("other-harness").unwrap();
        let run = client(&dir).run_hook_with_pull(harness, &payload(), &mut out, 7);
        let lines = served.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(run, HookRun::Admitted);
        let hook: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
        assert!(hook.get("pull").is_none());
    }

    /// OpenCode offers its generation, always receives the printed context, and
    /// confirms it only for the plugin's exact `applied` line.
    #[test]
    fn opencode_confirms_only_applied_context() {
        let stdout = "{}";
        let digest = sha256_hex(stdout.as_bytes());
        let inject = serde_json::json!({"result": "inject", "stdout": stdout, "digest": digest});
        for (answer, confirmed) in [
            (Some("applied\n"), true),
            (Some("applied"), false),
            (Some("applied \n"), false),
            (Some("late\n"), false),
            (Some(""), false),
            (None, false),
        ] {
            let dir = scratch();
            let served = daemon(&dir, vec![Some(inject.to_string())]);
            let mut out = Vec::new();
            let run = match answer {
                Some(answer) => {
                    let mut answer = answer.as_bytes();
                    client(&dir).run_opencode_hook(&payload(), &mut out, &mut answer, Some(7))
                }
                None => client(&dir).run_hook_with_pull(Harness::OPENCODE, &payload(), &mut out, 7),
            };
            let lines = served.join().unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
            assert_eq!(run == HookRun::Injected, confirmed, "{answer:?}");
            assert_eq!(out, b"{}\n");
            let hook: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
            assert_eq!(hook["pull"], serde_json::json!({"v": 1, "gen": 7}));
            assert_eq!(lines.len(), if confirmed { 2 } else { 1 });
        }
    }

    /// A plan the hook did not ask for, or one that does not match its event,
    /// runs nothing, prints nothing and sends no `pull_complete`.
    #[test]
    fn unrequested_or_mismatched_plans_run_nothing() {
        for offered in [false, true] {
            let dir = scratch();
            let marker = dir.join("ran");
            let mut plan: serde_json::Value = serde_json::from_str(&plan_line(&marker)).unwrap();
            if offered {
                plan["pulls"][0]["request"]["event"]["name"] = "UserPromptSubmit".into();
            }
            let served = daemon(&dir, vec![Some(plan.to_string())]);
            let mut out = Vec::new();
            let run = if offered {
                client(&dir).run_hook_with_pull(Harness::CODEX, &payload(), &mut out, 7)
            } else {
                client(&dir).run_hook(Harness::CODEX, &payload(), &mut out)
            };
            let lines = served.join().unwrap();
            let ran = marker.exists();
            std::fs::remove_dir_all(&dir).unwrap();
            assert!(matches!(run, HookRun::Failed(_)));
            assert!(out.is_empty() && !ran);
            assert_eq!(lines.len(), 1);
        }
    }

    /// A hook token answers an offered `PreToolUse` exactly as before, while a
    /// token after a completed plan is refused without printing.
    #[test]
    fn hook_tokens_stay_unplanned() {
        let token = r#"{"result":"call_token","token":"tok-1"}"#;
        let tool = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "session_id": "session-1",
            "tool_use_id": "call-1",
            "tool_input": {"a": 1},
        })
        .to_string();
        let dir = scratch();
        let served = daemon(&dir, vec![Some(token.into())]);
        let mut out = Vec::new();
        let run = client(&dir).run_hook_with_pull(Harness::CODEX, tool.as_bytes(), &mut out, 7);
        served.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(run, HookRun::Tokened);
        let reply: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            reply["hookSpecificOutput"]["updatedInput"],
            serde_json::json!({"a": 1, (crate::registry::CALL_TOKEN_ARGUMENT): "tok-1"})
        );

        let dir = scratch();
        let marker = dir.join("ran");
        let served = daemon(&dir, vec![Some(plan_line(&marker)), Some(token.into())]);
        let mut out = Vec::new();
        let run = client(&dir).run_hook_with_pull(Harness::CODEX, &payload(), &mut out, 7);
        let lines = served.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(matches!(run, HookRun::Failed(_)));
        assert!(out.is_empty());
        assert_eq!(lines.len(), 2);
    }

    /// A Claude Code root `PreToolUse` Bash plan delivers only the selected
    /// `command` to its producer, and nothing new reaches the daemon: the
    /// `pull_complete` line carries the reply, never the projected input.
    #[test]
    fn a_bash_plan_gives_the_producer_only_its_command() {
        let dir = scratch();
        let marker = dir.join("ran");
        let mut plan: serde_json::Value = serde_json::from_str(&plan_line(&marker)).unwrap();
        let pull = &mut plan["pulls"][0];
        pull["fields"] = serde_json::json!(["tool_name", "tool_match:Bash", "tool_input.command"]);
        pull["request"]["event"] = serde_json::json!({"name": "PreToolUse"});
        pull["request"]["actor"]["address"] = "local/claude-code/store-a/session-1".into();
        pull["request"]["actor"]["harness"] = "claude-code".into();
        // The producer answers only for the exact projected input.
        let reply = r#"{"protocol":"bridge.pull.v1","request_id":"ev-1:alpha","status":"empty","diag":{"code":"ok","ms":1}}"#;
        pull["argv"][2] = format!(
            r#"input=$(cat); : > "$1"; case "$input" in *private*) exit 8;; *'"tool_input":{{"command":"cargo test"}}'*) printf '%s\n' '{reply}';; esac"#
        )
        .into();
        let served = daemon(
            &dir,
            vec![Some(plan.to_string()), Some(r#"{"result":"ok"}"#.into())],
        );
        let payload = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "session_id": "session-1",
            "tool_name": "Bash",
            "tool_use_id": "call-1",
            "tool_input": {"command": "cargo test", "description": "private"},
        })
        .to_string();
        let mut out = Vec::new();
        let run =
            client(&dir).run_hook_with_pull(Harness::CLAUDE_CODE, payload.as_bytes(), &mut out, 7);
        let lines = served.join().unwrap();
        let ran = marker.exists();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(run, HookRun::Admitted);
        assert!(ran && out.is_empty());
        assert_eq!(lines.len(), 2);
        let complete: serde_json::Value = serde_json::from_str(&lines[1]).unwrap();
        assert_eq!(complete["results"][0]["reply"]["status"], "empty");
        assert!(!lines[1].contains("cargo test"));
    }

    /// The wire payload keeps exactly the present registry fields with their
    /// values and types, turns only a non-null child transcript path into
    /// `true`, and drops every other native field.
    #[test]
    fn registry_payload_keeps_only_registry_fields() {
        let native = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "session_id": 7,
            "agent_id": null,
            "tool_name": {"bad": true},
            "agent_transcript_path": "/private/child.jsonl",
            "cwd": "/private",
            "turn_id": "private",
            "agent_type": "private",
            "prompt": "private",
            "tool_input": {"command": "private"},
            "tool_response": "private",
        });
        assert_eq!(
            registry_payload(&native),
            serde_json::json!({
                "hook_event_name": "PreToolUse",
                "session_id": 7,
                "agent_id": null,
                "tool_name": {"bad": true},
                "agent_transcript_path": true,
            })
        );
        for marker in [serde_json::Value::Null, serde_json::json!(false)] {
            let native = serde_json::json!({"agent_transcript_path": marker.clone()});
            let expected = if marker.is_null() {
                serde_json::json!({})
            } else {
                serde_json::json!({"agent_transcript_path": true})
            };
            assert_eq!(registry_payload(&native), expected);
        }
    }

    /// Pull plans are checked and projected against the hook's own payload,
    /// while the offer carries only the registry fields: the producer gets the
    /// projected `cwd` that never crossed the channel.
    #[test]
    fn pull_projection_reads_the_local_payload() {
        let dir = scratch();
        let marker = dir.join("ran");
        let mut plan: serde_json::Value = serde_json::from_str(&plan_line(&marker)).unwrap();
        plan["pulls"][0]["fields"] = serde_json::json!(["session_id", "cwd"]);
        let reply = r#"{"protocol":"bridge.pull.v1","request_id":"ev-1:alpha","status":"empty","diag":{"code":"ok","ms":1}}"#;
        plan["pulls"][0]["argv"][2] = format!(
            r#"input=$(cat); : > "$1"; case "$input" in *'"cwd":"/local/work"'*) printf '%s\n' '{reply}';; esac"#
        )
        .into();
        let served = daemon(
            &dir,
            vec![Some(plan.to_string()), Some(r#"{"result":"ok"}"#.into())],
        );
        let mut native: serde_json::Value = serde_json::from_slice(&payload()).unwrap();
        native["cwd"] = "/local/work".into();
        let mut out = Vec::new();
        let run = client(&dir).run_hook_with_pull(
            Harness::CODEX,
            native.to_string().as_bytes(),
            &mut out,
            7,
        );
        let lines = served.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(run, HookRun::Admitted);
        let offer: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(
            offer["payload"],
            serde_json::json!({
                "hook_event_name": "SessionStart",
                "session_id": "session-1",
                "source": "startup",
            })
        );
        let complete: serde_json::Value = serde_json::from_str(&lines[1]).unwrap();
        assert_eq!(complete["results"][0]["reply"]["status"], "empty");
        assert!(!lines.iter().any(|line| line.contains("/local/work")));
    }
}
