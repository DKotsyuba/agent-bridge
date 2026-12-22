//! Claude `message` carrier: authenticated native peer send with
//! `priority = "later"`, a callback socket unique to each attempt, and
//! positive closure of written-without-receipt hand-offs.
//!
//! A recipient whose own environment names a native owner socket is not sent
//! an inbox frame at all: it is woken, only while positively idle and with no
//! inbox descriptor needed, through that owner ([`crate::owner`]), selected
//! before this carrier's inbox route and without fallback to it.
//!
//! The recipient is the exact harness process incarnation of the binding:
//! its session descriptor (`<store>/sessions/*.json`) must name the
//! attested session *and* that PID, and the inbox socket's kernel peer must
//! be that PID as this user, before the session's own peer token or any
//! frame is written. Only `later` is ever sent — `default`/`next` fold into
//! current work and `shouldQuery = false` still wakes a peer, so peer
//! inject is prohibited here; quiet inject is the root hook drain.
//!
//! The descriptor also decides whether the message path exists at all: a
//! descriptor of exactly this session and PID without an inbox is positive
//! runtime disablement (a restricted Claude session ignores
//! `--messaging-socket-path`), so the message capability is withdrawn and
//! recorded in core before any further acceptance; a descriptor not yet
//! written is only a transient hold. An inbox that appears later in the
//! same incarnation restores the message capability only when the harness
//! policy grants it (never a promotion). Every such change is recorded
//! in core first and applied to the registry only after that succeeded,
//! and only to the exact binding (epoch and incarnation) it was observed
//! under; withdrawn bindings the policy grants message to are re-checked every 2 s even
//! with no work pending, since publications refuse meanwhile.
//!
//! Receipts: the user frame names a callback socket this daemon binds in
//! the inbox's directory (the native reply-address rule) for this one
//! attempt only: its name derives from the attempt's message id, it is
//! unlinked when the attempt settles or expires, and at most
//! [`ClaudeTiming::max_callbacks`] exist at once (with all in use the
//! recipient is held at attestation, before core reserves an attempt). Earlier versions shared one callback per
//! daemon and inbox directory, so a historical peer entry of the same
//! session and manifest could settle a later attempt after a manual retry;
//! the per-attempt origin is what makes evidence per attempt. A receipt
//! on a callback is accepted only for that callback's own message id
//! (unguessable, known only to the recipient process through its
//! authenticated inbox and to this daemon) *and* only from the sender's
//! kernel identity, read first thing
//! after accept: it must be this user and the attested recipient PID. A
//! sender whose identity can no longer be read is ignored, fail closed; that attempt
//! stays held or unreceipted and core raises the overdue incident. Linux SO_PEERCRED
//! may retain positive peer identity after EOF; the exact sender/callback checks apply. Within the short receipt window:
//! `held` is a
//! non-terminal hold with a recheck deadline, `delivered` is native
//! acceptance, any native negative status (a refusal included) is an unknown
//! outcome because it comes after the write and its no-effect meaning is not
//! qualified for the supported build (only local failures before any byte is
//! written are known-unsent), and silence is the ordinary `written_no_receipt`. Receipts that race the first one are
//! kept in order: a `held` followed by a terminal receipt inside the same
//! window settles on the terminal one (`delivered` accepted, any negative
//! unknown), so the second is never lost to the window's single waiter.
//! Contradictory receipts in one window (a different status after the first
//! terminal one, such as `delivered` then `held`) are an unknown outcome as
//! well. Nothing is retried automatically, and a delivery arriving later on
//! another connection after a negative was settled is ignored (the callback
//! is closed), leaving the unknown outcome and its incident.
//! Later receipts are recorded straight
//! into core: release after hold is acceptance; any negative after a hold
//! is an unknown outcome (no proof the loaded native classification means
//! no context acceptance). A written-without-receipt hand-off is
//! reconciled against the addressed session's own native transcript: only
//! a peer-origin user entry of that session naming this attempt's own
//! callback (`origin.from`) and containing the exact manifest is evidence
//! (context observed). A `queue-operation` `enqueue` carries no attempt
//! identity (the same manifest is re-sent on a retry), so it is not
//! evidence. Shapes observed on Claude 2.1.296; no message id is assumed in
//! the transcript. Absent evidence never retries. A daemon restart forgets
//! callbacks: core's recheck deadlines turn those attempts into retained
//! incidents, never replays.

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bridge_core::dispatch::{AttemptRecord, Attestation, DispatchCarrier, Outcome};
use bridge_core::framing::MAX_FRAMED_BYTES;
use bridge_core::service::{current_unix_millis, log_event};
use bridge_core::{Harness, NativeAddress};
use serde_json::{Value, json};

use crate::os;
use crate::registry::{MessageCandidate, RecipientBinding, Registry};
use crate::server::{Custody, DeliveryRef, DeliverySink, LocalDelivery, lock_registry};

/// Largest manifest this carrier writes in one inbox message, in bytes.
///
/// This is Bridge's own bound, the core framing bound ([`MAX_FRAMED_BYTES`]),
/// not a measured native inbox limit: core never renders a larger manifest, so
/// every manifest core admits and frames (including an advertised 16 KiB body,
/// wrapped verbatim) is eligible for one bounded inbox hand-off; the same
/// bound already guards the owner and desktop routes. Whether a native receiver
/// accepts a message that large is a separate live qualification, not implied
/// here. An over-bound manifest is a permanent refusal before any byte is
/// written, never truncated.
pub const MAX_MESSAGE_BYTES: usize = MAX_FRAMED_BYTES;

/// Largest descriptor or key file read, in bytes.
const MAX_DESCRIPTOR_BYTES: u64 = 16 * 1024;

/// Most descriptor files scanned per send.
const MAX_DESCRIPTORS: usize = 512;

/// Largest receipt frame, in bytes.
const MAX_RECEIPT_BYTES: u64 = 4096;

/// Default bound of per-attempt callback sockets live at once (see
/// [`ClaudeTiming::max_callbacks`]).
const MAX_CALLBACKS: usize = 64;

/// Largest transcript tail searched for a closure marker, in bytes.
const MAX_TRANSCRIPT_TAIL: u64 = 8 << 20;

/// Timing of the Claude carrier.
#[derive(Debug, Clone, Copy)]
pub struct ClaudeTiming {
    /// How long `send` waits for a first receipt.
    pub receipt_wait: Duration,
    /// Recheck horizon of a held hand-off, in milliseconds.
    pub held_recheck_ms: u64,
    /// Deadline for positive closure of a written-without-receipt
    /// hand-off, in milliseconds.
    pub receipt_deadline_ms: u64,
    /// Most per-attempt callback sockets (unsettled hand-offs) live at
    /// once. While all are in use, attestation holds the recipient
    /// visibly, so no attempt is reserved or consumed until a slot frees.
    pub max_callbacks: usize,
    /// Period of the background pass (transcript closure, expiry and the
    /// withdrawn-capability re-check).
    pub close_interval: Duration,
}

impl Default for ClaudeTiming {
    /// 1.5 s first-receipt window, 10 min held recheck, 5 min closure, 64
    /// callback slots, 2 s background pass.
    fn default() -> Self {
        ClaudeTiming {
            receipt_wait: Duration::from_millis(1_500),
            held_recheck_ms: 10 * 60_000,
            receipt_deadline_ms: 5 * 60_000,
            max_callbacks: MAX_CALLBACKS,
            close_interval: Duration::from_secs(2),
        }
    }
}

/// What one in-flight hand-off waits for.
#[derive(Debug)]
enum Waiting {
    /// `send` is inside its receipt window.
    First(Sender<FirstObservation>),
    /// Held natively; a later release or drop is expected until the
    /// recheck horizon `until_ms` (Unix epoch ms), after which the hub
    /// forgets it (core raises the overdue incident).
    Held {
        /// Recheck horizon.
        until_ms: u64,
    },
    /// Written without a receipt; closure by late receipt or transcript.
    NoReceipt {
        /// The exact manifest text.
        manifest: String,
        /// The session transcript, when the hooks reported one.
        transcript: Option<PathBuf>,
        /// The addressed native session id (transcript entries must match).
        session: String,
        /// This hand-off's own `from` value (`uds:<per-attempt callback>`);
        /// a peer entry must name it to count as this attempt's delivery.
        from: String,
        /// Closure deadline (Unix epoch ms).
        deadline_ms: u64,
    },
}

/// Evidence returned to the active send for arbitration under the pending lock.
enum FirstObservation {
    /// Verified native callback status.
    Receipt(String),
    /// Exact transcript input was observed after the write.
    Transcript,
}

/// Exact transcript target for the fast observation during the callback window.
struct EarlyTranscript {
    /// Owned transcript path.
    path: PathBuf,
    /// Attested session identity.
    session: String,
    /// Per-attempt peer origin.
    from: String,
    /// Frozen manifest.
    manifest: String,
}

/// Transcript identity and change indicators used to skip unchanged tails.
type TranscriptStamp = (u64, u64, u64, i64, i64, i64, i64);

/// Evidence detail shared by immediate and reconciled transcript observations.
const TRANSCRIPT_EVIDENCE: &str = "native transcript of the attested session holds this attempt's peer message (origin from its own callback) containing the exact manifest as conversation input";

/// Confirms that a transcript result still belongs to the same no-receipt state.
fn same_no_receipt(waiting: &Waiting, manifest: &str, from: &str, deadline_ms: u64) -> bool {
    matches!(
        waiting,
        Waiting::NoReceipt {
            manifest: current,
            from: origin,
            deadline_ms: deadline,
            ..
        } if current == manifest && origin == from && *deadline == deadline_ms
    )
}

/// One correlated hand-off.
struct Pending {
    /// Original source and fence for late outcomes and evidence.
    delivery: DeliveryRef,
    /// Frozen recipient proof; late receipts revalidate the exact process,
    /// executable and store without requiring its old lifecycle to stay current.
    recipient: Arc<MessageCandidate>,
    /// What it waits for.
    waiting: Waiting,
    /// Populated only after the native write succeeded.
    early: Option<Arc<EarlyTranscript>>,
    /// File state before the last early scan. Refresh on append, replacement or truncation.
    scanned: Option<TranscriptStamp>,
    /// Immediate closure checks left after entering no-receipt reconciliation.
    close_checks: u8,
    /// Successful write time for receipt latency.
    written: Option<crate::timing::Write>,
}

/// A bound callback socket path and its inode identity `(dev, ino)`.
type BoundCallback = (PathBuf, (u64, u64));

/// Callback listeners and correlation shared by the carrier and its
/// background threads.
struct Hub {
    /// Original-source routing for bindings and late outcomes.
    delivery: Arc<dyn DeliverySink>,
    /// Coalesced work notification for the transcript closer.
    wake: mpsc::SyncSender<()>,
    /// In-flight hand-offs by message id.
    pending: Mutex<HashMap<String, Pending>>,
    /// Per-attempt callback socket path and its bound inode `(dev, ino)`,
    /// keyed by the attempt's message id; the inode lets cleanup remove
    /// only sockets this hub bound. Bounded by `max_callbacks`.
    callbacks: Mutex<HashMap<String, BoundCallback>>,
    /// Bound of `callbacks` ([`ClaudeTiming::max_callbacks`]).
    max_callbacks: usize,
    /// Recheck horizon of a held hand-off in milliseconds
    /// ([`ClaudeTiming::held_recheck_ms`]); used by every path that holds,
    /// first-window or late.
    held_recheck_ms: u64,
    /// Serializes message capability changes (dispatch attestation and the
    /// periodic sweep), so an observation and its core record and registry
    /// commit are never interleaved with another change. Taken before, and
    /// never while holding, the registry or custody lock.
    sync: Mutex<()>,
    /// This user's uid.
    uid: u32,
    /// Random per-process secret (from the OS) that makes message ids and
    /// callback names unguessable.
    secret: [u8; 32],
}

/// One `later` frame to write.
#[derive(Clone, Copy)]
struct Frame<'a> {
    /// Inbox socket of the recipient.
    socket: &'a Path,
    /// Frozen recipient proof that must still own the connected socket.
    recipient: &'a MessageCandidate,
    /// The recipient's own peer token (never logged).
    token: &'a str,
    /// Recipient session id.
    session: &'a str,
    /// Attempt message id.
    msg_id: &'a str,
    /// This attempt's own callback socket.
    from: &'a Path,
    /// Exact manifest text.
    manifest: &'a str,
    /// Absolute hand-off deadline in Unix epoch milliseconds.
    deadline_ms: u64,
}

/// The Claude `later` message carrier.
pub struct ClaudeLaterCarrier {
    /// The protected registry.
    registry: Arc<Mutex<Registry>>,
    /// Shared correlation state.
    hub: Arc<Hub>,
    /// Timing.
    timing: ClaudeTiming,
    /// Whether an owner that advertises active input may take urgent messages
    /// for a running recipient. Off unless [`Self::with_active_input`] is used.
    active_input: bool,
}

/// Reads an owned, regular, bounded JSON object (never through a symlink).
fn owned_json(path: &Path, uid: u32) -> Option<serde_json::Map<String, Value>> {
    owned_record(path, uid).map(|(map, _)| map)
}

/// Reads one bounded owned descriptor and returns the metadata of the exact
/// file read. Concurrent writes, renames and symlinks invalidate the sample.
fn owned_record(
    path: &Path,
    uid: u32,
) -> Option<(serde_json::Map<String, Value>, std::fs::Metadata)> {
    let before = std::fs::symlink_metadata(path).ok()?;
    if !before.is_file() || before.uid() != uid || before.len() > MAX_DESCRIPTOR_BYTES {
        return None;
    }
    let mut file = std::fs::File::open(path).ok()?;
    let stamp = |m: &std::fs::Metadata| (m.dev(), m.ino(), m.ctime(), m.ctime_nsec());
    let opened = file.metadata().ok()?;
    if stamp(&before) != stamp(&opened) {
        return None;
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_DESCRIPTOR_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 != opened.len()
        || stamp(&opened) != stamp(&std::fs::symlink_metadata(path).ok()?)
    {
        return None;
    }
    let map = serde_json::from_slice(&bytes).ok()?;
    Some((map, opened))
}

/// Sorted entries of the store's session registry that satisfy `keep`, at
/// most `MAX_DESCRIPTORS`.
///
/// `keep` is a name-only test applied while listing, before the bound, so
/// unrelated entries of a wide store can never push a wanted file out of
/// the bounded window; no file is opened here. Listing is one directory
/// pass (ponytail: O(entries) names, no I/O per entry; a per-process
/// subdirectory in the harness layout would make it O(1)).
fn registry_entries(store: &Path, keep: impl Fn(&Path) -> bool) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(store.join("sessions"))
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .filter(|path| keep(path))
                .collect()
        })
        .unwrap_or_default();
    paths.sort();
    paths.truncate(MAX_DESCRIPTORS);
    paths
}

/// Current native Claude session facts used only for recipient discovery.
/// No token, socket or caller authority is imported from this view.
#[derive(Debug)]
pub(crate) struct SessionHint {
    /// Native descriptor process id, still independently checked against the OS.
    pub pid: u32,
    /// Positive native idle/busy status; unknown or waiting descriptors cannot bootstrap.
    pub lifecycle: bridge_core::dispatch::Lifecycle,
    /// Descriptor modification time as Unix `(seconds, nanoseconds)`; predating a
    /// process start refuses PID reuse (see `os::clock` for when that is provable).
    pub written_at: (i64, i64),
}

/// Finds an owner-owned bounded native descriptor naming exactly `session` in
/// `store`. Only current interactive Claude sessions can bootstrap a recipient.
/// Returns no caller identity or credentials; registry must check UID, process
/// incarnation, marked-harness executable and native store before trusting it.
/// Unknown/approval statuses remain held, and files cannot make a PID live.
pub(crate) fn session_hint(store: &Path, session: &str, uid: u32) -> Option<SessionHint> {
    registry_entries(store, |p| p.extension().is_some_and(|x| x == "json"))
        .into_iter()
        .find_map(|path| {
            let (map, metadata) = owned_record(&path, uid)?;
            interactive_hint(&map, session, &metadata)
        })
}

/// Extracts a positive native lifecycle and its descriptor timestamp for the exact session.
fn interactive_hint(
    map: &serde_json::Map<String, Value>,
    session: &str,
    metadata: &std::fs::Metadata,
) -> Option<SessionHint> {
    if map.get("sessionId")?.as_str()? != session || map.get("kind")?.as_str()? != "interactive" {
        return None;
    }
    let pid = u32::try_from(map.get("pid")?.as_u64()?)
        .ok()
        .filter(|p| *p > 0)?;
    let lifecycle = match map.get("status").and_then(Value::as_str) {
        Some("idle") => bridge_core::dispatch::Lifecycle::Inactive,
        Some("busy") => bridge_core::dispatch::Lifecycle::Active,
        _ => return None,
    };

    let written_at = (metadata.mtime(), metadata.mtime_nsec());
    Some(SessionHint {
        pid,
        lifecycle,
        written_at,
    })
}

/// Selects the unique live, canonical per-PID descriptor for this exact session.
/// Only JSON candidates count toward the bound. Incomplete files and stale
/// descriptors are skipped. Conflicting fresh owners keep the route closed.
#[cfg(target_os = "linux")]
pub(crate) fn replacement_inbox(
    store: &Path,
    session: &str,
    uid: u32,
) -> Result<(PathBuf, SessionHint), String> {
    use crate::registry::recovery::{NO_SOCKET, UNVERIFIED};
    let dir = store.join("sessions");
    if dir.canonicalize().ok().as_ref() != Some(&dir) {
        return Err(NO_SOCKET.into());
    }
    let meta = std::fs::metadata(&dir).map_err(|_| NO_SOCKET)?;
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o022 != 0 {
        return Err(UNVERIFIED.into());
    }
    let mut found = None;
    let mut count = 0;
    for entry in std::fs::read_dir(dir).map_err(|_| NO_SOCKET)? {
        let path = entry.map_err(|_| UNVERIFIED)?.path();
        if path.extension().and_then(|x| x.to_str()) != Some("json") {
            continue;
        }
        count += 1;
        if count > MAX_DESCRIPTORS {
            return Err(UNVERIFIED.into());
        }
        let Some(pid) = path
            .file_stem()
            .and_then(|s| s.to_str()?.parse::<u32>().ok())
        else {
            continue;
        };
        let Some((map, metadata)) = owned_record(&path, uid) else {
            continue;
        };
        if map.get("sessionId").and_then(Value::as_str) != Some(session) {
            continue;
        }
        let Some(facts) = os::process_facts(pid) else {
            continue;
        };
        if !crate::registry::descriptor_written_after_start(
            &facts,
            (metadata.mtime(), metadata.mtime_nsec()),
        ) {
            continue;
        }
        let Some(hint) = interactive_hint(&map, session, &metadata) else {
            continue;
        };
        let Some(socket) = map
            .get("messagingSocketPath")
            .and_then(Value::as_str)
            .filter(|path| Path::new(path).is_absolute())
        else {
            continue;
        };
        if found.is_some() || metadata.mode() & 0o022 != 0 || hint.pid != pid {
            return Err(UNVERIFIED.into());
        }
        found = Some((PathBuf::from(socket), hint));
    }
    found.ok_or_else(|| NO_SOCKET.into())
}

/// What the session descriptor of the attested harness process says about
/// its native inbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboxState {
    /// The descriptor names an absolute inbox socket.
    Socket(PathBuf),
    /// The descriptor of exactly this session and PID exists but advertises
    /// no inbox: the loaded harness runs with messaging disabled (Claude
    /// 2.1.296 writes such a descriptor in a restricted session, where it
    /// ignores `--messaging-socket-path`). Positive runtime disablement.
    Disabled,
    /// No descriptor of this session and PID (not written yet, or the
    /// process is gone): transient or unknown, never "disabled" and never
    /// inactive.
    Absent,
}

/// Reads the inbox state of `session` owned by exactly `pid` from the
/// store's session registry (owned, regular, bounded files only).
///
/// Claude 2.1.296 writes one descriptor per process at
/// `<store>/sessions/<pid>.json`; that exact file is read first, so the
/// supported layout costs one bounded file read and is never starved by
/// other descriptors in a wide store. Only when it is missing, or does not
/// name exactly this session and PID, does the bounded legacy scan look for
/// a descriptor under another name (at most `MAX_DESCRIPTORS` JSON files
/// in sorted order). Nothing found is [`InboxState::Absent`].
pub fn inbox_state(store: &Path, session: &str, pid: u32, uid: u32) -> InboxState {
    let direct = store.join("sessions").join(format!("{pid}.json"));
    if let Some(state) = descriptor_state(&direct, session, pid, uid) {
        return state;
    }
    registry_entries(store, |path| {
        path.extension().is_some_and(|ext| ext == "json") && *path != direct
    })
    .into_iter()
    .find_map(|path| descriptor_state(&path, session, pid, uid))
    .unwrap_or(InboxState::Absent)
}

/// The inbox state one descriptor file gives for `session` and `pid`.
///
/// Returns `None` when the file is not an owned (`uid`), regular, bounded
/// JSON object naming exactly that session and PID. A named absolute
/// `messagingSocketPath` is [`InboxState::Socket`]; a missing or null one
/// is positive disablement; any other value is malformed and only
/// [`InboxState::Absent`] (never a disablement).
fn descriptor_state(path: &Path, session: &str, pid: u32, uid: u32) -> Option<InboxState> {
    let map = owned_json(path, uid)?;
    let matches = map.get("sessionId").and_then(Value::as_str) == Some(session)
        && map.get("pid").and_then(Value::as_u64) == Some(u64::from(pid));
    matches.then(|| match map.get("messagingSocketPath") {
        Some(Value::String(socket)) if Path::new(socket).is_absolute() => {
            InboxState::Socket(PathBuf::from(socket))
        }
        None | Some(Value::Null) => InboxState::Disabled,
        Some(_) => InboxState::Absent,
    })
}

/// Reads the recipient process's own peer token (never logged).
///
/// Only `<pid>.*.key` entries of exactly `pid` are candidates (selected by
/// name before the `MAX_DESCRIPTORS` bound, so a wide store cannot hide
/// them) and each must pass [`owned_json`]: an owned, regular, bounded
/// file, never a symlink. A token of another process is never read. No
/// candidate or no valid token is `None`.
fn peer_token(store: &Path, pid: u32, uid: u32) -> Option<String> {
    let prefix = format!("{pid}.");
    registry_entries(store, |path| {
        path.extension().is_some_and(|ext| ext == "key")
            && path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with(&prefix))
    })
    .into_iter()
    .find_map(|path| {
        owned_json(&path, uid)?
            .get("peerToken")?
            .as_str()
            .filter(|token| !token.is_empty() && token.len() <= 4096)
            .map(String::from)
    })
}

/// Parses one receipt line correlated to an attempt message id.
fn receipt(line: &str) -> Option<(String, String)> {
    let frame: Value = serde_json::from_str(line).ok()?;
    if frame.get("type")?.as_str()? != "control"
        || frame.get("action")?.as_str()? != "peer_message_status"
    {
        return None;
    }
    let status = frame.get("status")?.as_str()?;
    if !matches!(
        status,
        "held" | "delivered" | "denied" | "expired" | "refused" | "dropped"
    ) {
        return None;
    }
    Some((
        frame.get("orig_msg_id")?.as_str()?.to_string(),
        status.to_string(),
    ))
}

impl Hub {
    /// Binds this hand-off's own callback socket in the inbox directory and
    /// starts its listener.
    ///
    /// One socket per attempt (named from this hub's secret and the
    /// attempt's message id) makes the native peer origin
    /// (`from = "uds:<path>"`) an attempt identity: transcript entries from
    /// any other attempt, including an earlier attempt of the same event
    /// with the same manifest, can never match this one. The listener only
    /// routes receipts naming this attempt's message id and stops once the
    /// attempt is released. At most `max_callbacks` are live at once;
    /// attestation holds before that bound is reached
    /// ([`Hub::callback_capacity`]), so the error here is only a defence.
    fn callback_for_attempt(
        self: &Arc<Self>,
        directory: &Path,
        msg_id: &str,
    ) -> std::io::Result<PathBuf> {
        let mut callbacks = self.callbacks.lock().unwrap_or_else(|p| p.into_inner());
        if callbacks.len() >= self.max_callbacks {
            return Err(std::io::Error::other("callback capacity reached"));
        }
        let name = format!("{}.sock", &self.derive(&format!("callback:{msg_id}"))[..12]);
        let path = directory.join(name);
        let listener = UnixListener::bind(&path)?;
        listener.set_nonblocking(true)?;
        let bound = std::fs::symlink_metadata(&path)?;
        callbacks.insert(
            msg_id.to_string(),
            (path.clone(), (bound.dev(), bound.ino())),
        );
        drop(callbacks);
        let hub = Arc::downgrade(self);
        let expected = msg_id.to_string();
        std::thread::Builder::new()
            .name("bridge-claude-callback".into())
            .spawn(move || {
                while let Some(hub) = hub.upgrade() {
                    if !hub
                        .callbacks
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .contains_key(&expected)
                    {
                        break;
                    }
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            hub.accept_receipt(stream, &expected);
                        }
                        Err(_) => {
                            drop(hub);
                            std::thread::sleep(Duration::from_millis(50));
                        }
                    }
                }
            })?;
        Ok(path)
    }

    /// Unlinks one bound callback socket, only while the path is still the
    /// exact inode it bound (a replacement is never touched).
    fn unlink(bound: &BoundCallback) {
        let (path, identity) = bound;
        if std::fs::symlink_metadata(path)
            .is_ok_and(|metadata| (metadata.dev(), metadata.ino()) == *identity)
        {
            let _ = std::fs::remove_file(path);
        }
    }

    /// Forgets one hand-off: its pending entry and its callback socket (the
    /// listener stops on its next poll). Must not be called while holding
    /// the pending or callbacks lock.
    ///
    /// Returns whether this call removed the pending entry, so of two
    /// concurrent closers only one records the hand-off's outcome.
    fn release(&self, msg_id: &str) -> bool {
        let removed = self
            .pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(msg_id)
            .is_some();
        let bound = self
            .callbacks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(msg_id);
        if let Some(bound) = bound {
            Hub::unlink(&bound);
        }
        removed
    }

    /// Expires a still-overdue callback and releases its coordinator ticket.
    fn expire_callback(&self, msg_id: &str, now: u64) {
        let delivery = {
            let mut pending = self.pending.lock().unwrap_or_else(|p| p.into_inner());
            let expired = pending
                .get(msg_id)
                .is_some_and(|entry| match &entry.waiting {
                    Waiting::Held { until_ms } => now > *until_ms,
                    Waiting::NoReceipt { deadline_ms, .. } => now > *deadline_ms,
                    Waiting::First(_) => false,
                });
            if expired {
                pending.remove(msg_id).map(|entry| entry.delivery)
            } else {
                None
            }
        };
        if let Some(delivery) = delivery {
            self.release(msg_id);
            if self.delivery.callback_closed(&delivery).is_err() {
                log_event("warn", "claude_callback_close_unrecorded", &[]);
            }
        }
    }

    /// Takes only the unchanged no-receipt entry observed by a transcript scan.
    fn take_observed(
        &self,
        msg_id: &str,
        delivery: &DeliveryRef,
        manifest: &str,
        from: &str,
        deadline_ms: u64,
    ) -> bool {
        let taken = {
            let mut pending = self.pending.lock().unwrap_or_else(|p| p.into_inner());
            let unchanged = pending.get(msg_id).is_some_and(|entry| {
                entry.delivery == *delivery
                    && same_no_receipt(&entry.waiting, manifest, from, deadline_ms)
            });
            unchanged.then(|| pending.remove(msg_id)).flatten()
        };
        if let Some(entry) = taken {
            self.release(msg_id);
            if let Some(written) = entry.written {
                written.receipt_kind("context_observed");
            }
            true
        } else {
            false
        }
    }

    /// Whether a callback slot is free for the next hand-off; when all
    /// `max_callbacks` are in use, first releases held hand-offs past their
    /// recheck horizon ([`Hub::expire`]: memory only, no transcript or other
    /// file read, so
    /// this check stays cheap on every attestation; positive transcript
    /// closure stays with the background pass).
    ///
    /// Only the dispatching carrier binds callbacks, after its own
    /// attestation, and every other path only releases them, so a slot free
    /// here is still free at the following `send`.
    ///
    /// # Errors
    ///
    /// Every slot is held by an unsettled hand-off: a transient
    /// attestation hold (core records it visibly; no attempt is reserved or
    /// consumed, the payload stays pending).
    fn callback_capacity(&self) -> Result<(), String> {
        let full = || {
            self.callbacks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .len()
                >= self.max_callbacks
        };
        if full() {
            self.expire(current_unix_millis());
        }
        if full() {
            return Err(format!(
                "all {} native callback slots are held by unsettled hand-offs (transient; no attempt consumed)",
                self.max_callbacks
            ));
        }
        Ok(())
    }

    /// Releases, in memory only, the held hand-offs past their recheck
    /// horizon at `now` (Unix epoch ms); core keeps their recheck deadlines
    /// and raises the incidents. Reads no file.
    ///
    /// Written-without-receipt hand-offs are deliberately left to the
    /// background pass ([`Hub::close_pass`]), which reads the transcript
    /// before releasing one past its deadline, so evidence appended after
    /// the previous pass, even across the deadline, is still recorded. Their
    /// slots free on a following transcript-first pass: the delay between
    /// passes is [`ClaudeTiming::close_interval`] (2 s by default), plus
    /// the time spent scanning transcripts. Meanwhile the recipient stays
    /// held at attestation with no attempt reserved.
    fn expire(&self, now: u64) {
        let expired: Vec<String> = self
            .pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter_map(|(id, entry)| match &entry.waiting {
                Waiting::Held { until_ms } if now > *until_ms => Some(id.clone()),
                _ => None,
            })
            .collect();
        for id in expired {
            self.expire_callback(&id, now);
        }
    }

    /// Records an attestation with a changed capability in core; returns
    /// whether core stored it (a refusal or unattached custody is logged).
    fn observe(&self, attestation: &Attestation) -> bool {
        let stored = self
            .delivery
            .observe_binding(attestation, current_unix_millis())
            .is_ok();
        if !stored {
            log_event("warn", "claude_capability_change_unrecorded", &[]);
        }
        stored
    }

    /// Brings the message capability of `recipient` in line with what its
    /// attested harness process's session descriptor says now, under the
    /// registry snapshot `snapshot`.
    ///
    /// A positively disabled inbox withdraws message; an inbox advertised
    /// later by the same session and incarnation (native late binding)
    /// restores it, never beyond the harness policy's grant. A change
    /// is recorded in core first and applied to the registry only after
    /// that succeeded, so registry and core never disagree in the granting
    /// direction and a failed core write is simply retried by the next
    /// check (dispatch attestation or [`Hub::refresh_withdrawn`]). The
    /// registry commit re-checks the snapshot's epoch and incarnation, so
    /// an observation of a replaced incarnation never changes the renewed
    /// binding. Serialized by `sync`; the registry and custody locks are
    /// never held together.
    ///
    /// Returns the changed attestation, or `None` when nothing changed.
    ///
    /// # Errors
    ///
    /// Transient holds, never a capability verdict: no descriptor of this
    /// session and PID yet (or a malformed one), the change could not be
    /// recorded in core yet, or the binding was renewed or retired since
    /// the snapshot.
    fn sync_message(
        &self,
        registry: &Mutex<Registry>,
        recipient: &NativeAddress,
        snapshot: &RecipientBinding,
    ) -> Result<Option<Attestation>, String> {
        let _serial = self.sync.lock().unwrap_or_else(|p| p.into_inner());
        let message = match inbox_state(
            &snapshot.store,
            &recipient.native_session_id,
            snapshot.harness.0,
            self.uid,
        ) {
            InboxState::Socket(_) => true,
            InboxState::Disabled => false,
            InboxState::Absent => {
                return Err(
                    "the recipient has not advertised its native inbox yet (transient, not inactive)"
                        .into(),
                );
            }
        };
        let change = lock_registry(registry).message_change(recipient, snapshot, message)?;
        let Some(change) = change else {
            return Ok(None);
        };
        if !self.observe(&change) {
            return Err(
                "the message capability change could not be recorded in core yet (transient; retried)"
                    .into(),
            );
        }
        lock_registry(registry).commit_message(recipient, snapshot, message)?;
        log_event(
            "info",
            if message {
                "claude_message_restored"
            } else {
                "claude_message_withdrawn"
            },
            &[("recipient", &recipient.to_canonical_string())],
        );
        Ok(Some(change))
    }

    /// Re-checks every live Claude binding whose message capability was
    /// withdrawn although the harness policy grants it, independent of pending
    /// work: while message is withdrawn, publications refuse before
    /// acceptance, so no dispatch would ever re-attest the recipient. A late
    /// inbox restores message here (recorded in core first); a still
    /// disabled or absent inbox, a gone process or a failed core write
    /// leaves the binding for the next pass.
    fn refresh_withdrawn(&self, registry: &Mutex<Registry>) {
        let withdrawn = lock_registry(registry).message_withdrawn(Harness::CLAUDE_CODE);
        for address in withdrawn {
            let attested = lock_registry(registry).attest_recipient(&address);
            if let Ok((_, snapshot)) = attested {
                let _ = self.sync_message(registry, &address, &snapshot);
            }
        }
    }

    /// Removes every callback socket this hub bound (exact inodes only) and
    /// stops their listeners.
    fn remove_callbacks(&self) {
        let drained: Vec<BoundCallback> = self
            .callbacks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .drain()
            .map(|(_, bound)| bound)
            .collect();
        for bound in &drained {
            Hub::unlink(bound);
        }
    }

    /// Derives an unguessable per-purpose value from this hub's secret.
    fn derive(&self, purpose: &str) -> String {
        let mut material = self.secret.to_vec();
        material.extend_from_slice(purpose.as_bytes());
        crate::server::sha256_hex(&material)
    }

    /// Reads one bounded receipt connection on the callback of `expected`
    /// (one attempt's message id) and routes it.
    ///
    /// The sender's kernel identity is read before anything else. A sender
    /// whose identity is unreadable (already closed) or of another user is
    /// ignored without reading: a receipt never counts without the
    /// exact recipient incarnation, executable and store. Receipts naming any
    /// other message id are ignored. Missing current identity leaves the existing
    /// uncertain hand-off unresolved; it never proves that nothing was written.
    fn accept_receipt(&self, stream: UnixStream, expected: &str) {
        let peer = match os::peer_identity(&stream) {
            Ok(peer) if peer.uid == self.uid => peer,
            Ok(_) => return,
            Err(_) => {
                log_event(
                    "warn",
                    "claude_receipt_unverifiable",
                    &[("reason", "sender identity unreadable; receipt ignored")],
                );
                return;
            }
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut text = String::new();
        if (&stream)
            .take(MAX_RECEIPT_BYTES + 1)
            .read_to_string(&mut text)
            .is_err()
            || text.len() as u64 > MAX_RECEIPT_BYTES
        {
            return;
        }
        let statuses: Vec<String> = text
            .lines()
            .filter_map(receipt)
            .filter(|(msg_id, _)| msg_id == expected)
            .map(|(_, status)| status)
            .collect();
        self.route_batch(expected, &statuses, peer.pid);
    }

    /// Routes the receipts of one connection, in order, as one step.
    ///
    /// While `send` is inside its window all of them are queued for it
    /// under one hold of the pending lock, so frames that arrived together
    /// are always seen together (and judged by `send` as one window).
    /// Otherwise each goes through [`Hub::route`] separately.
    fn route_batch(&self, msg_id: &str, statuses: &[String], pid: u32) {
        let recipient = {
            let pending = self.pending.lock().unwrap_or_else(|p| p.into_inner());
            let Some(entry) = pending.get(msg_id) else {
                return;
            };
            Arc::clone(&entry.recipient)
        };
        if !recipient
            .validate()
            .is_ok_and(|(_, binding)| binding.harness.0 == pid)
        {
            return;
        }
        {
            let mut pending = self.pending.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = pending.get_mut(msg_id)
                && Arc::ptr_eq(&recipient, &entry.recipient)
                && let Waiting::First(sender) = &entry.waiting
            {
                for status in statuses {
                    let _ = sender.send(FirstObservation::Receipt(status.clone()));
                }
                return;
            }
        }
        for status in statuses {
            self.route(msg_id, status, &recipient);
        }
    }

    /// Routes one correlated receipt after [`Hub::route_batch`] revalidated the
    /// sender against this exact frozen recipient proof outside the pending lock.
    ///
    /// While `send` is inside its window the status is queued for it (under
    /// the pending lock, in arrival order; [`Hub::route_batch`] queues a
    /// whole connection at once); afterwards a `delivered` is
    /// acceptance, a `held` after silence holds until
    /// [`ClaudeTiming::held_recheck_ms`] from now, and any other status is
    /// an unknown outcome.
    fn route(&self, msg_id: &str, status: &str, recipient: &Arc<MessageCandidate>) {
        let mut pending = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        let Some(entry) = pending.get_mut(msg_id) else {
            return;
        };
        if !Arc::ptr_eq(recipient, &entry.recipient) {
            return;
        }
        let late = match &entry.waiting {
            Waiting::First(sender) => {
                let _ = sender.send(FirstObservation::Receipt(status.to_string()));
                return;
            }
            Waiting::Held { .. } | Waiting::NoReceipt { .. } => match status {
                "delivered" => Outcome::NativeAccepted {
                    evidence: format!("late native receipt delivered for {msg_id}"),
                },
                "held" if matches!(entry.waiting, Waiting::NoReceipt { .. }) => {
                    let recheck_ms = current_unix_millis().saturating_add(self.held_recheck_ms);
                    entry.waiting = Waiting::Held {
                        until_ms: recheck_ms,
                    };
                    Outcome::NativeHeld { recheck_ms }
                }
                "held" => return,
                other => Outcome::OutcomeUnknown {
                    reason: format!(
                        "native {other} after a possible hand-off; no proof of no context acceptance"
                    ),
                },
            },
        };
        let delivery = entry.delivery.clone();
        let written = entry.written;
        let settled = !matches!(late, Outcome::NativeHeld { .. });
        drop(pending);
        if settled && !self.release(msg_id) {
            return;
        }
        if let Some(written) = written {
            written.receipt(&late);
        }
        self.record(&delivery, late);
    }

    /// Routes a late outcome to its original source without holding the pending lock.
    fn record(&self, delivery: &DeliveryRef, outcome: Outcome) {
        if self
            .delivery
            .record_outcome(delivery, outcome, current_unix_millis())
            .is_err()
        {
            log_event("warn", "claude_late_outcome_unrecorded", &[]);
        }
    }

    /// Checks active writes before bulk reconciliation and signals only the matching send.
    ///
    /// While a callback window is open, cheap metadata checks notice transcript appends.
    /// A changed tail is parsed by the same bounded, exact-origin matcher as recovery.
    fn observe_first(&self) -> bool {
        let candidates: Vec<_> = self
            .pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter_map(|(id, entry)| {
                entry
                    .early
                    .as_ref()
                    .map(|proof| (id.clone(), Arc::clone(proof), entry.scanned))
            })
            .collect();
        let mut follow_up = false;
        for (id, proof, scanned) in candidates {
            let stamp = std::fs::symlink_metadata(&proof.path).ok().map(|meta| {
                (
                    meta.dev(),
                    meta.ino(),
                    meta.len(),
                    meta.mtime(),
                    meta.mtime_nsec(),
                    meta.ctime(),
                    meta.ctime_nsec(),
                )
            });
            let found = stamp.is_some()
                && stamp != scanned
                && transcript_has_handoff(
                    &proof.path,
                    &proof.manifest,
                    self.uid,
                    &proof.session,
                    &proof.from,
                );
            let mut pending = self.pending.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = pending.get_mut(&id)
                && entry
                    .early
                    .as_ref()
                    .is_some_and(|current| Arc::ptr_eq(current, &proof))
                && let Waiting::First(sender) = &entry.waiting
            {
                if found {
                    entry.early = None;
                    let _ = sender.send(FirstObservation::Transcript);
                } else {
                    entry.scanned = stamp;
                    follow_up = true;
                }
            }
        }
        follow_up
    }

    /// One reconciliation pass over this hub's hand-offs.
    ///
    /// A written-without-receipt hand-off settles as context evidence when
    /// the addressed session's own transcript holds a user entry whose
    /// native peer origin is *this attempt's* callback and whose content
    /// contains the exact manifest. The native inbox `enqueue` entry is not
    /// used: it carries only the manifest, which an earlier attempt of the
    /// same event shares. Past its deadline a hand-off is forgotten (core
    /// holds the recheck and raises the incident), as is a held hand-off
    /// past its recheck horizon. Absence never causes a resend.
    fn close_pass(&self, periodic: bool) -> bool {
        let now = current_unix_millis();
        /// One written-without-receipt hand-off copied out of the pending
        /// map, so transcripts are read without holding its lock: message
        /// id, source and attempt fence, exact manifest, transcript path (if reported),
        /// addressed session id, this attempt's own `from`
        /// (`uds:<callback>`) and the closure deadline in Unix milliseconds.
        type Candidate = (
            String,
            DeliveryRef,
            String,
            Option<PathBuf>,
            String,
            String,
            u64,
        );
        let mut expired = Vec::new();
        let candidates: Vec<Candidate> = {
            let mut pending = self.pending.lock().unwrap_or_else(|p| p.into_inner());
            pending
                .iter_mut()
                .filter_map(|(id, entry)| match &entry.waiting {
                    Waiting::NoReceipt {
                        manifest,
                        transcript,
                        session,
                        from,
                        deadline_ms,
                    } if periodic || entry.close_checks > 0 => {
                        entry.close_checks = entry.close_checks.saturating_sub(1);
                        Some((
                            id.clone(),
                            entry.delivery.clone(),
                            manifest.clone(),
                            transcript.clone(),
                            session.clone(),
                            from.clone(),
                            *deadline_ms,
                        ))
                    }
                    Waiting::Held { until_ms } if periodic && now > *until_ms => {
                        expired.push(id.clone());
                        None
                    }
                    _ => None,
                })
                .collect()
        };
        for id in expired {
            self.expire_callback(&id, now);
        }
        let mut follow_up = false;
        for (id, delivery, manifest, transcript, session, from, deadline) in candidates {
            let found = transcript.as_deref().is_some_and(|path| {
                transcript_has_handoff(path, &manifest, self.uid, &session, &from)
            });
            if found && !self.delivery.transcript_closure_ready(&delivery) {
                if now > deadline {
                    self.expire_callback(&id, now);
                } else {
                    // Local dispatch may still be persisting its initial disposition.
                    follow_up |= self
                        .pending
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .get(&id)
                        .is_some_and(|entry| entry.close_checks > 0);
                }
            } else if found && self.take_observed(&id, &delivery, &manifest, &from, deadline) {
                self.record(
                    &delivery,
                    Outcome::ContextObserved {
                        evidence: TRANSCRIPT_EVIDENCE.into(),
                    },
                );
            } else if now > deadline {
                self.expire_callback(&id, now);
            }
        }
        follow_up
    }
}

/// O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC on Linux x86_64.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const TRANSCRIPT_OPEN_FLAGS: i32 = 0x20000 | 0x800 | 0x80000;
/// O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC on Linux ARM64.
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const TRANSCRIPT_OPEN_FLAGS: i32 = 0x8000 | 0x800 | 0x80000;
/// O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC on macOS.
#[cfg(target_os = "macos")]
const TRANSCRIPT_OPEN_FLAGS: i32 = 0x100 | 0x4 | 0x01000000;

/// Whether the bounded tail of an owned transcript file holds positive
/// evidence of one hand-off, using the entry shape Claude 2.1.296 writes for
/// a delivered peer message.
///
/// Matches a `type == "user"` entry with `sessionId == session`,
/// `origin == {kind: "peer", from}` where `from` is this attempt's own
/// callback (`uds:<path>`), and message content (a string or text parts)
/// containing the exact manifest (the native inbox wraps it in its own peer
/// framing). Entries of other sessions, other senders or other attempts,
/// and entries without a peer origin, are no evidence. Unreadable,
/// foreign-owned or non-regular files yield none.
///
/// At most the last `MAX_TRANSCRIPT_TAIL` bytes are read. When the file is
/// longer, the first (possibly partial, possibly split inside a multibyte
/// character) line of that window is skipped, so only whole lines are
/// parsed, including only newline-terminated records. A window with no
/// line break yields none. A line that is exactly at the cut (the byte
/// before the window is a line break) is whole and kept. Each whole line is
/// parsed as strict UTF-8 JSON bytes: a line with malformed UTF-8 is not
/// evidence (it is never repaired into text that could match the
/// manifest), and a suffix of a skipped partial line is never parsed.
pub fn transcript_has_handoff(
    path: &Path,
    manifest: &str,
    uid: u32,
    session: &str,
    from: &str,
) -> bool {
    if manifest.is_empty() {
        return false;
    }
    let Ok(mut file) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(TRANSCRIPT_OPEN_FLAGS)
        .open(path)
    else {
        return false;
    };
    let Ok(metadata) = file.metadata() else {
        return false;
    };
    if !metadata.is_file() || metadata.uid() != uid {
        return false;
    }
    // Read one byte before the tail so a cut exactly on a line start is
    // told from a cut inside a line; everything up to the first newline of
    // that window is a possibly partial line (and possibly a split
    // multibyte character) and is dropped, so the rest is whole lines.
    let start = metadata.len().saturating_sub(MAX_TRANSCRIPT_TAIL + 1);
    let mut bytes = Vec::new();
    if file.seek(SeekFrom::Start(start)).is_err()
        || file
            .take(MAX_TRANSCRIPT_TAIL + 1)
            .read_to_end(&mut bytes)
            .is_err()
    {
        return false;
    }
    if start > 0 {
        let Some(newline) = bytes.iter().position(|&byte| byte == b'\n') else {
            return false;
        };
        bytes.drain(..=newline);
    }
    bytes.split_inclusive(|&byte| byte == b'\n').any(|line| {
        let Some(line) = line.strip_suffix(b"\n") else {
            return false;
        };
        // Strict: a line with any invalid UTF-8 is not JSON, so no byte
        // sequence is ever repaired into manifest text.
        let Ok(entry) = serde_json::from_slice::<Value>(line) else {
            return false;
        };
        if entry.get("type").and_then(Value::as_str) != Some("user")
            || entry.get("sessionId").and_then(Value::as_str) != Some(session)
        {
            return false;
        }
        let origin = &entry["origin"];
        if origin.get("kind").and_then(Value::as_str) != Some("peer")
            || origin.get("from").and_then(Value::as_str) != Some(from)
        {
            return false;
        }
        match &entry["message"]["content"] {
            Value::String(text) => text.contains(manifest),
            Value::Array(parts) => parts.iter().any(|part| {
                part.get("text")
                    .and_then(Value::as_str)
                    .is_some_and(|text| text.contains(manifest))
            }),
            _ => false,
        }
    })
}

impl ClaudeLaterCarrier {
    /// A carrier over `registry` whose late outcomes go to `custody`.
    ///
    /// Starts a background thread that wakes for fresh writes and new
    /// no-receipt attempts. Every [`ClaudeTiming::close_interval`] it also
    /// recovers outstanding work and re-checks withdrawn message capabilities.
    pub fn new(
        registry: Arc<Mutex<Registry>>,
        custody: Arc<dyn Custody>,
        timing: ClaudeTiming,
    ) -> std::io::Result<Self> {
        Self::new_with_delivery(registry, Arc::new(LocalDelivery::new(custody)), timing)
    }

    /// Constructs a carrier that routes observations and late evidence to the supplied sink.
    pub(crate) fn new_with_delivery(
        registry: Arc<Mutex<Registry>>,
        delivery: Arc<dyn DeliverySink>,
        timing: ClaudeTiming,
    ) -> std::io::Result<Self> {
        let uid = os::process_facts(std::process::id())
            .and_then(|facts| facts.uid)
            .ok_or_else(|| std::io::Error::other("own uid unreadable"))?;
        let (wake, work) = mpsc::sync_channel(1);
        let hub = Arc::new(Hub {
            wake,
            delivery,
            pending: Mutex::new(HashMap::new()),
            callbacks: Mutex::new(HashMap::new()),
            max_callbacks: timing.max_callbacks,
            held_recheck_ms: timing.held_recheck_ms,
            sync: Mutex::new(()),
            uid,
            secret: os::random_bytes()?,
        });
        let closer = Arc::downgrade(&hub);
        let swept = Arc::clone(&registry);
        let interval = timing.close_interval;
        std::thread::Builder::new()
            .name("bridge-claude-closure".into())
            .spawn(move || {
                let mut sweep_due = Instant::now();
                while let Some(hub) = closer.upgrade() {
                    let periodic = Instant::now() >= sweep_due;
                    let follow_up = hub.observe_first() | hub.close_pass(periodic);
                    if periodic {
                        hub.refresh_withdrawn(&swept);
                        sweep_due = Instant::now() + interval;
                    }
                    drop(hub);
                    let until_sweep = sweep_due.saturating_duration_since(Instant::now());
                    let wait = if follow_up {
                        until_sweep.min(Duration::from_millis(50))
                    } else {
                        until_sweep
                    };
                    if work
                        .recv_timeout(wait)
                        .is_err_and(|error| error == mpsc::RecvTimeoutError::Disconnected)
                    {
                        break;
                    }
                }
            })?;
        Ok(ClaudeLaterCarrier {
            registry,
            hub,
            timing,
            active_input: false,
        })
    }

    /// Honors owners that advertise active input ([`crate::owner::FEATURES`]).
    /// Without this call every request keeps the plain wake-only form.
    pub fn with_active_input(mut self) -> Self {
        self.active_input = true;
        self
    }

    /// Validates the native owner route of a recipient whose own environment
    /// names an owner socket: the shared message candidate is revalidated
    /// outside the registry lock (exact PID/start, UID, executable and home), the
    /// owner is proven the exact owner-relay direct parent, and
    /// a final locked equality check closes the selection. It needs no inbox
    /// descriptor. Every failure is a hold; there is no fallback to the inbox.
    /// The last value tells whether that owner accepts active input.
    fn owner_route(
        &self,
        recipient: &NativeAddress,
    ) -> Result<(Attestation, RecipientBinding, PathBuf, bool), String> {
        crate::registry::refresh_stale(&self.registry);
        let candidate = { lock_registry(&self.registry).message_candidate(recipient)? };
        let (attestation, binding) = candidate.validate()?;
        if candidate.discovered() {
            return Err("replacement requires a verified native hook".into());
        }
        let socket = crate::owner::locate(
            &self.registry,
            binding.harness,
            binding.peer_incarnation.as_ref(),
        )?
        .ok_or("native owner locator is no longer present")?;
        let active_input = self.active_input
            && crate::owner::accepts_active_input(
                binding.harness,
                binding.peer_incarnation.as_ref(),
            )?;
        lock_registry(&self.registry).message_current(&candidate)?;
        Ok((attestation, binding, socket, active_input))
    }

    /// One native owner hand-off of the frozen manifest for an owner-routed
    /// recipient. The unchanged epoch and a positive idle lifecycle are
    /// required, whatever the requested mode; an active-input attempt is also
    /// handed to an active recipient. A proven epoch/idle change is
    /// deferred without consuming transport retries, as is loss of owner proof. No inbox frame, callback
    /// socket or second route is ever used after this route is selected.
    fn send_owner(
        &self,
        attempt: &AttemptRecord,
        address: &NativeAddress,
        source_uid: Option<u32>,
    ) -> Outcome {
        let (attestation, binding, socket, active_input) = match self.owner_route(address) {
            Ok(found) => found,
            Err(reason) => {
                return Outcome::DeferredKnownUnsent {
                    evidence: format!("native owner route not proven: {reason}"),
                };
            }
        };
        if binding.epoch != attempt.fence.endpoint_epoch
            || !crate::owner::admits(attempt, attestation.lifecycle(), active_input)
        {
            return Outcome::DeferredKnownUnsent {
                evidence: "recipient epoch or idle lifecycle changed before owner hand-off".into(),
            };
        }
        crate::owner::deliver(
            &self.registry,
            &socket,
            binding.harness,
            binding.peer_incarnation.as_ref(),
            Harness::CLAUDE_CODE,
            &crate::owner::Handoff::new(
                attempt,
                &address.native_session_id,
                &owner_call_id(attempt, source_uid),
                &attempt.recipient_text(),
                active_input,
            ),
        )
    }

    /// Writes the authenticated `later` frame of `frame`. On failure
    /// returns the outcome: known-unsent while no byte can have left,
    /// unknown after a partial write. Connect and write share a five-second
    /// cap and the attempt deadline; exact process/executable/store and registry
    /// stamp are revalidated after
    /// connecting, immediately before authenticated native input.
    fn write_frames(&self, frame: &Frame<'_>) -> Result<(), Outcome> {
        let Frame {
            socket,
            recipient,
            token,
            session,
            msg_id,
            from,
            manifest,
            deadline_ms,
        } = *frame;
        let unsent = |evidence: String| Outcome::KnownUnsent { evidence };
        let defer = |evidence: String| Outcome::DeferredKnownUnsent { evidence };
        let limit = Instant::now() + Duration::from_secs(5);
        let budget = remaining_send_time(deadline_ms, limit)
            .ok_or_else(|| unsent("inbox hand-off deadline elapsed".into()))?;
        #[cfg(target_os = "linux")]
        let (mut stream, connected) = os::connect_verified(socket, Instant::now() + budget, false)
            .map_err(|reason| {
                if reason == os::SOCKET_CONTINUITY || reason == "native control socket unavailable"
                {
                    Outcome::DeferredKnownUnsent {
                        evidence: reason.into(),
                    }
                } else {
                    unsent(reason.into())
                }
            })?;
        #[cfg(not(target_os = "linux"))]
        let mut stream = crate::desktop::connect(socket, Instant::now() + budget)
            .map_err(|error| unsent(format!("inbox connect failed: {}", error.kind())))?;
        let peer = os::peer_identity(&stream)
            .map_err(|_| defer("inbox peer identity unreadable".into()))?;
        let (attestation, binding) = recipient
            .validate()
            .map_err(|reason| defer(format!("inbox recipient changed before write: {reason}")))?;
        #[cfg(target_os = "linux")]
        if connected.kernel_incarnation.as_ref().is_none_or(|id| {
            binding
                .peer_incarnation
                .as_ref()
                .is_some_and(|expected| expected != id)
                || os::attempt::kernel_incarnation(peer.pid, peer.uid)
                    .as_ref()
                    .ok()
                    != Some(id)
        }) {
            return Err(defer("inbox peer identity changed".into()));
        }
        if peer.pid != binding.harness.0 || peer.uid != self.hub.uid {
            return Err(defer(
                "inbox endpoint is not the attested harness process".into(),
            ));
        }
        #[cfg(target_os = "linux")]
        if recipient.discovered() {
            let (current_socket, hint) =
                replacement_inbox(&binding.store, session, self.hub.uid).map_err(defer)?;
            if current_socket != socket
                || hint.pid != peer.pid
                || hint.lifecycle != attestation.lifecycle()
                || !os::process_facts(peer.pid).is_some_and(|facts| {
                    crate::registry::descriptor_written_after_start(&facts, hint.written_at)
                })
            {
                return Err(Outcome::DeferredKnownUnsent {
                    evidence: "replacement inbox changed before handoff".into(),
                });
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = attestation;
        let frames = format!(
            "{}\n{}\n",
            json!({"type": "auth", "token": token}),
            json!({
                "type": "user",
                "session_id": session,
                "msg_id": msg_id,
                "from": format!("uds:{}", from.display()),
                "priority": "later",
                "message": {"role": "user", "content": manifest}
            })
        );
        lock_registry(&self.registry)
            .message_current(recipient)
            .map_err(|reason| defer(format!("inbox binding changed before write: {reason}")))?;
        write_before_deadline(&mut stream, frames.as_bytes(), deadline_ms, limit)?;
        let _ = stream.shutdown(std::net::Shutdown::Write);
        Ok(())
    }
}

impl ClaudeLaterCarrier {
    /// Sends one coordinator-owned attempt and retains its source for callbacks.
    #[cfg(target_os = "linux")]
    pub(crate) fn send_scoped(
        &mut self,
        source_uid: u32,
        ticket: u64,
        attempt: &AttemptRecord,
    ) -> Outcome {
        self.send_with_delivery(
            attempt,
            DeliveryRef {
                source_uid: Some(source_uid),
                ticket,
                fence: attempt.fence.clone(),
            },
        )
    }

    /// Performs one hand-off, retaining the original source for later observations.
    fn send_with_delivery(&mut self, attempt: &AttemptRecord, delivery: DeliveryRef) -> Outcome {
        let unsent = |evidence: String| Outcome::KnownUnsent { evidence };
        let defer = |evidence: String| Outcome::DeferredKnownUnsent { evidence };
        let Ok(address) = NativeAddress::parse(&attempt.fence.recipient) else {
            return unsent("unparseable recipient".into());
        };
        let candidate = match lock_registry(&self.registry).message_candidate(&address) {
            Ok(candidate) => Arc::new(candidate),
            Err(reason) => return defer(format!("recipient not attested: {reason}")),
        };
        let binding = match candidate.validate() {
            Ok((_, binding)) => binding,
            Err(reason) => return defer(format!("recipient not attested: {reason}")),
        };
        match crate::owner::checked_locator(binding.harness, binding.peer_incarnation.as_ref()) {
            Ok(None) if attempt.active_input() => {
                return defer("the native owner route changed before handoff".into());
            }
            Ok(None) => {}
            Ok(Some(_)) if attempt.proof_ref.starts_with(CLAUDE_INBOX_ROUTE) => {
                return defer("the Claude inbox route changed before handoff".into());
            }
            Ok(Some(_)) => return self.send_owner(attempt, &address, delivery.source_uid),
            Err(reason) => return defer(reason),
        }
        if binding.epoch != attempt.fence.endpoint_epoch {
            return defer("the endpoint epoch changed since the reservation".into());
        }
        let recipient_text = attempt.recipient_text();
        if recipient_text.len() > MAX_MESSAGE_BYTES {
            return Outcome::PermanentRefusal {
                reason: format!(
                    "manifest exceeds the inbox carrier bound of {MAX_MESSAGE_BYTES} bytes"
                ),
            };
        }
        let pid = binding.harness.0;
        let session = &address.native_session_id;
        let socket = match inbox_state(&binding.store, session, pid, self.hub.uid) {
            InboxState::Socket(socket) => socket,
            InboxState::Disabled => {
                return defer(
                    "the attested harness process runs with its native inbox disabled".into(),
                );
            }
            InboxState::Absent => {
                return defer("no inbox descriptor for the attested harness process".into());
            }
        };
        let Some(token) = peer_token(&binding.store, pid, self.hub.uid) else {
            return defer("the attested harness process has no peer token".into());
        };
        let Some(directory) = socket.parent() else {
            return unsent("inbox socket has no directory".into());
        };
        let msg_id = message_id(
            &self.hub.secret,
            attempt.fence.attempt_seq,
            &attempt.fence.manifest_hash,
            delivery.source_uid,
        );
        let callback = match self.hub.callback_for_attempt(directory, &msg_id) {
            Ok(path) => path,
            Err(error) => return unsent(format!("callback socket unavailable: {error}")),
        };
        let (sender, first): (Sender<FirstObservation>, Receiver<FirstObservation>) =
            mpsc::channel();
        self.hub
            .pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(
                msg_id.clone(),
                Pending {
                    delivery,
                    recipient: Arc::clone(&candidate),
                    waiting: Waiting::First(sender),
                    early: None,
                    scanned: None,
                    close_checks: 0,
                    written: None,
                },
            );
        let frame = Frame {
            socket: &socket,
            recipient: &candidate,
            token: &token,
            session,
            msg_id: &msg_id,
            from: &callback,
            manifest: &recipient_text,
            deadline_ms: attempt.deadline_ms,
        };
        if let Err(outcome) = self.write_frames(&frame) {
            self.hub.release(&msg_id);
            return outcome;
        }
        let written =
            crate::timing::write("claude_inbox", Some(crate::timing::Dispatch::from(attempt)));
        let from = format!("uds:{}", callback.display());
        if let Some(entry) = self
            .hub
            .pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_mut(&msg_id)
        {
            entry.written = Some(written);
            entry.early = binding.transcript.clone().map(|path| {
                Arc::new(EarlyTranscript {
                    path,
                    session: session.clone(),
                    from: from.clone(),
                    manifest: recipient_text.to_string(),
                })
            });
        }
        let _ = self.hub.wake.try_send(());
        let first_observation = first.recv_timeout(self.timing.receipt_wait).ok();
        let now = current_unix_millis();
        let mut pending = self.hub.pending.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = pending.get_mut(&msg_id) {
            entry.early = None;
        }
        // Verified callbacks already queued under the pending lock retain precedence,
        // including all statuses of one connection and contradictory terminal receipts.
        let mut observed = false;
        let receipts: Vec<_> = first_observation
            .into_iter()
            .chain(first.try_iter())
            .filter_map(|item| match item {
                FirstObservation::Receipt(status) => Some(status),
                FirstObservation::Transcript => {
                    observed = true;
                    None
                }
            })
            .collect();
        // After the first terminal receipt, any different receipt (another
        // terminal status, or a `held`) contradicts it: a possible effect
        // was reported next to a refusal, so it cannot be a known non-send.
        let contradictory = receipts
            .iter()
            .position(|status| status != "held")
            .is_some_and(|first| receipts[first + 1..].iter().any(|s| *s != receipts[first]));
        // The first terminal receipt decides; `held` only when none came.
        let status = receipts
            .iter()
            .find(|status| status.as_str() != "held")
            .or(receipts.first())
            .map(String::as_str);
        let settled = |pending: std::sync::MutexGuard<'_, HashMap<String, Pending>>,
                       outcome: Outcome| {
            drop(pending);
            self.hub.release(&msg_id);
            outcome
        };
        let outcome = match status {
            Some(_) if contradictory => settled(
                pending,
                Outcome::OutcomeUnknown {
                    reason: "contradictory native receipts in one window; no proof of no context acceptance"
                        .into(),
                },
            ),
            Some("held") => {
                let recheck_ms = now.saturating_add(self.timing.held_recheck_ms);
                if let Some(entry) = pending.get_mut(&msg_id) {
                    entry.waiting = Waiting::Held {
                        until_ms: recheck_ms,
                    };
                }
                Outcome::NativeHeld { recheck_ms }
            }
            Some("delivered") => settled(
                pending,
                Outcome::NativeAccepted {
                    evidence: format!("native receipt delivered for {msg_id}"),
                },
            ),
            Some("dropped") => settled(
                pending,
                Outcome::OutcomeUnknown {
                    reason: "native dropped receipt; context acceptance not excluded".into(),
                },
            ),
            // Any other native status is written after the hand-off: its
            // no-effect meaning is not qualified for the supported build,
            // so it is never known-unsent (only local failures before the
            // write are), and it is never retried automatically.
            Some(other) => settled(
                pending,
                Outcome::OutcomeUnknown {
                    reason: format!(
                        "native {other} after a possible hand-off; no proof of no context acceptance"
                    ),
                },
            ),
            None if observed => settled(pending, Outcome::ContextObserved {
                evidence: TRANSCRIPT_EVIDENCE.into(),
            }),
            None => {
                let deadline_ms = now.saturating_add(self.timing.receipt_deadline_ms);
                if let Some(entry) = pending.get_mut(&msg_id) {
                    entry.close_checks = 2;
                    entry.waiting = Waiting::NoReceipt {
                        manifest: recipient_text.to_string(),
                        transcript: binding.transcript.clone(),
                        session: session.clone(),
                        from,
                        deadline_ms,
                    };
                }
                let _ = self.hub.wake.try_send(());
                Outcome::WrittenNoReceipt {
                    evidence: format!(
                        "later frame {msg_id} written; no receipt yet (ordinary for an idle recipient)"
                    ),
                    receipt_deadline_ms: deadline_ms,
                }
            }
        };
        written.receipt(&outcome);
        outcome
    }
}

/// Derives an unguessable message ID, preserving standalone IDs and callback path length.
fn message_id(
    secret: &[u8; 32],
    attempt_seq: u64,
    manifest_hash: &str,
    source_uid: Option<u32>,
) -> String {
    let purpose = match source_uid {
        Some(uid) => format!("msg:{attempt_seq}:{manifest_hash}:source:{uid}"),
        None => format!("msg:{attempt_seq}:{manifest_hash}"),
    };
    let mut material = secret.to_vec();
    material.extend_from_slice(purpose.as_bytes());
    format!(
        "bridge_{}_{}",
        attempt_seq,
        &crate::server::sha256_hex(&material)[..32]
    )
}

/// Remaining wall-clock hand-off time capped by the monotonic transport limit.
fn remaining_send_time(deadline_ms: u64, limit: Instant) -> Option<Duration> {
    let wall = deadline_ms.checked_sub(current_unix_millis())?;
    let monotonic = limit.checked_duration_since(Instant::now())?;
    let remaining = Duration::from_millis(wall).min(monotonic);
    (!remaining.is_zero()).then_some(remaining)
}

/// Writes within the absolute hand-off deadline, distinguishing no write from partial write.
fn write_before_deadline(
    stream: &mut UnixStream,
    bytes: &[u8],
    deadline_ms: u64,
    limit: Instant,
) -> Result<(), Outcome> {
    let mut written = 0;
    while written < bytes.len() {
        let failure = |reason: String| {
            if written == 0 {
                Outcome::KnownUnsent { evidence: reason }
            } else {
                Outcome::OutcomeUnknown { reason }
            }
        };
        let budget = remaining_send_time(deadline_ms, limit)
            .ok_or_else(|| failure("inbox hand-off deadline elapsed".into()))?;
        stream.set_write_timeout(Some(budget)).map_err(|error| {
            failure(format!(
                "inbox write timeout setup failed: {}",
                error.kind()
            ))
        })?;
        // Recheck after setting the socket option and immediately before each write.
        if remaining_send_time(deadline_ms, limit).is_none() {
            return Err(failure("inbox hand-off deadline elapsed".into()));
        }
        match stream.write(&bytes[written..]) {
            Ok(0) => return Err(failure("inbox write returned zero".into())),
            Ok(n) => written += n,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(failure(format!(
                    "inbox write interrupted: {}",
                    error.kind()
                )));
            }
        }
    }
    Ok(())
}

/// Produces the existing local owner call ID or a source-scoped coordinator ID.
fn owner_call_id(attempt: &AttemptRecord, source_uid: Option<u32>) -> String {
    let prefix = match source_uid {
        Some(uid) => format!("agent-bridge-{uid}"),
        None => "agent-bridge".to_string(),
    };
    format!(
        "{}-{}-{}",
        prefix,
        attempt.fence.attempt_seq,
        crate::registry::prefix_within(&attempt.fence.manifest_hash, 16)
    )
}

impl Drop for ClaudeLaterCarrier {
    /// Removes the callback sockets this carrier bound in inbox
    /// directories, so a stopped daemon leaves no endpoint behind.
    /// Unresolved hand-offs stay with core (recheck deadlines, incidents).
    fn drop(&mut self) {
        self.hub.remove_callbacks();
    }
}

/// Distinguishes the qualified inbox from legacy or owner hand-off routes.
const CLAUDE_INBOX_ROUTE: &str = "claude-inbox:";

impl DispatchCarrier for ClaudeLaterCarrier {
    /// Attests Claude recipients from a current registry snapshot, revalidating
    /// exact process, executable and private store outside the lock; anything
    /// else is not this carrier's. An explicitly host-disabled carrier returns
    /// the ordinary no-message attestation, allowing core to report no queued
    /// work as idle without selecting or validating a delivery route.
    ///
    /// The attested process's session descriptor decides the message path
    /// (`Hub::sync_message`): a positively disabled inbox withdraws the
    /// message capability (recorded in core first, so later message
    /// publications refuse before acceptance) and is returned as such, so
    /// core holds visibly instead of treating the path as supported; an
    /// inbox advertised later by the same session and incarnation (native
    /// late binding) restores message, only if the harness policy grants it; a
    /// descriptor not yet written, or a malformed one,
    /// is a transient condition reported as an attestation error (a hold),
    /// never as disabled, enabled or inactive. While every callback slot is
    /// held by an unsettled hand-off the recipient is held too
    /// (`Hub::callback_capacity`), before core reserves an attempt.
    ///
    /// A recipient whose own environment names a native owner socket is attested
    /// through that owner route instead ([`crate::owner`]): it needs no session
    /// descriptor or inbox, requires the exact direct-parent owner running a
    /// trusted executable, and
    /// any unprovable, unreadable or malformed locator is an attestation error
    /// (a hold) with no fallback to the inbox route. Only a positively idle
    /// lifecycle may then be woken, and an owner that accepts active input also
    /// takes urgent messages for an active one; an absent locator keeps the
    /// behavior above.
    fn attest(&mut self, recipient: &NativeAddress) -> Result<Attestation, String> {
        if recipient.harness != Harness::CLAUDE_CODE {
            return Err("not a Claude recipient".into());
        }
        #[cfg(target_os = "linux")]
        crate::registry::recovery::recover(&self.registry, recipient)?;
        let candidate = {
            let mut registry = lock_registry(&self.registry);
            registry.discover_claude_recipient(recipient)?;
            if registry.message_is_disabled(recipient.harness) {
                return registry
                    .attest_recipient(recipient)
                    .map(|(attestation, _)| attestation);
            }
            registry.message_candidate(recipient)?
        };
        let (_, binding) = candidate.validate()?;
        if crate::owner::checked_locator(binding.harness, binding.peer_incarnation.as_ref())?
            .is_some()
        {
            let (attestation, _, _, active_input) = self.owner_route(recipient)?;
            return crate::owner::attest(attestation, active_input);
        }
        if !candidate.discovered() {
            self.hub.sync_message(&self.registry, recipient, &binding)?;
        }
        self.hub.callback_capacity()?;
        // Capability synchronization can change the snapshot, so close selection
        // with fresh validation and an in-memory stamp check.
        let candidate = lock_registry(&self.registry).message_candidate(recipient)?;
        let (attestation, _) = candidate.validate()?;
        lock_registry(&self.registry).message_current(&candidate)?;
        Attestation::verified(
            attestation.address().clone(),
            attestation.actor_id(),
            attestation.endpoint_epoch(),
            attestation.lifecycle(),
            attestation.capabilities(),
            format!("{CLAUDE_INBOX_ROUTE}{}", attestation.proof_ref()),
        )
        .map(|attestation| attestation.with_multi_event_frames(true))
        .map_err(|error| error.to_string())
    }

    /// One `later` hand-off of the frozen manifest.
    ///
    /// Waits up to [`ClaudeTiming::receipt_wait`] for a receipt or an exact
    /// transcript observation,
    /// then, under the pending lock that `Hub::route` also holds while it
    /// queues a receipt, collects every receipt that raced it. The first
    /// terminal receipt decides (`delivered` is accepted; any negative is
    /// an unknown outcome, since it follows the write), unless a later
    /// receipt of the window contradicts it (another status, or a `held`
    /// after it), which is unknown; `held` alone
    /// holds until [`ClaudeTiming::held_recheck_ms`]. An exact observation
    /// settles a silent write at the context tier. Other silence is recorded
    /// as written without receipt. A hand-off is never repeated here. A manifest over
    /// [`MAX_MESSAGE_BYTES`] is a permanent refusal before the inbox is
    /// touched (core never frames one that large).
    ///
    /// For an owner-routed recipient (its environment names a native owner
    /// socket) the frozen manifest instead goes through the native owner
    /// ([`crate::owner`]) and none of the above applies: the unchanged epoch and
    /// a positive idle lifecycle (or an active one for active input) are
    /// required, whatever the requested mode, and
    /// every failure before the request is written (including an unreadable
    /// environment or a bad locator) is known-unsent. After the write only a
    /// correlated, exactly shaped receipt is anything but an unknown outcome,
    /// which is retained and never resent; no inbox frame, callback socket or
    /// second route is used after selection.
    fn send(&mut self, attempt: &AttemptRecord) -> Outcome {
        self.send_with_delivery(
            attempt,
            DeliveryRef {
                source_uid: None,
                ticket: 0,
                fence: attempt.fence.clone(),
            },
        )
    }
}

#[cfg(test)]
mod tests {
    //! Receipt shape parsing; callback identity uses native fixture integration tests.

    use super::*;

    /// A transcript scan cannot settle a hand-off already changed to held.
    #[test]
    fn stale_transcript_candidate_does_not_replace_held_state() {
        let waiting = Waiting::NoReceipt {
            manifest: "body".into(),
            transcript: None,
            session: "session".into(),
            from: "uds:callback".into(),
            deadline_ms: 100,
        };
        assert!(same_no_receipt(&waiting, "body", "uds:callback", 100));
        assert!(!same_no_receipt(&waiting, "body", "uds:other", 100));
        assert!(!same_no_receipt(
            &Waiting::Held { until_ms: 200 },
            "body",
            "uds:callback",
            100,
        ));
    }

    /// Sources get distinct secret-derived IDs without changing standalone IDs or length.
    #[test]
    fn scoped_message_ids_preserve_local_format() {
        let secret = [42; 32];
        let mut material = secret.to_vec();
        material.extend_from_slice(b"msg:9:abc");
        let local = message_id(&secret, 9, "abc", None);
        assert_eq!(
            local,
            format!("bridge_9_{}", &crate::server::sha256_hex(&material)[..32])
        );
        let first = message_id(&secret, 9, "abc", Some(1000));
        let second = message_id(&secret, 9, "abc", Some(1001));
        assert_ne!(first, second);
        assert_ne!(first, local);
        assert_eq!(first.len(), local.len());
    }

    /// Expiry sends no bytes; a timeout after partial socket progress is unknown.
    #[test]
    fn write_respects_deadline_and_partial_effect() {
        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        let limit = Instant::now() + Duration::from_secs(2);
        assert!(matches!(
            write_before_deadline(&mut writer, b"a", current_unix_millis(), limit),
            Err(Outcome::KnownUnsent { .. })
        ));
        reader.set_nonblocking(true).unwrap();
        assert_eq!(
            reader.read(&mut [0u8; 1]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let bytes = vec![b'x'; 1024 * 1024];
        let limit = Instant::now() + Duration::from_millis(100);
        assert!(matches!(
            write_before_deadline(&mut writer, &bytes, current_unix_millis() + 5000, limit),
            Err(Outcome::OutcomeUnknown { .. })
        ));
        assert!(reader.read(&mut [0u8; 1]).unwrap() > 0);
    }

    /// Malformed, unrelated and unknown-status frames are never native receipts.
    #[test]
    fn malformed_or_unrelated_frames_are_not_receipts() {
        for line in [
            "not json",
            r#"{"type":"user","action":"peer_message_status","orig_msg_id":"m","status":"delivered"}"#,
            r#"{"type":"control","action":"other","orig_msg_id":"m","status":"delivered"}"#,
            r#"{"type":"control","action":"peer_message_status","orig_msg_id":"m","status":"accepted"}"#,
            r#"{"type":"control","action":"peer_message_status","status":"delivered"}"#,
        ] {
            assert!(receipt(line).is_none(), "{line}");
        }
        assert_eq!(
            receipt(
                r#"{"type":"control","action":"peer_message_status","orig_msg_id":"m","status":"delivered"}"#
            ),
            Some(("m".into(), "delivered".into()))
        );
    }
}

#[cfg(test)]
mod transcript_tests {
    //! Bounded transcript-tail evidence over large non-ASCII transcripts.

    use super::*;

    /// A transcript larger than the tail bound whose cut falls inside a
    /// multibyte character still yields the exact accepted marker of the
    /// right session and callback, and never evidence of another session
    /// or sender.
    #[test]
    fn multibyte_transcript_over_the_tail_bound_still_closes() {
        let dir = std::env::temp_dir().join(format!("m2tail{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.jsonl");
        let entry = |session: &str, from: &str, manifest: &str| {
            json!({"type": "user", "sessionId": session, "origin": {"kind": "peer", "from": from},
                   "message": {"content": format!("peer says {manifest}")}})
            .to_string()
        };
        let mut text = format!("{{\"type\":\"x\",\"t\":\"{}\"}}\n", "€".repeat(3_000_000));
        text.push_str(&entry("other-session", "uds:/cb", "MANIFEST-1"));
        text.push('\n');
        text.push_str(&entry("sess", "uds:/other-cb", "MANIFEST-1"));
        text.push('\n');
        std::fs::write(&path, &text).unwrap();
        let uid = os::process_facts(std::process::id()).unwrap().uid.unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let cut = bytes.len() - MAX_TRANSCRIPT_TAIL as usize;
        assert_eq!(bytes[cut] & 0xC0, 0x80, "the tail must start mid-character");

        // Only foreign evidence so far: nothing closes.
        assert!(!transcript_has_handoff(
            &path,
            "MANIFEST-1",
            uid,
            "sess",
            "uds:/cb"
        ));
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        writeln!(file, "{}", entry("sess", "uds:/cb", "MANIFEST-1")).unwrap();
        assert!(transcript_has_handoff(
            &path,
            "MANIFEST-1",
            uid,
            "sess",
            "uds:/cb"
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A peer entry as one transcript line.
    fn entry_line(session: &str, from: &str, content: &str) -> String {
        json!({"type": "user", "sessionId": session, "origin": {"kind": "peer", "from": from},
               "message": {"content": content}})
        .to_string()
    }

    /// This process's uid.
    fn own_uid() -> u32 {
        os::process_facts(std::process::id()).unwrap().uid.unwrap()
    }

    /// A path swapped to a symlink after a metadata sample cannot attest its target.
    #[test]
    fn transcript_symlink_swap_is_refused() {
        let dir = std::env::temp_dir().join(format!("bridge-symlink-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("transcript");
        let target = dir.join("target");
        std::fs::write(&path, "").unwrap();
        assert!(std::fs::symlink_metadata(&path).unwrap().is_file());
        std::fs::write(
            &target,
            format!("{}\n", entry_line("sess", "uds:/cb", "manifest")),
        )
        .unwrap();
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(!transcript_has_handoff(
            &path,
            "manifest",
            own_uid(),
            "sess",
            "uds:/cb"
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A FIFO replacing a sampled regular file cannot block the closer.
    #[test]
    fn transcript_fifo_replacement_returns_without_a_writer() {
        let dir = std::env::temp_dir().join(format!("bridge-fifo-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("transcript");
        std::fs::write(&path, "").unwrap();
        assert!(std::fs::symlink_metadata(&path).unwrap().is_file());
        std::fs::remove_file(&path).unwrap();
        assert!(
            std::process::Command::new("/usr/bin/mkfifo")
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        let (done, result) = mpsc::channel();
        let scan = std::thread::spawn(move || {
            done.send(transcript_has_handoff(
                &path,
                "manifest",
                own_uid(),
                "sess",
                "uds:/cb",
            ))
            .unwrap();
        });
        assert!(
            !result
                .recv_timeout(Duration::from_secs(2))
                .expect("FIFO blocked transcript scan")
        );
        scan.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A syntactically valid partial record remains pending until its line ends.
    #[test]
    fn transcript_does_not_parse_an_unterminated_object() {
        let dir = std::env::temp_dir().join(format!("bridge-line-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("transcript");
        let entry = entry_line("sess", "uds:/cb", "manifest");
        std::fs::write(&path, &entry).unwrap();
        let observed = || transcript_has_handoff(&path, "manifest", own_uid(), "sess", "uds:/cb");
        assert!(!observed());
        let mut append = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        writeln!(append, "more bytes on the same line").unwrap();
        assert!(!observed());
        writeln!(append, "{entry}").unwrap();
        assert!(observed());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A line with malformed UTF-8 is never repaired into manifest text: a
    /// manifest that itself contains U+FFFD does not match the invalid
    /// bytes a lossy decoder would turn into it, while the same text
    /// validly encoded does close.
    #[test]
    fn malformed_utf8_never_becomes_manifest_text() {
        let dir = std::env::temp_dir().join(format!("m2bad{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.jsonl");
        let manifest = "MANIFEST\u{fffd}2";
        let valid = entry_line("sess", "uds:/cb", &format!("peer says {manifest}"));
        let mut bytes = valid.replace('\u{fffd}', "\u{1}").into_bytes();
        let at = bytes.iter().position(|&byte| byte == 1).unwrap();
        bytes.splice(at..=at, [0xff]);
        bytes.push(b'\n');
        std::fs::write(&path, &bytes).unwrap();
        assert!(!transcript_has_handoff(
            &path,
            manifest,
            own_uid(),
            "sess",
            "uds:/cb"
        ));
        std::fs::write(&path, format!("{valid}\n")).unwrap();
        assert!(transcript_has_handoff(
            &path,
            manifest,
            own_uid(),
            "sess",
            "uds:/cb"
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The cut decides which lines are whole: when the tail starts inside a
    /// line whose remainder is itself a complete valid entry, that remainder
    /// is not evidence; when the byte before the tail is a line break the
    /// first line is whole and closes.
    #[test]
    fn cut_suffix_is_skipped_but_a_line_at_the_cut_is_kept() {
        let dir = std::env::temp_dir().join(format!("m2cut{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.jsonl");
        let bare = entry_line("sess", "uds:/cb", "MANIFEST-3");
        // Pad the entry so that it is exactly the tail plus its line break.
        let entry = entry_line(
            "sess",
            "uds:/cb",
            &format!(
                "MANIFEST-3{}",
                "x".repeat(MAX_TRANSCRIPT_TAIL as usize - 1 - bare.len(),)
            ),
        );
        assert_eq!(entry.len() as u64, MAX_TRANSCRIPT_TAIL - 1);
        let uid = own_uid();
        // The tail starts exactly at the entry, mid-line (after a space, so
        // the first line of the window is itself valid JSON): skipped.
        std::fs::write(&path, format!("garbage-prefix {entry}\n")).unwrap();
        assert!(!transcript_has_handoff(
            &path,
            "MANIFEST-3",
            uid,
            "sess",
            "uds:/cb"
        ));
        // The same entry after a line break is a whole line at the cut.
        std::fs::write(&path, format!("whole line\n{entry}\n")).unwrap();
        assert!(transcript_has_handoff(
            &path,
            "MANIFEST-3",
            uid,
            "sess",
            "uds:/cb"
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A manifest as large as core ever frames, full of multibyte text, is
    /// still found byte-exact in a peer entry (JSON-escaped in the line).
    #[test]
    fn largest_framed_manifest_closes_from_the_transcript() {
        let dir = std::env::temp_dir().join(format!("m2big{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.jsonl");
        let manifest = format!(
            "\"\\\n{}",
            "\u{e9}\u{1F600}".repeat((MAX_MESSAGE_BYTES - 16) / 6)
        );
        assert!(manifest.len() <= MAX_MESSAGE_BYTES && manifest.len() > 16 * 1024);
        std::fs::write(
            &path,
            format!("{}\n", entry_line("sess", "uds:/cb", &manifest)),
        )
        .unwrap();
        assert!(transcript_has_handoff(
            &path,
            &manifest,
            own_uid(),
            "sess",
            "uds:/cb"
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(test)]
mod bound_tests {
    //! The inbox size bound covers the advertised 16 KiB body.

    use super::*;
    use bridge_core::{
        Envelope, EventId, Kind, Metadata, Mode, Payload, Policy, PublisherId,
        framing::{MAX_TAG_BYTES, frame},
    };

    /// A 16 KiB UTF-8 payload with literal ampersands, quotes or multibyte text
    /// fits the carrier bound even under the widest source tag.
    /// The carrier bound is exactly core's framing bound, so core refuses
    /// anything larger before it can reach this carrier.
    #[test]
    fn a_full_16_kib_body_fits_the_carrier_bound() {
        let address = NativeAddress::new("host", Harness::CLAUDE_CODE, "default", "s").unwrap();
        let envelope = |payload: String| {
            Envelope::new(
                PublisherId::new("p").unwrap(),
                EventId::new("e").unwrap(),
                address.clone(),
                Kind::new("k").unwrap(),
                Mode::Message,
                Policy::KeepAll,
                Payload::new(payload).unwrap(),
                Metadata::new(),
                None,
            )
            .unwrap()
        };
        let tag = "a".repeat(MAX_TAG_BYTES);
        for payload in [
            "&".repeat(16 * 1024),
            "\"".repeat(16 * 1024),
            "\u{1F600}".repeat(4 * 1024),
            "\u{e9}".repeat(8 * 1024),
        ] {
            assert_eq!(payload.len(), 16 * 1024);
            let framed = frame(&tag, &envelope(payload.clone())).unwrap();
            assert!(framed.contains(&format!(">\n{payload}\n</bridge>")));
            assert!(framed.len() > 4096 && framed.len() <= MAX_MESSAGE_BYTES);
        }
        assert_eq!(MAX_MESSAGE_BYTES, MAX_FRAMED_BYTES);
    }
}
