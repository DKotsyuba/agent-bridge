//! Generic native-owner wake route for already-live, supervisor-owned harnesses.
//!
//! A supervisor that launched a Codex or Claude Code process and keeps its
//! native input open may publish a private Unix socket named by the
//! `BRIDGE_NATIVE_OWNER_SOCKET` variable of that process. When the attested
//! harness environment names one, this route (never a queue helper,
//! application frontend or Claude inbox) hands the frozen manifest of one
//! attempt to that owner, which performs the single native effect (a fresh
//! Codex turn or a replayed Claude user frame) only while the recipient is
//! positively idle, or, for an urgent message to an owner that advertises
//! active input, also inside a running turn. The variable is a locator, never
//! authority: the connected
//! kernel peer must be the exact direct parent of the attested harness
//! incarnation, run as the registry user and run from a trusted executable (a
//! regular file owned by that user or root, not writable by group or other and
//! the build the owner process loaded). No owner path or digest is
//! configured.
//!
//! Wire format (one request and one receipt per connection): a four-byte
//! little-endian length and a strict JSON object, at most 1 MiB encoded. The
//! request has exactly `thread_id`, `call_id`, `text`, `native_pid`,
//! `native_start_time` and `wake_only: true`; the receipt exactly `call_id`,
//! `state`, `protocol`, `native_id` and `reason`.
//!
//! An owner that sets `BRIDGE_NATIVE_OWNER_FEATURES=active_v1` in the harness
//! environment beside the locator accepts two additions. `wake_only: false`
//! hands an urgent message over now, whether the session is active or idle.
//! `source` (`producer`, `event_id`, `scope`) names the event of either kind of
//! request; `scope` is null for an event published outside a producer scope,
//! and a batch of several events carries no `source`. A Claude Code owner may
//! answer active input with the state `written`: the complete stdin frame was
//! written and no native reply exists yet. Without the feature the frame is
//! exactly the six keys above.
//!
//! One absolute 35-second
//! client budget covers connect, peer proof, write and read and is never
//! renewed by partial I/O. Outcomes are conservative: a failure before the
//! request write began is known-unsent; after it, only a well-formed
//! correlated receipt can be anything but an unknown outcome, which is
//! retained and never resent. Native acceptance is not context or processing.

use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bridge_core::Harness;
use bridge_core::dispatch::{
    AttemptRecord, Attestation, Lifecycle, OWNER_AWAITING_INPUT, OWNER_FINISHED, OWNER_NOT_IDLE,
    Outcome,
};
use bridge_core::service::current_unix_millis;
use serde::{Deserialize, Deserializer, Serialize};

use crate::desktop::{connect, read_exact, remaining};
use crate::os;
use crate::registry::{RecipientBinding, Registry, owner_executable_current};
use crate::server::lock_registry;

/// Environment variable of the native process that names its owner socket.
pub const LOCATOR: &str = "BRIDGE_NATIVE_OWNER_SOCKET";

/// Environment variable of the native process that lists what its owner accepts
/// beyond the six-key request.
pub const FEATURES: &str = "BRIDGE_NATIVE_OWNER_FEATURES";

/// The [`FEATURES`] value of an owner that accepts input for a running session
/// and event correlation.
const ACTIVE_INPUT: &str = "active_v1";

/// Absolute client budget of one delivery exchange, in seconds.
const CLIENT_SECONDS: u64 = 35;

/// Largest encoded frame (request or receipt) in bytes, excluding the length.
const MAX_FRAME_BYTES: usize = 1_048_576;

/// Largest decoded manifest text in bytes (the core framing bound).
const MAX_TEXT_BYTES: usize = 98_304;

/// Largest identifier (session, call or native id) in bytes.
const MAX_ID_BYTES: usize = 256;

/// Bound of the read-only liveness probe made while attesting.
const PROBE_BUDGET: Duration = Duration::from_secs(3);

/// The only known-unsent reasons a receipt may carry.
const KNOWN_UNSENT: [&str; 10] = [
    "actor_mismatch",
    "not_idle",
    "awaiting_input",
    "finished",
    "budget",
    "cancelled",
    "unavailable",
    "invalid_request",
    "capacity",
    "conflict",
];

/// The only unknown reasons a receipt may carry.
const UNKNOWN: [&str; 2] = ["native_uncertain", "channel_failed"];

/// Reads the owner locator of the harness process `pid` from its own OS
/// environment. `Ok(None)` is positive absence (the environment was read and
/// names no owner), so legacy routes apply. A gone process, an environment
/// that cannot be read and a present locator whose value is not valid UTF-8
/// are not absence: each is an error, so a recipient that has or may have an
/// owner is held instead of falling back to a legacy route.
pub(crate) fn locator(pid: u32) -> Result<Option<String>, String> {
    match os::process_env_checked(pid, LOCATOR) {
        Ok(None) => Ok(None),
        Ok(Some(value)) => value
            .into_string()
            .map(Some)
            .map_err(|_| "native owner locator is not valid UTF-8".to_string()),
        Err(_) => Err("native harness environment is unreadable, owner route not excluded".into()),
    }
}

/// Reads a locator while bracketing managed process identity; legacy callers
/// retain the original checked-environment behavior.
pub(crate) fn checked_locator(
    harness: (u32, u64),
    managed: Option<&os::attempt::KernelIncarnation>,
) -> Result<Option<String>, String> {
    bracketed(harness, managed, locator)
}

/// Whether the owner of `recipient` advertises active input, in its registration
/// or else in the harness environment. Any other value than `active_v1` is
/// absence; an environment that cannot be read is an error, so nothing is sent on
/// a guess.
pub(crate) fn accepts_active_input(recipient: &RecipientBinding) -> Result<bool, String> {
    if let Some(own) = &recipient.supervised {
        return Ok(own.active_input);
    }
    let managed = recipient.peer_incarnation.as_ref();
    bracketed(recipient.harness, managed, |pid| {
        os::process_env_checked(pid, FEATURES)
            .map(|value| value.is_some_and(|value| value == ACTIVE_INPUT))
            .map_err(|_| "native owner features are unreadable".into())
    })
}

/// Whether the features of a session registration include active input.
pub(crate) fn lists_active_input(features: &[String]) -> bool {
    features.iter().any(|feature| feature == ACTIVE_INPUT)
}

/// Whether `recipient` has a native owner, registered or named by the harness
/// environment; see [`checked_locator`] for the errors.
pub(crate) fn has_owner(recipient: &RecipientBinding) -> Result<bool, String> {
    Ok(recipient.supervised.is_some()
        || checked_locator(recipient.harness, recipient.peer_incarnation.as_ref())?.is_some())
}

/// Attests an owner-routed recipient for the message path: an idle one as
/// observed, and a running one only when its owner accepts active input, which
/// lets core select urgent messages alone. Every other lifecycle is a hold.
pub(crate) fn attest(attestation: Attestation, active_input: bool) -> Result<Attestation, String> {
    match attestation.lifecycle() {
        Lifecycle::Inactive => Ok(attestation),
        Lifecycle::Active if active_input => Ok(attestation.with_active_input(true)),
        _ => Err(OWNER_NOT_IDLE.into()),
    }
}

/// Whether the owner may take `attempt` in the lifecycle observed at send: work
/// reserved for an idle recipient only while it is idle, active input while it
/// is idle or active and its owner still accepts it.
pub(crate) fn admits(attempt: &AttemptRecord, lifecycle: Lifecycle, active_input: bool) -> bool {
    if attempt.active_input() {
        active_input && matches!(lifecycle, Lifecycle::Active | Lifecycle::Inactive)
    } else {
        lifecycle == Lifecycle::Inactive
    }
}

/// Runs one read of the harness environment between two managed identity checks.
fn bracketed<T>(
    harness: (u32, u64),
    managed: Option<&os::attempt::KernelIncarnation>,
    read: impl FnOnce(u32) -> Result<T, String>,
) -> Result<T, String> {
    if let Some(identity) = managed
        && (identity.pid != harness.0
            || os::attempt::kernel_incarnation(identity.pid, identity.uid)
                .ok()
                .as_ref()
                != Some(identity))
    {
        return Err("managed owner harness identity unavailable".into());
    }
    let value = read(harness.0)?;
    if let Some(identity) = managed
        && os::attempt::kernel_incarnation(identity.pid, identity.uid)
            .ok()
            .as_ref()
            != Some(identity)
    {
        return Err("managed owner harness identity changed".into());
    }
    Ok(value)
}

/// Validates a present owner locator for the exact harness incarnation and
/// proves the live owner with a read-only connection that writes nothing. The
/// socket of a registered session is the locator; otherwise the harness
/// environment names it.
///
/// Returns `Ok(None)` when neither names one (legacy
/// route) and the validated socket path otherwise. Any malformed, unqualified,
/// dead or mismatched owner is an error: a present locator holds and never
/// falls back to another route. Takes the registry lock only briefly for
/// in-memory checks, never across socket I/O.
pub(crate) fn locate(
    registry: &Mutex<Registry>,
    recipient: &RecipientBinding,
) -> Result<Option<PathBuf>, String> {
    let managed = recipient.peer_incarnation.as_ref();
    let socket = match &recipient.supervised {
        Some(own) => own.socket.clone(),
        None => match checked_locator(recipient.harness, managed)? {
            Some(raw) => PathBuf::from(raw),
            None => return Ok(None),
        },
    };
    let uid = lock_registry(registry).owner_uid();
    prove_socket(&socket, recipient.harness, managed, uid)?;
    Ok(Some(socket))
}

/// Requires `socket` to be private and served by the exact owner of `harness`,
/// over a connection that writes nothing.
pub(crate) fn prove_socket(
    socket: &Path,
    harness: (u32, u64),
    managed: Option<&os::attempt::KernelIncarnation>,
    uid: u32,
) -> Result<(), String> {
    check_socket(socket, uid)?;
    let stream = connect(socket, Instant::now() + PROBE_BUDGET)
        .map_err(|_| "native owner socket is not connectable".to_string())?;
    verify_peer(&stream, harness, managed, uid)
}

/// Requires `path` to be a canonical absolute socket, mode 0600 and owned by
/// `uid`, inside a directory that is mode 0700, owned by `uid` and not a
/// symlink. Canonical equality rejects every symlink component.
pub(crate) fn check_socket(path: &Path, uid: u32) -> Result<(), String> {
    let refuse = |what: &str| Err(format!("native owner socket {what}"));
    if !path.is_absolute()
        || path.as_os_str().as_bytes().contains(&0)
        || path.canonicalize().ok().as_deref() != Some(path)
    {
        return refuse("locator is not a canonical absolute path");
    }
    let Some(directory) = path.parent() else {
        return refuse("locator has no directory");
    };
    match std::fs::symlink_metadata(directory) {
        Ok(meta) if meta.is_dir() && meta.uid() == uid && meta.mode() & 0o777 == 0o700 => {}
        _ => return refuse("directory is not private"),
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta)
            if meta.file_type().is_socket()
                && meta.uid() == uid
                && meta.mode() & 0o777 == 0o600 => {}
        _ => return refuse("is not a private socket"),
    }
    Ok(())
}

/// Proves the connected peer is the exact direct parent of the harness
/// incarnation: same registry user, a process born no later than the harness,
/// the harness's recorded parent, and an owner executable that is trusted and
/// the build the owner loaded ([`owner_executable_current`]). Process
/// facts are re-read here, so a reused or replaced process never inherits an
/// earlier proof.
pub(crate) fn verify_peer(
    stream: &UnixStream,
    harness: (u32, u64),
    managed: Option<&os::attempt::KernelIncarnation>,
    uid: u32,
) -> Result<(), String> {
    let peer = os::peer_identity(stream).map_err(|_| "native owner peer is unidentified")?;
    if let Some(expected) = managed {
        let owner_before = os::attempt::kernel_incarnation(peer.pid, uid)
            .map_err(|_| "native owner identity unavailable")?;
        let native_before = os::attempt::kernel_incarnation(expected.pid, uid)
            .map_err(|_| "native harness identity unavailable")?;
        let owner = os::process_facts(peer.pid).ok_or("native owner process is gone")?;
        let native = os::process_facts(expected.pid).ok_or("native harness process is gone")?;
        if peer.uid != uid
            || owner.uid != Some(uid)
            || native.uid != Some(uid)
            || native_before != *expected
            || harness.0 != expected.pid
            || native.parent != Some(peer.pid)
            || owner_before.boot_id != expected.boot_id
            || owner_before.pid_namespace_inode != expected.pid_namespace_inode
            || owner_before.start_ticks > expected.start_ticks
            || os::attempt::kernel_incarnation(peer.pid, uid).ok().as_ref() != Some(&owner_before)
            || os::attempt::kernel_incarnation(expected.pid, uid)
                .ok()
                .as_ref()
                != Some(expected)
        {
            return Err(
                "native owner is not the exact direct parent of the managed harness".into(),
            );
        }
        return owner_executable_current(&owner, uid);
    }
    let owner = os::process_facts(peer.pid).ok_or("native owner process is gone")?;
    let native = os::process_facts(harness.0).ok_or("native harness process is gone")?;
    if peer.uid != uid
        || owner.uid != Some(uid)
        || native.start_time != harness.1
        || native.parent != Some(peer.pid)
        || owner.start_time > harness.1
    {
        return Err("native owner is not the exact direct parent of the attested harness".into());
    }
    owner_executable_current(&owner, uid)
}

/// The closed request frame: exactly the six agreed keys, plus `source` for an
/// owner that advertises active input.
#[derive(Serialize)]
struct Request<'a> {
    /// Attested native session identifier; never caller authority.
    thread_id: &'a str,
    /// Stable Bridge attempt correlation, never a fresh retry id.
    call_id: &'a str,
    /// The exact frozen manifest.
    text: &'a str,
    /// Attested harness PID (positive).
    native_pid: u32,
    /// Attested harness start time in Unix seconds.
    native_start_time: u64,
    /// `true`: the owner must refuse unless the recipient is idle. `false`, only
    /// for an owner that advertises active input: deliver now, active or idle.
    wake_only: bool,
    /// Event correlation; the key is absent without the owner feature.
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<Source<'a>>,
}

/// The event behind a request, for the owner's own bookkeeping. Opaque
/// correlation, never authority.
#[derive(Clone, Copy, Serialize)]
pub(crate) struct Source<'a> {
    /// Publisher of the event.
    producer: &'a str,
    /// Event id within that publisher.
    event_id: &'a str,
    /// Producer scope that can retire the event, if it was published in one.
    scope: Option<&'a str>,
}

/// The closed receipt frame; any other shape is an unknown outcome.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    /// Must equal the request `call_id`.
    call_id: String,
    /// `accepted`, `written`, `known_unsent` or `unknown`.
    state: String,
    /// `codex_turn`, `claude_input` or `opencode_input` when accepted; optional
    /// `claude_input` when written; else null.
    #[serde(deserialize_with = "nullable")]
    protocol: Option<String>,
    /// Native turn id or replayed user id when accepted; optional when written;
    /// else null.
    #[serde(deserialize_with = "nullable")]
    native_id: Option<String>,
    /// Finite refusal or uncertainty code; null when accepted or written.
    #[serde(deserialize_with = "nullable")]
    reason: Option<String>,
}

/// Deserializes a required key whose value may be null; a missing key is an
/// error because `deserialize_with` disables serde's implicit `None`.
fn nullable<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(deserializer)
}

/// Whether `value` is a nonempty identifier of at most 256 bytes without
/// control characters.
fn valid_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_ID_BYTES && !value.chars().any(char::is_control)
}

/// Maps one receipt frame to the attempt outcome for `call_id` and the
/// recipient `harness`. Only a correlated, exactly shaped acceptance carrying
/// the protocol of that harness and a genuine native id is
/// [`Outcome::NativeAccepted`]; a correlated, finitely coded refusal is
/// [`Outcome::KnownUnsent`], or [`Outcome::DeferredKnownUnsent`] only for
/// `not_idle`, `awaiting_input` and `capacity` with the same zero-effect proof.
/// A Claude Code owner's `written` answer to active input (`wake_only` false) is
/// [`Outcome::HookSubmitted`]: the frame left Bridge and the owner, with no
/// native reply. Everything else, including bad bytes, extra,
/// missing or duplicate keys, a mismatched call id or an unlisted code, is
/// [`Outcome::OutcomeUnknown`] because the request was already written.
fn classify(frame: &[u8], call_id: &str, harness: Harness, wake_only: bool) -> Outcome {
    let unknown = |why: &str| Outcome::OutcomeUnknown {
        reason: format!("native owner receipt unusable after the request was written: {why}"),
    };
    let Ok(receipt) = serde_json::from_slice::<Receipt>(frame) else {
        return unknown("malformed or non-closed frame");
    };
    if receipt.call_id != call_id {
        return unknown("call id mismatch");
    }
    let protocol = protocol_label(harness);
    match (
        receipt.state.as_str(),
        receipt.protocol.as_deref(),
        receipt.native_id.as_deref(),
        receipt.reason.as_deref(),
    ) {
        ("accepted", Some(got), Some(id), None) if got == protocol && valid_id(id) => {
            Outcome::NativeAccepted {
                evidence: format!(
                    "native owner {got} accepted {call_id} as native id {id} (native acceptance, not context or processing)"
                ),
            }
        }
        ("written", got, id, None)
            if !wake_only
                && harness == Harness::CLAUDE_CODE
                && got.is_none_or(|got| got == protocol)
                && id.is_none_or(valid_id) =>
        {
            Outcome::HookSubmitted {
                evidence: format!(
                    "native owner reported the {protocol} stdin frame written for {call_id} (no native reply yet; not acceptance, context or processing)"
                ),
            }
        }
        ("known_unsent", None, None, Some("not_idle")) => Outcome::DeferredKnownUnsent {
            evidence: OWNER_NOT_IDLE.into(),
        },
        ("known_unsent", None, None, Some("awaiting_input")) => Outcome::DeferredKnownUnsent {
            evidence: OWNER_AWAITING_INPUT.into(),
        },
        ("known_unsent", None, None, Some("finished")) => Outcome::KnownUnsent {
            evidence: OWNER_FINISHED.into(),
        },
        ("known_unsent", None, None, Some(code @ "capacity")) => Outcome::DeferredKnownUnsent {
            evidence: format!("native owner deferred before any native effect: {code}"),
        },
        ("known_unsent", None, None, Some(code)) if KNOWN_UNSENT.contains(&code) => {
            Outcome::KnownUnsent {
                evidence: format!("native owner refused before any native effect: {code}"),
            }
        }
        ("unknown", None, None, Some(code)) if UNKNOWN.contains(&code) => Outcome::OutcomeUnknown {
            reason: format!("native owner reported an unknown outcome: {code}"),
        },
        _ => unknown("state, protocol, native id or reason not agreed"),
    }
}

/// The native protocol a correlated receipt of `harness` must name: the
/// historical labels of Codex and Claude Code, else `<harness>_input` with `-`
/// written as `_` (OpenCode's `opencode_input` follows this rule).
fn protocol_label(harness: Harness) -> String {
    match harness {
        Harness::CODEX => "codex_turn".into(),
        Harness::CLAUDE_CODE => "claude_input".into(),
        other => format!("{}_input", other.as_str().replace('-', "_")),
    }
}

/// Writes all of `bytes` without renewing the absolute `deadline`: the write
/// timeout is re-armed from the remaining budget before every partial write.
fn write_all(stream: &mut UnixStream, mut bytes: &[u8], deadline: Instant) -> std::io::Result<()> {
    while !bytes.is_empty() {
        stream.set_write_timeout(Some(remaining(deadline)?))?;
        match stream.write(bytes) {
            Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
            Ok(n) => bytes = &bytes[n..],
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// One frozen manifest of one attempt to hand to a native owner.
pub(crate) struct Handoff<'a> {
    /// Attested native session identifier (nonempty, at most 256 bytes, no
    /// control characters); never caller authority.
    pub thread_id: &'a str,
    /// Stable Bridge attempt correlation (same validity as `thread_id`); a
    /// retry of the attempt reuses it, never a fresh value.
    pub call_id: &'a str,
    /// The exact frozen manifest, at most 98304 bytes.
    pub text: &'a str,
    /// The core attempt's absolute hand-off deadline (Unix milliseconds).
    pub deadline_ms: u64,
    /// Dispatch reservation time for latency measurement.
    pub dispatch_ms: Option<crate::timing::Dispatch>,
    /// Whether the owner must refuse unless the recipient is idle.
    pub wake_only: bool,
    /// Event correlation, only for an owner that advertises active input.
    pub source: Option<Source<'a>>,
}

impl<'a> Handoff<'a> {
    /// The hand-off of one invoking attempt. `text` is its recipient text, and
    /// `active_input` tells whether the owner advertises [`FEATURES`]; the
    /// caller has checked [`admits`].
    pub(crate) fn new(
        attempt: &'a AttemptRecord,
        thread_id: &'a str,
        call_id: &'a str,
        text: &'a str,
        active_input: bool,
    ) -> Self {
        let source = match attempt.members.as_slice() {
            [member] if active_input => Some(Source {
                producer: &member.publisher,
                event_id: &member.event_id,
                scope: attempt.delivery_scope.as_deref(),
            }),
            _ => None,
        };
        Handoff {
            thread_id,
            call_id,
            text,
            deadline_ms: attempt.deadline_ms,
            dispatch_ms: Some(crate::timing::Dispatch::from(attempt)),
            wake_only: !attempt.active_input(),
            source,
        }
    }
}

/// Hands one frozen manifest to the validated native owner and returns the
/// conservative outcome. `socket` was returned by [`locate`] for `harness`;
/// connection and peer proof are repeated here because nothing from attest
/// is trusted at send. `handoff.deadline_ms` is the core attempt's absolute
/// hand-off deadline (Unix milliseconds): with less than the 35-second
/// client budget left, nothing is sent. The budget is proven twice, before
/// connecting and again immediately before the first request byte (connect and
/// peer proof consume time), so the 35-second exchange fits the attempt. After
/// the write a late native effect is still possible whenever the receipt is
/// lost or late; that is always an unknown outcome, retained and never retried.
/// Oversized text is a permanent refusal; every failure before the first
/// request byte is known-unsent; every failure after it is unknown and never
/// retried or replaced by another route.
pub(crate) fn deliver(
    registry: &Mutex<Registry>,
    socket: &Path,
    harness: (u32, u64),
    managed: Option<&os::attempt::KernelIncarnation>,
    kind: Harness,
    handoff: &Handoff<'_>,
) -> Outcome {
    deliver_fenced(registry, socket, harness, managed, kind, handoff, || Ok(()))
}

/// Delivers with one last logical registry check after authenticating the owner.
/// A failed check proves no request bytes were written.
pub(crate) fn deliver_fenced(
    registry: &Mutex<Registry>,
    socket: &Path,
    harness: (u32, u64),
    managed: Option<&os::attempt::KernelIncarnation>,
    kind: Harness,
    handoff: &Handoff<'_>,
    confirm_binding: impl FnOnce() -> Result<(), String>,
) -> Outcome {
    let Handoff {
        thread_id,
        call_id,
        text,
        deadline_ms: handoff_deadline_ms,
        wake_only,
        source,
        ..
    } = *handoff;
    let unsent = |why: &str| Outcome::KnownUnsent {
        evidence: format!("native owner route did not send: {why}"),
    };
    if !valid_id(thread_id) || !valid_id(call_id) || harness.0 == 0 {
        return unsent("invalid request identity");
    }
    if text.len() > MAX_TEXT_BYTES {
        return Outcome::PermanentRefusal {
            reason: "manifest exceeds the native owner text bound of 98304 bytes".into(),
        };
    }
    if !budget_holds(handoff_deadline_ms) {
        return unsent("less than 35 seconds of hand-off budget remain");
    }
    let deadline = Instant::now() + Duration::from_secs(CLIENT_SECONDS);
    let uid = lock_registry(registry).owner_uid();
    let mut stream = match connect(socket, deadline) {
        Ok(stream) => stream,
        Err(_) => return unsent("owner socket unavailable"),
    };
    if let Err(why) =
        check_socket(socket, uid).and_then(|()| verify_peer(&stream, harness, managed, uid))
    {
        return Outcome::DeferredKnownUnsent { evidence: why };
    }
    let body = match serde_json::to_vec(&Request {
        thread_id,
        call_id,
        text,
        native_pid: harness.0,
        native_start_time: harness.1,
        wake_only,
        source,
    }) {
        Ok(body) if body.len() <= MAX_FRAME_BYTES => body,
        _ => {
            return Outcome::PermanentRefusal {
                reason: "native owner request exceeds the frame bound".into(),
            };
        }
    };
    if let Err(evidence) = confirm_binding() {
        return Outcome::DeferredKnownUnsent { evidence };
    }
    exchange(&mut stream, &body, kind, deadline, handoff)
}

/// Whether the core attempt, whose absolute hand-off deadline is
/// `handoff_deadline_ms` (Unix milliseconds), still has at least the whole
/// 35-second client budget left right now.
fn budget_holds(handoff_deadline_ms: u64) -> bool {
    handoff_deadline_ms.saturating_sub(current_unix_millis()) >= CLIENT_SECONDS * 1000
}

/// Writes one length-prefixed request `body` and reads one receipt frame, all
/// under the one absolute `deadline`. Immediately before the first byte the
/// attempt's remaining budget is proven again against `handoff.deadline_ms`
/// ([`budget_holds`]); failing it is known-unsent with nothing written. The
/// first request byte makes every later failure (short write, timeout, EOF,
/// oversized or incomplete receipt) an unknown outcome. A complete frame is
/// classified by [`classify`].
fn exchange(
    stream: &mut UnixStream,
    body: &[u8],
    kind: Harness,
    deadline: Instant,
    handoff: &Handoff<'_>,
) -> Outcome {
    let possible = |why: &str| Outcome::OutcomeUnknown {
        reason: format!("native owner request may have been written: {why}; never resent"),
    };
    let mut frame = (body.len() as u32).to_le_bytes().to_vec();
    frame.extend_from_slice(body);
    if !budget_holds(handoff.deadline_ms) {
        return Outcome::KnownUnsent {
            evidence: "native owner route did not send: less than 35 seconds of hand-off budget remained at the write".into(),
        };
    }
    if write_all(stream, &frame, deadline).is_err() {
        return possible("write did not complete");
    }
    let route = if kind == Harness::CODEX {
        "codex_owner"
    } else {
        "claude_owner"
    };
    let written = crate::timing::write(route, handoff.dispatch_ms);
    let outcome = (|| {
        let mut head = [0; 4];
        if read_exact(stream, &mut head, deadline).is_err() {
            return possible("no receipt header");
        }
        let n = u32::from_le_bytes(head) as usize;
        if n == 0 || n > MAX_FRAME_BYTES {
            return possible("receipt frame size refused");
        }
        let mut receipt = vec![0; n];
        if read_exact(stream, &mut receipt, deadline).is_err() {
            return possible("receipt incomplete");
        }
        classify(&receipt, handoff.call_id, kind, handoff.wake_only)
    })();
    written.receipt(&outcome);
    outcome
}

/// Resolves only the separately named managed v2 locator, without connecting.
/// Absent, malformed, unreadable, unsafe or changed values all refuse.
#[cfg(target_os = "linux")]
pub(crate) fn preflight_v2(identity: &os::attempt::KernelIncarnation) -> Option<PathBuf> {
    let raw = os::attempt::owner_v2_locator(identity).ok().flatten()?;
    let path = PathBuf::from(raw);
    check_socket(&path, identity.uid).ok()?;
    Some(path)
}

/// Sends one already-reserved frozen effect to its exact pinned v2 owner.
/// Every failure before the first write is known-unsent; every later failure is
/// unknown unless a strict, correlated owner reply proves another outcome.
#[cfg(target_os = "linux")]
pub(crate) fn deliver_v2(
    registry: &Mutex<Registry>,
    route: &crate::registry::ManagedOwnerRoute,
    identity: &os::attempt::KernelIncarnation,
    socket: &Path,
    request: &bridge_protocol::managed_owner::OwnerRequestV2,
    still_invoking: &mut dyn FnMut() -> bool,
) -> bridge_core::owner_v2::OwnerEffectResult {
    use bridge_core::owner_v2::OwnerEffectResult;
    use bridge_protocol::managed_owner::{
        ManagedOwnerStateV1, OwnerReplyV2, OwnerStateV2, validate_raw_integer_tokens,
    };
    let unsent = |reason: &str| OwnerEffectResult {
        state: ManagedOwnerStateV1::KnownUnsent,
        protocol: None,
        native_id: None,
        reason: Some(reason.into()),
    };
    let unknown = || OwnerEffectResult {
        state: ManagedOwnerStateV1::Unknown,
        protocol: None,
        native_id: None,
        reason: Some("native_uncertain".into()),
    };
    if request.validate().is_err() {
        return unsent("invalid_request");
    }
    if preflight_v2(identity).as_deref() != Some(socket) {
        return unsent("capability_missing");
    }
    let body = match serde_json::to_vec(request) {
        Ok(body) if !body.is_empty() && body.len() <= MAX_FRAME_BYTES => body,
        _ => return unsent("invalid_request"),
    };
    let deadline = Instant::now() + Duration::from_secs(CLIENT_SECONDS);
    let before_connect_ticks = match os::attempt::sample_start_ticks() {
        Ok(value) => value,
        Err(_) => return unsent("capability_missing"),
    };
    let mut stream = match connect(socket, deadline) {
        Ok(stream) => stream,
        Err(_) => return unsent("unavailable"),
    };
    let peer = match os::peer_identity(&stream) {
        Ok(peer) => peer,
        Err(_) => return unsent("capability_missing"),
    };
    if !os::attempt::kernel_incarnation(peer.pid, peer.uid)
        .is_ok_and(|actual| actual.start_ticks <= before_connect_ticks)
        || check_socket(socket, identity.uid).is_err()
        || verify_peer(&stream, (identity.pid, 0), Some(identity), identity.uid).is_err()
        || lock_registry(registry)
            .verify_owner_v2_run_peer(peer, route)
            .is_err()
        || !lock_registry(registry).owner_v2_target_current(&request.outbox_intent)
        || preflight_v2(identity).as_deref() != Some(socket)
    {
        return unsent("actor_mismatch");
    }
    let mut bytes = (body.len() as u32).to_le_bytes().to_vec();
    bytes.extend_from_slice(&body);
    if !still_invoking() {
        return unsent("cancelled");
    }
    if write_all(&mut stream, &bytes, deadline).is_err() {
        return unknown();
    }
    let mut header = [0; 4];
    if read_exact(&mut stream, &mut header, deadline).is_err() {
        return unknown();
    }
    let length = u32::from_le_bytes(header) as usize;
    if length == 0 || length > MAX_FRAME_BYTES {
        return unknown();
    }
    let mut frame = vec![0; length];
    if read_exact(&mut stream, &mut frame, deadline).is_err()
        || validate_raw_integer_tokens(&frame).is_err()
    {
        return unknown();
    }
    let reply: OwnerReplyV2 = match bridge_protocol::decode_strict_object(&frame, MAX_FRAME_BYTES)
        .ok()
        .and_then(|value| serde_json::from_value(value).ok())
    {
        Some(reply) => reply,
        None => return unknown(),
    };
    let protocol = match request
        .outbox_intent
        .target_binding
        .actor
        .address
        .split('/')
        .nth(1)
    {
        Some("codex") => "codex_turn",
        Some("claude-code") => "claude_input",
        _ => return unknown(),
    };
    if reply.validate_for(request, protocol).is_err() {
        return unknown();
    }
    OwnerEffectResult {
        state: match reply.state {
            OwnerStateV2::Accepted => ManagedOwnerStateV1::Accepted,
            OwnerStateV2::KnownUnsent => ManagedOwnerStateV1::KnownUnsent,
            OwnerStateV2::Unknown => ManagedOwnerStateV1::Unknown,
        },
        protocol: reply.protocol,
        native_id: reply.native_id,
        reason: reply.reason,
    }
}

#[cfg(test)]
mod tests {
    //! Receipt classification and the locator domain, without sockets.

    use super::*;
    use serde_json::json;

    /// Renders a receipt object to frame bytes.
    fn frame(value: serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(&value).unwrap()
    }

    /// A wake-only hand-off for call `c` with the given attempt deadline.
    fn handoff(deadline_ms: u64) -> Handoff<'static> {
        Handoff {
            thread_id: "t",
            call_id: "c",
            text: "text",
            deadline_ms,
            dispatch_ms: None,
            wake_only: true,
            source: None,
        }
    }

    /// `written` is evidence only as a Claude Code owner's answer to active
    /// input; on a wake request, for another harness or with foreign fields the
    /// written request stays unknown.
    #[test]
    fn written_is_claude_active_input_evidence_only() {
        let written = |protocol: Option<&str>, id: Option<&str>, reason: Option<&str>| {
            frame(
                json!({"call_id":"c","state":"written","protocol":protocol,"native_id":id,"reason":reason}),
            )
        };
        for (protocol, id) in [
            (None, None),
            (Some("claude_input"), None),
            (Some("claude_input"), Some("uuid")),
        ] {
            let outcome = classify(
                &written(protocol, id, None),
                "c",
                Harness::CLAUDE_CODE,
                false,
            );
            assert!(
                matches!(&outcome, Outcome::HookSubmitted { evidence }
                    if evidence.contains("stdin frame written") && !evidence.contains("accepted")),
                "{outcome:?}"
            );
        }
        let plain = written(Some("claude_input"), None, None);
        for (bytes, harness, wake_only) in [
            (plain.clone(), Harness::CLAUDE_CODE, true),
            (plain, Harness::CODEX, false),
            (written(None, None, None), Harness::OPENCODE, false),
            (
                written(Some("codex_turn"), None, None),
                Harness::CLAUDE_CODE,
                false,
            ),
            (written(None, Some(""), None), Harness::CLAUDE_CODE, false),
            (
                written(None, None, Some("not_idle")),
                Harness::CLAUDE_CODE,
                false,
            ),
        ] {
            assert!(matches!(
                classify(&bytes, "c", harness, wake_only),
                Outcome::OutcomeUnknown { .. }
            ));
        }
    }

    /// The four agreed receipt shapes map to acceptance, refusal and unknown
    /// exactly, and acceptance needs the harness's own protocol.
    #[test]
    fn agreed_receipts_map_conservatively() {
        let accepted = |protocol: &str| {
            frame(
                json!({"call_id":"c","state":"accepted","protocol":protocol,"native_id":"t-1","reason":null}),
            )
        };
        assert!(matches!(
            classify(&accepted("codex_turn"), "c", Harness::CODEX, true),
            Outcome::NativeAccepted { .. }
        ));
        assert!(matches!(
            classify(&accepted("claude_input"), "c", Harness::CLAUDE_CODE, true),
            Outcome::NativeAccepted { .. }
        ));
        for (bytes, harness) in [
            (accepted("claude_input"), Harness::CODEX),
            (accepted("codex_turn"), Harness::CLAUDE_CODE),
            (accepted("other"), Harness::CODEX),
        ] {
            assert!(matches!(
                classify(&bytes, "c", harness, true),
                Outcome::OutcomeUnknown { .. }
            ));
        }
        for code in KNOWN_UNSENT {
            let bytes = frame(
                json!({"call_id":"c","state":"known_unsent","protocol":null,"native_id":null,"reason":code}),
            );
            let outcome = classify(&bytes, "c", Harness::CODEX, true);
            if matches!(code, "not_idle" | "awaiting_input" | "capacity") {
                assert!(matches!(outcome, Outcome::DeferredKnownUnsent { .. }));
            } else {
                assert!(matches!(outcome, Outcome::KnownUnsent { .. }));
            }
        }
        for code in UNKNOWN {
            let bytes = frame(
                json!({"call_id":"c","state":"unknown","protocol":null,"native_id":null,"reason":code}),
            );
            assert!(matches!(
                classify(&bytes, "c", Harness::CODEX, true),
                Outcome::OutcomeUnknown { .. }
            ));
        }
    }

    /// Every deviation from the closed shape after a write is unknown, never
    /// acceptance and never known-unsent: wrong call id, empty or oversized or
    /// control-bearing native id, a reason on acceptance, an unlisted code,
    /// a known-unsent carrying acceptance fields, missing, extra and duplicate
    /// keys, and bytes that are not strict JSON.
    #[test]
    fn deviations_are_unknown() {
        let long = "x".repeat(257);
        let bad = [
            json!({"call_id":"other","state":"accepted","protocol":"codex_turn","native_id":"t","reason":null}),
            json!({"call_id":"c","state":"accepted","protocol":"codex_turn","native_id":"","reason":null}),
            json!({"call_id":"c","state":"accepted","protocol":"codex_turn","native_id":long,"reason":null}),
            json!({"call_id":"c","state":"accepted","protocol":"codex_turn","native_id":"a\nb","reason":null}),
            json!({"call_id":"c","state":"accepted","protocol":"codex_turn","native_id":"t","reason":"ok"}),
            json!({"call_id":"c","state":"accepted","protocol":null,"native_id":"t","reason":null}),
            json!({"call_id":"c","state":"known_unsent","protocol":null,"native_id":null,"reason":"free text"}),
            json!({"call_id":"c","state":"known_unsent","protocol":null,"native_id":null,"reason":null}),
            json!({"call_id":"c","state":"known_unsent","protocol":"codex_turn","native_id":null,"reason":"not_idle"}),
            json!({"call_id":"c","state":"unknown","protocol":null,"native_id":null,"reason":"not_idle"}),
            json!({"call_id":"c","state":"done","protocol":null,"native_id":null,"reason":null}),
            json!({"call_id":"c","state":"known_unsent","protocol":null,"native_id":null,"reason":"not_idle","extra":1}),
            json!({"call_id":"c","state":"known_unsent","protocol":null,"reason":"not_idle"}),
        ];
        for value in bad {
            assert!(
                matches!(
                    classify(&frame(value.clone()), "c", Harness::CODEX, true),
                    Outcome::OutcomeUnknown { .. }
                ),
                "{value}"
            );
        }
        let duplicate = br#"{"call_id":"c","state":"known_unsent","state":"known_unsent","protocol":null,"native_id":null,"reason":"not_idle"}"#;
        for bytes in [
            &duplicate[..],
            b"",
            b"not json",
            b"{\"call_id\":\"c\"} trailing",
            &[0xff, 0xfe],
        ] {
            assert!(matches!(
                classify(bytes, "c", Harness::CODEX, true),
                Outcome::OutcomeUnknown { .. }
            ));
        }
    }

    /// The exchange is bounded by its absolute deadline and every failure
    /// after the request write is unknown: a silent owner, a closed peer, an
    /// oversized or zero length header, a trickled receipt and a receipt cut
    /// short never become acceptance or known-unsent.
    #[test]
    fn exchange_failures_after_write_are_unknown_and_bounded() {
        let ok = serde_json::to_vec(&json!({"call_id":"c","state":"accepted","protocol":"codex_turn","native_id":"t","reason":null})).unwrap();
        let framed = |bytes: &[u8]| {
            let mut out = (bytes.len() as u32).to_le_bytes().to_vec();
            out.extend_from_slice(bytes);
            out
        };
        // (receipt bytes the peer writes before closing, expected acceptance)
        let cases: Vec<(Vec<u8>, bool)> = vec![
            (framed(&ok), true),
            (Vec::new(), false),
            (0u32.to_le_bytes().to_vec(), false),
            (((MAX_FRAME_BYTES + 1) as u32).to_le_bytes().to_vec(), false),
            (framed(&ok)[..framed(&ok).len() - 1].to_vec(), false),
        ];
        for (reply, accepted) in cases {
            let (mut client, mut peer) = UnixStream::pair().unwrap();
            let server = std::thread::spawn(move || {
                let mut head = [0; 4];
                std::io::Read::read_exact(&mut peer, &mut head).unwrap();
                let mut body = vec![0; u32::from_le_bytes(head) as usize];
                std::io::Read::read_exact(&mut peer, &mut body).unwrap();
                peer.write_all(&reply).unwrap();
            });
            let outcome = exchange(
                &mut client,
                b"{}",
                Harness::CODEX,
                Instant::now() + Duration::from_secs(2),
                &handoff(u64::MAX),
            );
            server.join().unwrap();
            assert_eq!(
                matches!(outcome, Outcome::NativeAccepted { .. }),
                accepted,
                "{outcome:?}"
            );
            assert!(accepted || matches!(outcome, Outcome::OutcomeUnknown { .. }));
        }
        // A trickling receipt cannot renew the budget.
        let (mut client, mut peer) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            let mut sink = [0; 6];
            let _ = std::io::Read::read_exact(&mut peer, &mut sink);
            for _ in 0..10 {
                if peer.write_all(&[1]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(40));
            }
        });
        let started = Instant::now();
        let outcome = exchange(
            &mut client,
            b"{}",
            Harness::CODEX,
            started + Duration::from_millis(100),
            &handoff(u64::MAX),
        );
        assert!(matches!(outcome, Outcome::OutcomeUnknown { .. }));
        assert!(started.elapsed() < Duration::from_millis(350));
        drop(client);
        server.join().unwrap();
    }

    /// The 35-second guard is re-proven immediately before the first byte, not
    /// only before connecting: with the connection already open and the peer
    /// proof done, a core attempt that no longer has the whole client budget
    /// writes nothing and is known-unsent, while one that does exchanges.
    #[test]
    fn late_budget_guard_sends_no_byte() {
        let now = current_unix_millis();
        assert!(budget_holds(now + 36_000));
        assert!(!budget_holds(now + 34_000));
        assert!(!budget_holds(0));
        for (deadline_ms, sent) in [(now + 34_000, false), (now + 60_000, true)] {
            let (mut client, mut peer) = UnixStream::pair().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let server = std::thread::spawn(move || {
                let mut seen = Vec::new();
                let _ = std::io::Read::read_to_end(&mut peer, &mut seen);
                seen
            });
            let outcome = exchange(
                &mut client,
                b"{}",
                Harness::CODEX,
                Instant::now() + Duration::from_millis(300),
                &handoff(deadline_ms),
            );
            drop(client);
            let seen = server.join().unwrap();
            assert_eq!(!seen.is_empty(), sent, "{outcome:?}");
            assert_eq!(
                matches!(outcome, Outcome::KnownUnsent { .. }),
                !sent,
                "{outcome:?}"
            );
        }
    }

    /// Identifier domain: nonempty, at most 256 bytes, no control characters.
    #[test]
    fn identifier_domain_is_closed() {
        assert!(valid_id("a"));
        assert!(valid_id(&"é".repeat(128)));
        assert!(!valid_id(""));
        assert!(!valid_id(&"é".repeat(129)));
        assert!(!valid_id("a\u{7}b"));
    }
}
