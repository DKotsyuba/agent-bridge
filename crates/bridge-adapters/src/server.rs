//! The adapter channel: a private Unix socket in the Bridge daemon that
//! hook commands and root MCP servers connect to.
//!
//! Every connection's peer is identified by the kernel (PID, UID) before a
//! byte is read, and the registry resolves it to a marked harness incarnation
//! that the harness policy enables (see [`crate::registry`]). One JSON request
//! line per connection:
//!
//! - `{"op":"hook","harness":..,"payload":{native hook JSON}}` admits one
//!   hook event. At a natural context point of the addressed actor with
//!   inject granted by the harness policy, the server drains through core
//!   [`Storage::drain_inject`] — which commits the reserved, `invoking`,
//!   frozen manifest *before* any byte is returned — and replies with the
//!   exact stdout line the hook must print. The hook prints, flushes and
//!   answers `{"op":"flushed","digest":..}`; only that records
//!   `hook_submitted` (emission evidence, not model context). Silence,
//!   EOF, a wrong digest or a timeout after the reply records
//!   `outcome_unknown` (retained, never re-offered).
//! - `{"op":"attest","meta":{..}}` attests the presenting process as the
//!   caller of one MCP request (see [`crate::registry::Registry::attest_caller`]).
//! - With opt-in Pull configured ([`ChannelServer::start_with_pull`]), a `hook`
//!   line may also carry `"pull":{"v":1,"gen":..}`. When its generation and
//!   the event qualify, the first reply is a `pull_plan`, the hook answers
//!   `{"op":"pull_complete",..}` on the same connection, and the delivered
//!   items precede the push frames in the one `inject` reply (see [`pull`]).
//!
//! Capacity: an accepted connection is never dropped silently. Beyond the
//! serving limit connections wait (bounded, then in the kernel listen queue)
//! and, after a grace period, are refused with the typed `capacity_exhausted`
//! reply of their own protocol before anything is decoded, so the identical
//! request may be repeated (see [`BUSY_CODE`]).
//!
//! Lock order: the registry lock and the storage lock are never held at the
//! same time, and neither is held across socket I/O.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

mod attempt;
#[cfg(target_os = "linux")]
mod owner_v2;
mod producer;
pub mod pull;
mod supervised;

use bridge_core::dispatch::{
    AttemptFence, AttemptRecord, Attestation, DispatchTiming, Outcome, lock_storage,
};
use bridge_core::framing::hook_context_bytes;
use bridge_core::recovery::EvidenceTier;
use bridge_core::service::{DaemonInfo, current_unix_millis, log_event};
use bridge_core::{Harness, Storage};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::os;
use crate::registry::{
    ActorRole, CallerChannel, CorrelationError, HookAdmission, HookPayload, PresentedMeta, Registry,
};

/// Largest request line accepted on the channel, in bytes.
pub const MAX_REQUEST_BYTES: usize = 128 * 1024;

/// Largest number of connections served at once.
///
/// Each connection runs on its own thread, but the registry serializes the
/// work, so extra threads buy no throughput: they only park. A thread costs a
/// reserved (untouched) stack and one descriptor, so the bound exists to stop
/// runaway growth, not to ration work. It must clear the legitimate burst: 20
/// members each presenting a hook, a frontend attestation and the resident and
/// Run operations of one call is roughly 100 simultaneous connections, which
/// the former 64 could not hold. 256 leaves more than double that headroom
/// while the descriptors (this plus [`MAX_PENDING`]) stay far below a default
/// 1024-descriptor soft limit.
const MAX_CONNECTIONS: usize = 256;

/// Largest number of accepted connections that may wait for a serving slot.
///
/// Beyond it the accept loop stops accepting and the kernel listen queue
/// (the system maximum, 4096 on Linux) holds later arrivals; clients wait in
/// `connect` within their own timeout.
const MAX_PENDING: usize = 128;

/// How long an accepted connection may wait for a serving slot before it is
/// refused with the typed busy reply. Shorter than every client's timeout
/// (five seconds) so a client always receives a typed answer instead of timing
/// out on an uncertain exchange.
const BUSY_GRACE: Duration = Duration::from_secs(2);

/// Time spent reading the request line of a connection being refused, so the
/// reply uses the protocol the client speaks and nothing is left unread (an
/// unread request makes the kernel reset the connection, losing the reply).
const REFUSAL_READ_BUDGET: Duration = Duration::from_millis(25);

/// Write timeout of a refusal, so a stalled peer cannot hold the accept loop.
const REFUSAL_WRITE_BUDGET: Duration = Duration::from_millis(100);

/// Total time allowed to refuse the connections still waiting at shutdown.
const SHUTDOWN_REFUSAL_BUDGET: Duration = Duration::from_millis(250);

/// Stable code of the typed busy refusal (a B1 refusal code, see
/// `bridge-b1-wire.md`). It is sent before the request is decoded, so nothing
/// was executed and the identical request may be repeated.
pub const BUSY_CODE: &str = "capacity_exhausted";

/// Class of the busy refusal on the legacy channel; [`BUSY_CODE`] is its detail.
pub const BUSY_CLASS: &str = "unavailable";

/// Connection limits of one channel.
#[derive(Clone, Copy)]
struct Limits {
    /// Connections served at once.
    max_connections: usize,
    /// Longest wait for a serving slot before a busy refusal.
    busy_grace: Duration,
}

impl Limits {
    /// The production limits.
    const DEFAULT: Limits = Limits {
        max_connections: MAX_CONNECTIONS,
        busy_grace: BUSY_GRACE,
    };
}

/// Per-read/write timeout on a channel connection.
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Access to the one authoritative custody store the core service owns.
///
/// Implemented for the running core service and for a bare
/// `Mutex<Storage>` (tests). Implementations run `action` with exclusive
/// access and must not hold the store across slow work.
pub trait Custody: Send + Sync {
    /// Runs `action` on the store, or does nothing when no store is
    /// attached yet (see [`LateCustody`]); returns whether it ran.
    fn run(&self, action: &mut dyn FnMut(&mut Storage)) -> bool;
}

impl Custody for bridge_core::Running {
    /// Runs under the service's own storage lock.
    fn run(&self, action: &mut dyn FnMut(&mut Storage)) -> bool {
        self.with_storage(|storage| action(storage));
        true
    }
}

impl Custody for Mutex<Storage> {
    /// Runs under this mutex (poison-tolerant, like core).
    fn run(&self, action: &mut dyn FnMut(&mut Storage)) -> bool {
        action(&mut lock_storage(self));
        true
    }
}

/// A custody handle attached after the service started.
///
/// Carriers are handed to the core service before it exists; their
/// background threads (late callbacks) reach custody through this handle,
/// which the daemon attaches once the service runs. Before attachment
/// nothing runs and callers treat it as unavailable. The handle is weak, so
/// it never keeps the service alive (the service owns the carriers that
/// own this handle).
#[derive(Default)]
pub struct LateCustody {
    /// The attached store.
    inner: OnceLock<Weak<dyn Custody>>,
}

impl LateCustody {
    /// Attaches the store; a second attachment is ignored.
    pub fn attach(&self, custody: &Arc<dyn Custody>) {
        let weak: Weak<dyn Custody> = Arc::downgrade(custody);
        let _ = self.inner.set(weak);
    }
}

impl Custody for LateCustody {
    /// Delegates to the attached store, or reports `false`.
    fn run(&self, action: &mut dyn FnMut(&mut Storage)) -> bool {
        match self.inner.get().and_then(Weak::upgrade) {
            Some(custody) => custody.run(action),
            None => false,
        }
    }
}

/// Runs `action` on custody and returns its value, or `None` when custody
/// is not attached.
pub fn with_custody<R>(custody: &dyn Custody, action: impl FnOnce(&mut Storage) -> R) -> Option<R> {
    let mut action = Some(action);
    let mut result = None;
    custody.run(&mut |storage| {
        if let Some(action) = action.take() {
            result = Some(action(storage));
        }
    });
    result
}

/// The original source store and fence for one delivery attempt.
#[derive(Clone, PartialEq, Eq)]
pub struct DeliveryRef {
    /// Source UID in coordinated mode; absent for the local standalone store.
    pub source_uid: Option<u32>,
    /// Coordinator-issued attempt ticket; zero in standalone mode.
    pub ticket: u64,
    /// Immutable fence recorded in the source store.
    pub fence: AttemptFence,
}

/// The result of a qualified hook's request for one frozen manifest.
pub enum HookSelection {
    /// One attempt was committed as invoking in its source store.
    Attempt {
        /// The source and immutable attempt fence.
        delivery: DeliveryRef,
        /// The exact frozen attempt to emit.
        record: Box<AttemptRecord>,
    },
    /// Independently fenced frames emitted together by one native hook flush.
    Frames(Vec<(DeliveryRef, AttemptRecord)>),
    /// No attempt was selected for this hook.
    Idle,
}

impl HookSelection {
    /// The selected frames in delivery order; none when idle.
    fn into_frames(self) -> Vec<(DeliveryRef, AttemptRecord)> {
        match self {
            Self::Attempt { delivery, record } => vec![(delivery, *record)],
            Self::Frames(frames) => frames,
            Self::Idle => Vec::new(),
        }
    }
}

/// Narrow delivery boundary used by local adapters and the system coordinator.
///
/// Implementations must preserve source ownership and never hold storage or
/// registry locks while waiting on a remote operation.
pub trait DeliverySink: Send + Sync {
    /// Records a verified native binding before it can authorize delivery.
    fn observe_binding(&self, attestation: &Attestation, now_ms: u64) -> Result<(), String>;

    /// Selects independently fenced attempts for one genuine native hook.
    fn drain_hook(
        &self,
        attestation: &Attestation,
        now_ms: u64,
        timing: &DispatchTiming,
        tool_boundary: bool,
    ) -> Result<HookSelection, String>;

    /// Like [`DeliverySink::drain_hook`], but leaves `reserved_wire_bytes` of
    /// the bounded hook reply to opt-in pull items. A sink without such a
    /// budget selects nothing then, so every frame stays queued for a later
    /// hook.
    fn drain_hook_reserving(
        &self,
        attestation: &Attestation,
        now_ms: u64,
        timing: &DispatchTiming,
        tool_boundary: bool,
        reserved_wire_bytes: usize,
    ) -> Result<HookSelection, String> {
        if reserved_wire_bytes == 0 {
            return self.drain_hook(attestation, now_ms, timing, tool_boundary);
        }
        Ok(HookSelection::Idle)
    }

    /// Records an outcome only against its original source and fence.
    fn record_outcome(
        &self,
        delivery: &DeliveryRef,
        outcome: Outcome,
        now_ms: u64,
    ) -> Result<(), String>;

    /// Records late evidence for a member of the original attempt.
    fn record_evidence(
        &self,
        delivery: &DeliveryRef,
        member: &(String, String),
        tier: EvidenceTier,
        detail: &str,
        now_ms: u64,
    ) -> Result<(), String>;

    /// Whether publishers of other accounts can reach this sink's recipients.
    fn other_accounts(&self) -> bool {
        false
    }

    /// Whether the sink can sequence transcript closure after the initial outcome.
    fn transcript_closure_ready(&self, _delivery: &DeliveryRef) -> bool {
        true
    }

    /// Releases coordinator correlation after a native callback expires silently.
    fn callback_closed(&self, _delivery: &DeliveryRef) -> Result<(), String> {
        Ok(())
    }
}

/// Standalone delivery using the existing single local custody store.
pub(crate) struct LocalDelivery {
    /// The same store used by local producers.
    custody: Arc<dyn Custody>,
}

impl LocalDelivery {
    /// Wraps the existing store without changing its ownership.
    pub(crate) fn new(custody: Arc<dyn Custody>) -> Self {
        Self { custody }
    }
}

impl DeliverySink for LocalDelivery {
    /// Records the binding under the local store lock.
    fn observe_binding(&self, attestation: &Attestation, now_ms: u64) -> Result<(), String> {
        with_custody(self.custody.as_ref(), |storage| {
            storage.observe_binding(attestation, now_ms)
        })
        .ok_or_else(|| "custody unavailable".to_string())?
        .map_err(|error| error.to_string())
    }

    /// Commits the local hook frames before returning their manifests.
    fn drain_hook(
        &self,
        attestation: &Attestation,
        now_ms: u64,
        timing: &DispatchTiming,
        tool_boundary: bool,
    ) -> Result<HookSelection, String> {
        let records = with_custody(self.custody.as_ref(), |storage| {
            storage.drain_hook_frames(attestation, now_ms, timing, tool_boundary)
        })
        .ok_or_else(|| "custody unavailable".to_string())?
        .map_err(|error| error.to_string())?;
        Ok(HookSelection::Frames(
            records
                .into_iter()
                .map(|record| {
                    let delivery = DeliveryRef {
                        source_uid: None,
                        ticket: 0,
                        fence: record.fence.clone(),
                    };
                    (delivery, record)
                })
                .collect(),
        ))
    }

    /// Commits the local hook frames that fit beside the reserved pull bytes.
    fn drain_hook_reserving(
        &self,
        attestation: &Attestation,
        now_ms: u64,
        timing: &DispatchTiming,
        tool_boundary: bool,
        reserved_wire_bytes: usize,
    ) -> Result<HookSelection, String> {
        let records = with_custody(self.custody.as_ref(), |storage| {
            storage.drain_hook_frames_reserving(
                attestation,
                now_ms,
                timing,
                tool_boundary,
                reserved_wire_bytes,
            )
        })
        .ok_or_else(|| "custody unavailable".to_string())?
        .map_err(|error| error.to_string())?;
        Ok(HookSelection::Frames(
            records
                .into_iter()
                .map(|record| {
                    let delivery = DeliveryRef {
                        source_uid: None,
                        ticket: 0,
                        fence: record.fence.clone(),
                    };
                    (delivery, record)
                })
                .collect(),
        ))
    }

    /// Records an outcome only in this local store.
    fn record_outcome(
        &self,
        delivery: &DeliveryRef,
        outcome: Outcome,
        now_ms: u64,
    ) -> Result<(), String> {
        if delivery.source_uid.is_some() || delivery.ticket != 0 {
            return Err("foreign delivery on local custody".into());
        }
        with_custody(self.custody.as_ref(), |storage| {
            storage.record_outcome(&delivery.fence, outcome.clone(), now_ms)
        })
        .ok_or_else(|| "custody unavailable".to_string())?
        .map(|_| ())
        .map_err(|error| error.to_string())
    }

    /// Waits until local dispatch has recorded the initial disposition.
    fn transcript_closure_ready(&self, delivery: &DeliveryRef) -> bool {
        with_custody(self.custody.as_ref(), |storage| {
            storage.attempt(delivery.fence.attempt_seq)
        })
        .and_then(Result::ok)
        .flatten()
        .is_some_and(|attempt| {
            attempt.fence == delivery.fence
                && matches!(
                    attempt.state,
                    bridge_core::dispatch::AttemptState::WrittenNoReceipt
                        | bridge_core::dispatch::AttemptState::OutcomeUnknown
                )
        })
    }

    /// Records late evidence only in this local store.
    fn record_evidence(
        &self,
        delivery: &DeliveryRef,
        member: &(String, String),
        tier: EvidenceTier,
        detail: &str,
        now_ms: u64,
    ) -> Result<(), String> {
        if delivery.source_uid.is_some() || delivery.ticket != 0 {
            return Err("foreign delivery on local custody".into());
        }
        with_custody(self.custody.as_ref(), |storage| {
            storage.record_evidence(
                &member.0,
                &member.1,
                delivery.fence.attempt_seq,
                tier,
                detail,
                now_ms,
            )
        })
        .ok_or_else(|| "custody unavailable".to_string())?
        .map(|_| ())
        .map_err(|error| error.to_string())
    }
}

/// One request line on the channel.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(crate) enum ChannelRequest {
    /// One native hook event.
    Hook {
        /// Harness that ran the hook.
        harness: Harness,
        /// The native hook payload as the harness wrote it.
        payload: serde_json::Value,
    },
    /// Caller attestation of the presenting process (native metadata from
    /// a harness-launched frontend, or a sealed proof from a relay).
    Attest {
        /// Protected MCP metadata or a sealed proof.
        meta: PresentedMeta,
        /// Also issue a sealed single-use proof of the result.
        #[serde(default)]
        seal: bool,
    },
    /// Hook confirmation that the reply was fully written and flushed.
    Flushed {
        /// SHA-256 of the exact stdout bytes printed.
        digest: String,
    },
    /// Whether a session of this harness could be registered; see [`supervised`].
    SessionOffer {
        /// Contract version, currently 1.
        v: u32,
        /// Harness of the planned session.
        harness: Harness,
        /// Account whose publishers `producers` names.
        producer_uid: u32,
        /// The only publishers the session would accept.
        producers: Vec<bridge_core::PublisherId>,
    },
    /// Registers a session for as long as this connection stays open.
    SessionRegister(crate::registry::supervised::Registration),
    /// The results of a `pull_plan`, sent once on the plan's connection.
    PullComplete {
        /// The plan's `event_key`.
        event_key: String,
        /// At most one result per planned producer.
        results: Vec<pull::PullResult>,
    },
}

/// One response line on the channel.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub(crate) enum ChannelResponse {
    /// Admitted; nothing to print.
    Ok,
    /// Print exactly `stdout`, flush, then confirm with its digest.
    Inject {
        /// The complete stdout line for the hook.
        stdout: String,
        /// SHA-256 of `stdout`'s bytes.
        digest: String,
    },
    /// The verified caller.
    Caller {
        /// Address the caller acts in.
        address: bridge_core::NativeAddress,
        /// Root or child.
        role: ActorRole,
        /// Native actor id.
        native_id: String,
        /// Binding epoch.
        epoch: u64,
        /// Hook record observation time.
        observed_at_ms: u64,
        /// Correlation channel.
        channel: CallerChannel,
        /// Obtained by redeeming a sealed proof.
        #[serde(default)]
        relayed: bool,
        /// Sealed proof of this result, when requested.
        #[serde(default)]
        proof: Option<crate::registry::SealedProof>,
    },
    /// Admitted `PreToolUse` of a Bridge root tool call: write `token` into the
    /// call's input (`hookSpecificOutput.updatedInput`). Unlike inject there is
    /// no flush confirmation: a token that never reaches the call joins nothing.
    CallToken {
        /// The single-use hook token.
        token: crate::registry::CallToken,
    },
    /// Refused; nothing was admitted or disclosed.
    Refused {
        /// Correlation error class.
        class: String,
        /// Detail without secrets.
        detail: String,
    },
}

impl From<CorrelationError> for ChannelResponse {
    /// Wire form of a refusal.
    fn from(error: CorrelationError) -> Self {
        ChannelResponse::Refused {
            class: error.class().to_string(),
            detail: error.detail().to_string(),
        }
    }
}

/// Lowercase hex SHA-256 of bytes.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Shared state of a running channel.
struct ChannelState {
    /// The protected registry.
    registry: Arc<Mutex<Registry>>,
    /// The custody store.
    custody: Arc<dyn Custody>,
    /// Delivery operations, local in standalone mode and routed in system mode.
    delivery: Arc<dyn DeliverySink>,
    /// Drain timing (lease and hand-off windows).
    timing: DispatchTiming,
    /// Opt-in Pull; `None` (off) unless started with a pull configuration.
    pull: Option<Arc<pull::PullState>>,
    /// Cleared to stop.
    running: AtomicBool,
    /// Connections being served.
    active: Arc<AtomicUsize>,
    /// Registered sessions, whose connections hold no serving slot.
    sessions: AtomicUsize,
    /// Connections accepted and waiting for a serving slot.
    pending: AtomicUsize,
    /// Connections refused with the typed busy reply since start.
    busy_refusals: AtomicU64,
    /// Connection limits.
    limits: Limits,
    /// Durable store identity for typed busy refusals of B1 requests, read once
    /// after the route journal attached so a refusal never waits for the
    /// registry lock.
    store_id: String,
    /// Round-robin cursor for bounded managed-owner compaction passes.
    #[cfg(target_os = "linux")]
    owner_compaction_cursor: AtomicUsize,
}

/// A running channel listener.
pub struct ChannelServer {
    /// Socket path.
    socket: PathBuf,
    /// Socket inode identity, so stop removes only our endpoint.
    identity: (u64, u64),
    /// Shared state.
    state: Arc<ChannelState>,
    /// A Pull configuration was given but its run could not be recorded.
    pull_store_unavailable: bool,
    /// Accept loop.
    accept: Option<JoinHandle<()>>,
    /// Exclusive endpoint lock (`<socket>.lock`), held for the server's whole
    /// life and released after the socket is removed on stop.
    _lock: std::fs::File,
}

/// Takes the exclusive advisory lock that serializes every channel server
/// contending for `socket`: `<socket>.lock`, created `0600` if absent and left
/// in place afterwards (removing it would reopen the race it closes). A
/// non-regular file (including a symlink) at that path is refused untouched.
///
/// # Errors
///
/// The lock path is not a regular file or cannot be opened, or another live
/// server holds the lock (`WouldBlock`).
fn lock_endpoint(socket: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut name = socket.as_os_str().to_owned();
    name.push(".lock");
    let path = PathBuf::from(name);
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) if !metadata.file_type().is_file() => {
            return Err(std::io::Error::other(
                "channel endpoint lock path is not a regular file",
            ));
        }
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(&path)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "another channel server owns this endpoint",
        )),
        Err(std::fs::TryLockError::Error(error)) => Err(error),
    }
}

/// Clears `socket` for binding only when it is positively stale; called with
/// the endpoint lock held, so no other channel server can bind in between.
///
/// Absent: nothing to do. A socket file owned by `owner_uid` that refuses a
/// connection (nothing listens: a crashed earlier server) is removed, and only
/// while it is still the inode that was inspected. Everything else is refused
/// and left untouched: a live listener (`AddrInUse`), a symlink, a regular
/// file or directory, a socket of another user, a replaced inode, and any
/// connect error that is not a refusal (no positive staleness proof).
///
/// # Errors
///
/// Any refusal above or an inspection/removal failure.
fn claim_stale_socket(socket: &Path, owner_uid: u32) -> std::io::Result<()> {
    use std::os::unix::fs::FileTypeExt;
    let metadata = match std::fs::symlink_metadata(socket) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        other => other?,
    };
    if !metadata.file_type().is_socket() || metadata.uid() != owner_uid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "channel path is not a socket of this user; left untouched",
        ));
    }
    match crate::os::connect_unix(socket, std::time::Instant::now() + Duration::from_secs(3)) {
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            "a live server already owns the channel socket",
        )),
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
            let again = std::fs::symlink_metadata(socket)?;
            if (again.dev(), again.ino()) != (metadata.dev(), metadata.ino()) {
                return Err(std::io::Error::other(
                    "channel socket was replaced while it was inspected",
                ));
            }
            std::fs::remove_file(socket)
        }
        Err(error) => Err(std::io::Error::new(
            error.kind(),
            "cannot prove the channel socket is stale; left untouched",
        )),
    }
}

/// Locks the registry, tolerating poison (each admission is a whole
/// in-memory update).
pub(crate) fn lock_registry(registry: &Mutex<Registry>) -> MutexGuard<'_, Registry> {
    registry
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Creates or verifies the private channel directory: owned by this user
/// and not accessible by group or others. A missing directory is created
/// atomically with mode `0700` (never created wider and narrowed later), so
/// concurrent first callers all succeed; an existing directory is only
/// verified, never changed, and a group/other-accessible one is refused.
/// Returns the owner uid.
pub fn private_directory(path: &Path) -> std::io::Result<u32> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.is_dir() {
                return Err(std::io::Error::other(
                    "channel directory is not a directory",
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            use std::os::unix::fs::DirBuilderExt;
            // Created with mode 0700 in one step: there is no window in which
            // a concurrent first user could see a group-writable directory
            // (a parent's default ACL or the umask would otherwise grant one
            // before a later chmod). Only the final component is created
            // private; a missing ancestor keeps the ordinary creation rules.
            // Losing the creation race is fine: the winner's directory is
            // verified below like any existing one.
            if let Some(parent) = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
            {
                std::fs::create_dir_all(parent)?;
            }
            match std::fs::DirBuilder::new().mode(0o700).create(path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Err(error) => return Err(error),
    }
    let metadata = std::fs::symlink_metadata(path)?;
    let own = os::process_facts(std::process::id())
        .and_then(|facts| facts.uid)
        .ok_or_else(|| std::io::Error::other("own uid unreadable"))?;
    if metadata.uid() != own || metadata.mode() & 0o077 != 0 {
        return Err(std::io::Error::other(
            "channel directory must be owned by this user with mode 0700",
        ));
    }
    Ok(own)
}

impl ChannelServer {
    /// Binds `socket` (its directory must be private, see
    /// [`private_directory`]) and starts serving.
    ///
    /// Revalidates the private sibling route journal and records renewed core
    /// fences before accepting hooks. Call records are never recovered.
    ///
    /// Endpoint ownership: the exclusive `<socket>.lock` is taken first (a
    /// second live server refuses before inspecting anything) and held for
    /// the server's life. A stale socket left by a crashed server (this
    /// user's socket, connection refused, same inode) is removed so a restart
    /// binds again; a live listener, a symlink, a non-socket path or another
    /// user's socket is refused and never removed.
    pub fn start(
        socket: &Path,
        registry: Arc<Mutex<Registry>>,
        custody: Arc<dyn Custody>,
        timing: DispatchTiming,
    ) -> std::io::Result<ChannelServer> {
        Self::start_with_pull(socket, registry, custody, timing, None)
    }

    /// Starts like [`ChannelServer::start`] with opt-in Pull: `None` serves every
    /// hook exactly as `start`; a validated configuration plans pull for hooks
    /// that offer one of its generations (see [`pull`]).
    ///
    /// # Errors
    ///
    /// As [`ChannelServer::start`]. A deliver-enabled configuration whose new
    /// pull run cannot be recorded is not an error: it is logged, and the
    /// channel serves without Pull (deliver and shadow) for its lifetime.
    pub fn start_with_pull(
        socket: &Path,
        registry: Arc<Mutex<Registry>>,
        custody: Arc<dyn Custody>,
        timing: DispatchTiming,
        pull: Option<pull::PullConfig>,
    ) -> std::io::Result<ChannelServer> {
        let delivery = Arc::new(LocalDelivery::new(Arc::clone(&custody)));
        let pull = pull.map(|config| pull::PullState::new(config, Arc::clone(&custody)));
        Self::start_with_delivery(socket, registry, custody, timing, delivery, pull)
    }

    /// Starts the channel with an explicit delivery boundary, local producer
    /// custody and the Pull state built over that custody, if configured. A
    /// state that could not be built is logged and serves without Pull: a store
    /// that cannot record the run must not take Push down with it.
    ///
    /// # Errors
    ///
    /// Refuses an unsafe endpoint or any restored binding that cannot be recorded.
    pub(crate) fn start_with_delivery(
        socket: &Path,
        registry: Arc<Mutex<Registry>>,
        custody: Arc<dyn Custody>,
        timing: DispatchTiming,
        delivery: Arc<dyn DeliverySink>,
        pull: Option<Result<pull::PullState, String>>,
    ) -> std::io::Result<ChannelServer> {
        let configured = pull.is_some();
        let pull = pull.and_then(|state| {
            state
                .inspect_err(|_| {
                    log_event("warn", "pull_store_unavailable", &[("code", "run")]);
                })
                .ok()
        });
        let unavailable = configured && pull.is_none();
        let mut server = Self::start_limited(
            socket,
            registry,
            custody,
            timing,
            delivery,
            Limits::DEFAULT,
            pull.map(Arc::new),
        )?;
        server.pull_store_unavailable = unavailable;
        Ok(server)
    }

    /// What Pull does on this channel: `off`, `shadow`, `deliver`, or
    /// `store_unavailable` (configured, but off until the next restart).
    pub fn pull_state(&self) -> &'static str {
        if self.pull_store_unavailable {
            "store_unavailable"
        } else {
            self.state
                .pull
                .as_deref()
                .map_or("off", pull::PullState::label)
        }
    }

    /// What the daemon serving this channel reports about itself: its release
    /// identity and [`Self::pull_state`].
    pub fn daemon_info(&self) -> DaemonInfo {
        DaemonInfo {
            build: Some(format!(
                "{}+{}",
                env!("CARGO_PKG_VERSION"),
                option_env!("BRIDGE_BUILD_LABEL").unwrap_or("dev")
            )),
            pull: Some(self.pull_state().into()),
            system: None,
        }
    }

    /// Starts the channel with explicit connection limits, so a test can
    /// saturate it with few connections.
    ///
    /// # Errors
    ///
    /// As [`ChannelServer::start`].
    #[cfg(feature = "test-fixtures")]
    pub fn start_with_limits(
        socket: &Path,
        registry: Arc<Mutex<Registry>>,
        custody: Arc<dyn Custody>,
        timing: DispatchTiming,
        max_connections: usize,
        busy_grace: Duration,
    ) -> std::io::Result<ChannelServer> {
        let delivery = Arc::new(LocalDelivery::new(Arc::clone(&custody)));
        Self::start_limited(
            socket,
            registry,
            custody,
            timing,
            delivery,
            Limits {
                max_connections,
                busy_grace,
            },
            None,
        )
    }

    /// Shared start logic with the given connection limits and optional Pull.
    fn start_limited(
        socket: &Path,
        registry: Arc<Mutex<Registry>>,
        custody: Arc<dyn Custody>,
        timing: DispatchTiming,
        delivery: Arc<dyn DeliverySink>,
        limits: Limits,
        pull: Option<Arc<pull::PullState>>,
    ) -> std::io::Result<ChannelServer> {
        let directory = socket
            .parent()
            .ok_or_else(|| std::io::Error::other("channel socket has no directory"))?;
        let owner = private_directory(directory)?;
        let lock = lock_endpoint(socket)?;
        claim_stale_socket(socket, owner)?;
        let restored = lock_registry(&registry)
            .attach_journal(
                &socket.with_extension("bindings.json"),
                current_unix_millis(),
            )
            .map_err(std::io::Error::other)?;
        for attestation in restored {
            match delivery.observe_binding(&attestation, current_unix_millis()) {
                Ok(()) => {}
                Err(_) => {
                    return Err(std::io::Error::other(
                        "restored recipient fence could not be recorded",
                    ));
                }
            }
        }
        let listener = UnixListener::bind(socket)?;
        let metadata = std::fs::symlink_metadata(socket)?;
        std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        let store_id = lock_registry(&registry).attempt_store_id();
        let state = Arc::new(ChannelState {
            registry,
            custody,
            delivery,
            timing,
            pull,
            running: AtomicBool::new(true),
            active: Arc::new(AtomicUsize::new(0)),
            sessions: AtomicUsize::new(0),
            pending: AtomicUsize::new(0),
            busy_refusals: AtomicU64::new(0),
            limits,
            store_id,
            #[cfg(target_os = "linux")]
            owner_compaction_cursor: AtomicUsize::new(0),
        });
        let accept_state = Arc::clone(&state);
        let accept = std::thread::Builder::new()
            .name("bridge-adapter-channel".into())
            .spawn(move || accept_loop(listener, accept_state))?;
        Ok(ChannelServer {
            pull_store_unavailable: false,
            socket: socket.to_path_buf(),
            identity: (metadata.dev(), metadata.ino()),
            state,
            accept: Some(accept),
            _lock: lock,
        })
    }

    /// The bound socket path.
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// Connections refused with the typed busy reply since start. A refusal
    /// is a typed answer, never a drop: the client may repeat its request.
    pub fn busy_refusals(&self) -> u64 {
        self.state.busy_refusals.load(Ordering::SeqCst)
    }

    /// Connections currently being served and connections accepted but still
    /// waiting for a serving slot, in that order.
    pub fn load(&self) -> (usize, usize) {
        (
            self.state.active.load(Ordering::SeqCst),
            self.state.pending.load(Ordering::SeqCst),
        )
    }

    /// Stops accepting, waits for the accept loop and removes the socket
    /// only if it is still the inode this server bound. In-flight
    /// connections finish on their own threads; an unconfirmed drain still
    /// records `outcome_unknown`.
    pub fn stop(mut self) {
        self.shutdown();
    }

    /// Shared stop logic for [`ChannelServer::stop`] and drop.
    fn shutdown(&mut self) {
        self.state.running.store(false, Ordering::SeqCst);
        if let Some(accept) = self.accept.take() {
            let _ = accept.join();
        }
        if std::fs::symlink_metadata(&self.socket)
            .is_ok_and(|metadata| (metadata.dev(), metadata.ino()) == self.identity)
        {
            let _ = std::fs::remove_file(&self.socket);
        }
    }
}

impl Drop for ChannelServer {
    /// Stops like [`ChannelServer::stop`].
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Accepts connections until stopped, one bounded thread each.
///
/// No accepted connection is ever dropped silently. At the serving limit the
/// loop applies backpressure: it keeps accepted connections in a bounded
/// queue (and, when that is full, stops accepting so the kernel listen queue
/// holds them) until a serving slot frees. A connection that waits longer than
/// the grace period is refused with the typed busy reply and counted, so its
/// client learns that nothing ran and may repeat the request. Shutdown refuses
/// the still-waiting connections the same way.
fn accept_loop(listener: UnixListener, state: Arc<ChannelState>) {
    let mut next_attempt_maintenance = Instant::now();
    let mut waiting: VecDeque<(Instant, UnixStream)> = VecDeque::new();
    let mut refusals = RefusalLog::default();
    while state.running.load(Ordering::SeqCst) {
        if Instant::now() >= next_attempt_maintenance {
            // Maintenance must not block accepting requests while another
            // owner holds the registry. Retry on a later tick; admission also
            // sweeps expired reservations under the registry writer.
            match state.registry.try_lock() {
                Ok(mut registry) => registry.maintain_attempts(current_unix_millis()),
                Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                    poisoned
                        .into_inner()
                        .maintain_attempts(current_unix_millis());
                }
                Err(std::sync::TryLockError::WouldBlock) => (),
            }
            next_attempt_maintenance = Instant::now() + Duration::from_secs(1);
        }
        let mut progressed = false;
        // Only this thread raises `active`, so a free slot seen here stays free.
        while state.active.load(Ordering::SeqCst) < state.limits.max_connections
            && let Some((accepted, stream)) = waiting.pop_front()
        {
            state.pending.fetch_sub(1, Ordering::SeqCst);
            spawn_connection(stream, accepted, &state);
            progressed = true;
        }
        while waiting
            .front()
            .is_some_and(|(since, _)| since.elapsed() >= state.limits.busy_grace)
        {
            let (_, stream) = waiting.pop_front().expect("front was just seen");
            state.pending.fetch_sub(1, Ordering::SeqCst);
            refuse_busy(stream, &state);
            refusals.note();
            progressed = true;
        }
        if waiting.len() < MAX_PENDING {
            match listener.accept() {
                Ok((stream, _)) => {
                    waiting.push_back((Instant::now(), stream));
                    state.pending.fetch_add(1, Ordering::SeqCst);
                    progressed = true;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                }
            }
        }
        refusals.flush(&state);
        if !progressed {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    let deadline = Instant::now() + SHUTDOWN_REFUSAL_BUDGET;
    for (_, stream) in waiting {
        state.pending.fetch_sub(1, Ordering::SeqCst);
        if Instant::now() < deadline {
            refuse_busy(stream, &state);
            refusals.note();
        }
    }
    refusals.flush(&state);
}

/// One serving slot; dropping it lets the accept loop serve another connection.
struct Slot(Arc<AtomicUsize>);

impl Slot {
    /// Takes a slot; only the accept loop does, after it saw a free one.
    fn take(active: &Arc<AtomicUsize>) -> Self {
        active.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(active))
    }
}

impl Drop for Slot {
    /// Frees the slot.
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Serves `stream`, accepted at `accepted`, on a bounded thread; when no
/// thread can be created the connection is refused with the typed busy reply
/// instead of being dropped.
fn spawn_connection(stream: UnixStream, accepted: Instant, state: &Arc<ChannelState>) {
    let Ok(spare) = stream.try_clone() else {
        refuse_busy(stream, state);
        return;
    };
    let slot = Slot::take(&state.active);
    let connection_state = Arc::clone(state);
    let spawned = std::thread::Builder::new()
        .name("bridge-adapter-conn".into())
        .spawn(move || {
            serve(stream, accepted, &connection_state, slot);
        });
    if spawned.is_err() {
        refuse_busy(spare, state);
    }
}

/// Throttled log of busy refusals, so a flood costs one line per second.
#[derive(Default)]
struct RefusalLog {
    /// Refusals since the last line.
    unlogged: u64,
    /// When the last line was written.
    last: Option<Instant>,
}

impl RefusalLog {
    /// Notes one refusal.
    fn note(&mut self) {
        self.unlogged += 1;
    }

    /// Writes the counter line when refusals are unlogged and at most once a second.
    fn flush(&mut self, state: &ChannelState) {
        if self.unlogged == 0
            || self
                .last
                .is_some_and(|last| last.elapsed() < Duration::from_secs(1))
        {
            return;
        }
        log_event(
            "warn",
            "connections_refused_busy",
            &[
                ("code", BUSY_CODE),
                ("refused", &self.unlogged.to_string()),
                (
                    "refused_total",
                    &state.busy_refusals.load(Ordering::SeqCst).to_string(),
                ),
                ("active", &state.active.load(Ordering::SeqCst).to_string()),
                ("waiting", &state.pending.load(Ordering::SeqCst).to_string()),
            ],
        );
        self.unlogged = 0;
        self.last = Some(Instant::now());
    }
}

/// Refuses one accepted connection with the typed busy reply and counts it.
///
/// The request line is read first (bounded by [`REFUSAL_READ_BUDGET`]): the
/// reply must use the protocol the client speaks (B1 envelopes are correlated
/// by request id), and a connection closed with unread request bytes is reset
/// by the kernel, which would destroy the reply. Nothing is decoded, executed
/// or logged beyond the counter, so the identical request may be repeated.
fn refuse_busy(mut writer: UnixStream, state: &ChannelState) {
    state.busy_refusals.fetch_add(1, Ordering::SeqCst);
    let _ = writer.set_write_timeout(Some(REFUSAL_WRITE_BUDGET));
    let busy = ChannelResponse::Refused {
        class: BUSY_CLASS.into(),
        detail: BUSY_CODE.into(),
    };
    // Without a second descriptor the request cannot be read; the legacy
    // refusal is still typed and still better than a close.
    let Ok(half) = writer.try_clone() else {
        let _ = write_response(&mut writer, &busy);
        return;
    };
    let mut reader = BufReader::new(half);
    let line = read_line(&mut reader, REFUSAL_READ_BUDGET);
    let value = line
        .as_deref()
        .and_then(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|value| value.get("api_version").is_some());
    match (line.as_deref(), value) {
        (Some(line), Some(value))
            if value
                .get("op")
                .and_then(serde_json::Value::as_str)
                .is_some_and(attempt::is_attempt_operation) =>
        {
            attempt::busy(line, &state.store_id, &mut writer);
        }
        (Some(line), Some(_)) => producer::busy_v1(line, &mut writer),
        _ => {
            let _ = write_response(&mut writer, &busy);
        }
    }
}

/// Whether a channel refusal is the typed busy reply: the request was not
/// read, so a client may repeat it unchanged.
pub(crate) fn is_busy(class: &str, detail: &str) -> bool {
    class == BUSY_CLASS && detail == BUSY_CODE
}

/// Reads one bounded strict UTF-8 line under one absolute timeout. Partial
/// traffic never renews the caller-supplied budget. Initial ingress uses five
/// seconds; hook confirmation supplies its own configured handoff window.
/// EOF/oversize/timeout/errors return None.
fn read_line(reader: &mut BufReader<UnixStream>, budget: Duration) -> Option<String> {
    let deadline = Instant::now() + budget;
    let mut bytes = Vec::new();
    loop {
        let remaining = deadline.checked_duration_since(Instant::now())?;
        os::bound_read(reader.get_ref(), remaining).ok()?;
        let chunk = reader.fill_buf().ok()?;
        if chunk.is_empty() {
            return None;
        }
        let take = chunk
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(chunk.len(), |index| index + 1);
        if bytes.len() + take > MAX_REQUEST_BYTES {
            return None;
        }
        let complete = chunk[take - 1] == b'\n';
        bytes.extend_from_slice(&chunk[..take]);
        reader.consume(take);
        if complete {
            return String::from_utf8(bytes).ok();
        }
    }
}

/// Whether the client of a hook connection has already gone: its end of the
/// socket reports end of stream or a reset while it should be waiting for the
/// reply (it gave up after its own timeout). A hook client sends nothing more
/// before it is answered, so buffered bytes or a read that would block mean it
/// is still there, and the probe never consumes a byte. A connection whose
/// blocking mode cannot be restored is treated as gone, so nothing is
/// committed for a reply that could not be written.
fn client_gone(reader: &mut BufReader<UnixStream>) -> bool {
    if !reader.buffer().is_empty() || reader.get_ref().set_nonblocking(true).is_err() {
        return false;
    }
    let gone = match reader.fill_buf() {
        Ok(bytes) => bytes.is_empty(),
        Err(error) => error.kind() == std::io::ErrorKind::ConnectionReset,
    };
    gone || reader.get_ref().set_nonblocking(false).is_err()
}

/// The wire line of one response: its JSON and the newline.
fn response_line(response: &ChannelResponse) -> std::io::Result<Vec<u8>> {
    let mut line = serde_json::to_vec(response).map_err(std::io::Error::other)?;
    line.push(b'\n');
    Ok(line)
}

/// Writes one response line.
fn write_response(stream: &mut impl Write, response: &ChannelResponse) -> std::io::Result<()> {
    stream.write_all(&response_line(response)?)?;
    stream.flush()
}

/// Writes all of `bytes` and flushes. On failure, returns how many bytes the
/// writer accepted first: zero means no byte reached the peer.
fn write_counted(writer: &mut impl Write, bytes: &[u8]) -> Result<(), usize> {
    let mut sent = 0;
    while sent < bytes.len() {
        match writer.write(&bytes[sent..]) {
            Ok(0) => return Err(sent),
            Ok(count) => sent += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(sent),
        }
    }
    writer.flush().map_err(|_| sent)
}

/// Serves one protected connection, accepted at `accepted` (a pull plan's
/// budget counts from there). Native observation reads bypass executable
/// digest refresh so authorization precedes registry access and reads stay pure.
/// `slot` is held until the connection is served; a registered session gives it
/// back earlier.
fn serve(stream: UnixStream, accepted: Instant, state: &ChannelState, slot: Slot) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    // A failure here is the server's own (or the peer already left): the typed
    // busy reply tells a live client nothing ran, where a close would reset it.
    let Ok(peer) = os::peer_identity(&stream) else {
        refuse_busy(stream, state);
        return;
    };
    let Ok(mut writer) = stream.try_clone() else {
        refuse_busy(stream, state);
        return;
    };
    let mut reader = BufReader::new(stream);
    let Some(line) = read_line(&mut reader, IO_TIMEOUT) else {
        return;
    };
    let parsed = serde_json::from_str::<serde_json::Value>(&line).ok();
    if let Some(value) = parsed
        .as_ref()
        .filter(|value| value.get("api_version").is_some())
    {
        #[cfg(target_os = "linux")]
        if value
            .get("op")
            .and_then(serde_json::Value::as_str)
            .is_some_and(owner_v2::is_owner_operation)
        {
            owner_v2::serve(&line, peer, state, &mut writer);
            return;
        }
        if value
            .get("op")
            .and_then(serde_json::Value::as_str)
            .is_some_and(attempt::is_attempt_operation)
        {
            attempt::serve(&line, peer, state, &mut writer);
            return;
        }
        producer::serve_v1(&line, peer, state, &mut writer);
        return;
    }
    // Refresh configured relay/audience builds before legacy attestation; v1
    // registration/assertion paths refresh after decoding their operation.
    crate::registry::refresh_stale(&state.registry);
    let request: ChannelRequest = match serde_json::from_str(&line) {
        Ok(request) => request,
        Err(_) => {
            let _ = write_response(
                &mut writer,
                &CorrelationError::NotEvidence("malformed channel request".into()).into(),
            );
            return;
        }
    };
    match request {
        ChannelRequest::Attest { meta, seal } => {
            let now = current_unix_millis();
            let result = if seal {
                lock_registry(&state.registry)
                    .attest_and_seal(peer, &meta, now)
                    .map(|(caller, proof)| (caller, Some(proof)))
            } else {
                lock_registry(&state.registry)
                    .attest_caller(peer, &meta, now)
                    .map(|caller| (caller, None))
            };
            let response = match result {
                Ok((caller, proof)) => ChannelResponse::Caller {
                    relayed: caller.relayed(),
                    proof,
                    address: caller.address().clone(),
                    role: caller.role(),
                    native_id: caller.native_id().to_string(),
                    epoch: caller.epoch(),
                    observed_at_ms: caller.observed_at_ms(),
                    channel: caller.channel(),
                },
                Err(error) => {
                    log_event("warn", "caller_refused", &[("class", error.class())]);
                    error.into()
                }
            };
            let _ = write_response(&mut writer, &response);
        }
        ChannelRequest::Hook { harness, payload } => {
            let ask = parsed
                .as_ref()
                .and_then(|request| pull::ask_of(request, accepted));
            serve_hook(peer, harness, payload, ask, state, &mut reader, &mut writer);
        }
        ChannelRequest::SessionOffer {
            v,
            harness,
            producer_uid,
            producers,
        } => {
            let answer = supervised::offer(peer, state, v, harness, producer_uid, &producers);
            let _ = write_response(&mut writer, &answer);
        }
        ChannelRequest::SessionRegister(request) => {
            supervised::serve(&request, state, slot, &mut reader, &mut writer);
        }
        ChannelRequest::PullComplete { .. } => {
            let _ = write_response(
                &mut writer,
                &CorrelationError::NotEvidence("pull_complete without a plan".into()).into(),
            );
        }
        ChannelRequest::Flushed { .. } => {
            let _ = write_response(
                &mut writer,
                &CorrelationError::NotEvidence("flushed without a reply".into()).into(),
            );
        }
    }
}

/// Admits one hook event and, at a context point with inject granted, drains.
fn serve_hook(
    peer: os::PeerIdentity,
    harness: Harness,
    payload: serde_json::Value,
    ask: Option<pull::PullAsk>,
    state: &ChannelState,
    reader: &mut BufReader<UnixStream>,
    writer: &mut UnixStream,
) {
    let payload: HookPayload = match serde_json::from_value(payload) {
        Ok(payload) => payload,
        Err(_) => {
            let _ = write_response(
                writer,
                &CorrelationError::NotEvidence("malformed hook payload".into()).into(),
            );
            return;
        }
    };
    if client_gone(reader) {
        log_event("warn", "hook_abandoned", &[]);
        return;
    }
    // The process proof reads only the immutable configuration and the OS, so
    // it runs without the registry lock; the commit re-checks the proven
    // incarnations under the lock before deciding anything.
    let probe = lock_registry(&state.registry).harness_probe(harness);
    let evidence = crate::registry::probe_hook(&probe, peer, harness, &payload);
    let mut registry = lock_registry(&state.registry);
    if client_gone(reader) {
        drop(registry);
        log_event("warn", "hook_abandoned", &[]);
        return;
    }
    let now = current_unix_millis();
    let admitted = registry.admit_proven_hook(harness, &payload, now, evidence);
    let pull_offer = ask.filter(|_| state.pull.is_some()).map(|ask| {
        let epoch = admitted
            .as_ref()
            .ok()
            .and_then(|admission| registry.inject_epoch(&admission.address));
        (ask, epoch)
    });
    drop(registry);
    let admission = match admitted {
        Ok(admission) => admission,
        Err(error) => {
            log_event("warn", "hook_refused", &[("class", error.class())]);
            let _ = write_response(writer, &error.into());
            return;
        }
    };
    // Every admitted root SessionStart replaces the context, even one whose
    // hook is refused below.
    if let Some(pull) = state.pull.as_deref() {
        pull.observe(&admission);
    }
    if let Some(attestation) = &admission.renewed
        && state.delivery.observe_binding(attestation, now).is_err()
    {
        log_event("warn", "binding_fence_refused", &[]);
        let _ = write_response(writer, &ChannelResponse::Ok);
        return;
    }
    #[cfg(target_os = "linux")]
    if admission.kind == crate::registry::HookKind::SessionEnd
        && harness == Harness::CODEX
        && admission.role == ActorRole::Root
    {
        let candidate = lock_registry(&state.registry)
            .live_resume_candidate(&admission.address)
            .ok();
        if let Some(candidate) = candidate
            && let Some(full) = candidate.full_live_stamp()
        {
            let _ = lock_registry(&state.registry).commit_live_stamp(&candidate, full);
        }
    }
    if let Some(token) = admission.token {
        let _ = write_response(writer, &ChannelResponse::CallToken { token });
        return;
    }
    let step = pull::serve(
        state, harness, &admission, &payload, pull_offer, reader, writer,
    );
    reply_hook(state, peer, harness, &admission, step, reader, writer);
}

/// Replies to an admitted hook after its pull step: pulled items, then the
/// push frames drained at a context point with inject granted, in one reply
/// whose matching flush confirmation decides every frame's outcome and the
/// pulled cookies. An abandoned plan reserves nothing. An exchanged system
/// shadow plan can drain Push while the peer and host window allow it, and a
/// system deliver reply too late for the drain RPC carries its items alone.
/// Frames past their deadline, or whose hook left before any reply byte was written, are
/// recorded known unsent and stay queued. So are the frames of a pulled reply
/// that would start after its plan's safe reply time: that hook gets `ok`,
/// and its pulled items are skipped without a cookie write. The reply is
/// rendered before these last checks, and its write is counted: frames of a
/// write that failed before the peer took any byte stay queued the same way,
/// while a failure after any byte left keeps an unknown outcome.
///
/// Frames that Push took on its own turn arrive already reserved and follow the
/// same rules. A drain that had the whole reply restarts the count to that turn
/// unless its frames stay queued.
fn reply_hook(
    state: &ChannelState,
    peer: os::PeerIdentity,
    harness: Harness,
    admission: &HookAdmission,
    step: pull::Step,
    reader: &mut BufReader<UnixStream>,
    writer: &mut impl Write,
) {
    let mut first = None;
    let (pulled, shadow, shadow_completion) = match step {
        pull::Step::Plain => (None, None, None),
        pull::Step::PushFirst(frames) => {
            first = Some(frames);
            (None, None, None)
        }
        pull::Step::Pulled(pulled) => (Some(pulled), None, None),
        pull::Step::Shadow(window, completion) => (None, Some(window), completion),
        pull::Step::Held | pull::Step::Abandoned => {
            // This exchange cannot hand off queued Push.
            let _ = write_response(writer, &ChannelResponse::Ok);
            return;
        }
    };
    let pull_text = pulled.as_ref().map_or("", pull::Pulled::text);
    let push_first = first.is_some();
    // Whether Push had the whole reply to itself in a drain that worked.
    let mut whole_reply = push_first;
    let mut frames = match (first, &admission.drain) {
        (Some(frames), _) => frames,
        (None, None) => Vec::new(),
        (None, Some(attestation)) => {
            if !pull::system_drain_allowed(state, admission, attestation.endpoint_epoch()) {
                let _ = write_response(writer, &ChannelResponse::Ok);
                return;
            }
            // The authority check may wait on the registry. Check the peer
            // and the full RPC budget again at the actual reservation boundary.
            if let Some(window) = shadow {
                if client_gone(reader) {
                    return;
                }
                if !window.can_drain() {
                    let _ = write_response(writer, &ChannelResponse::Ok);
                    return;
                }
            }
            // A reply that is already late (a slow `empty` commit, say) starts
            // no reservation: nothing is taken, so the frames stay queued.
            if pulled.as_ref().is_some_and(pull::Pulled::reply_late)
                || shadow.is_some_and(pull::ShadowWindow::reply_late)
            {
                log_reply_late(admission);
                let _ = write_response(writer, &ChannelResponse::Ok);
                return;
            }
            // Reserve + invoking + frozen manifest commit in one core
            // transaction, before any payload byte can leave. Pulled items
            // keep their share of the bounded hook reply.
            let now = current_unix_millis();
            let tool_boundary = admission.kind == crate::registry::HookKind::PostToolUse;
            let drained = if pulled.as_ref().is_some_and(|pulled| !pulled.can_drain()) {
                // Too late for a full coordinator RPC: the pulled items still
                // leave in time, and the frames stay queued.
                log_event("info", "drain_deferred", &[("code", "reply_window")]);
                Ok(HookSelection::Idle)
            } else {
                let reserved = pulled.as_ref().map_or(0, pull::Pulled::reserved_wire_bytes);
                whole_reply = reserved == 0;
                match reserved {
                    0 => state
                        .delivery
                        .drain_hook(attestation, now, &state.timing, tool_boundary),
                    reserved => state.delivery.drain_hook_reserving(
                        attestation,
                        now,
                        &state.timing,
                        tool_boundary,
                        reserved,
                    ),
                }
            };
            match drained {
                Ok(selection) => selection.into_frames(),
                Err(_) => {
                    whole_reply = false;
                    log_event("warn", "drain_refused", &[]);
                    Vec::new()
                }
            }
        }
    };
    let now = current_unix_millis();
    if frames.iter().any(|(_, record)| record.deadline_ms <= now) {
        let evidence = "hook frame deadline elapsed before reply";
        defer_unsent(state, frames.drain(..), evidence, now);
        whole_reply = false;
    }
    if whole_reply && frames.is_empty() {
        pull::push_served(state, admission, false);
    }
    if frames.is_empty() && pull_text.is_empty() {
        let _ = write_response(writer, &ChannelResponse::Ok);
        return;
    }
    // Rendered first, so only the write follows the last checks.
    let mut context = pull_text.to_owned();
    if !context.is_empty() && !frames.is_empty() {
        context.push_str("\n\n");
    }
    let mut includes_note = false;
    for (_, record) in &frames {
        let text = record.recipient_text();
        includes_note |= text.len() != record.manifest.len();
        context.push_str(&text);
    }
    if hook_context_bytes(harness).is_some_and(|ceiling| context.len() > ceiling) {
        // One event too large for any reply: the host shows a preview and the
        // path of the full text.
        log_event(
            "warn",
            "hook_reply_oversized",
            &[
                ("hook_event", admission.kind.as_str()),
                ("harness", harness.as_str()),
                ("bytes", &context.len().to_string()),
            ],
        );
    }
    let stdout = serde_json::json!({
        "hookSpecificOutput": {
            "hookEventName": admission.kind.as_str(),
            "additionalContext": context,
        }
    })
    .to_string();
    let digest = sha256_hex(stdout.as_bytes());
    let line = response_line(&ChannelResponse::Inject {
        stdout,
        digest: digest.clone(),
    });
    // A hook that left while custody reserved its frames, or while the reply
    // was rendered, was sent no reply byte, so they stay queued for a later
    // hook.
    if client_gone(reader) {
        let evidence = "hook left before the reply was written";
        defer_unsent(state, frames, evidence, current_unix_millis());
        return;
    }
    // A slow reservation can push a pulled reply past its plan's safe reply
    // time, where the host could end the hook before it prints and confirms.
    // No reply byte has left yet, so the frames stay queued and the pulled
    // items go unacknowledged.
    if pulled.as_ref().is_some_and(pull::Pulled::reply_late)
        || shadow.is_some_and(pull::ShadowWindow::reply_late)
    {
        log_reply_late(admission);
        let evidence = "hook reply time ran out before the reply was written";
        defer_unsent(state, frames, evidence, current_unix_millis());
        let _ = write_response(writer, &ChannelResponse::Ok);
        return;
    }
    let sent = match &line {
        Ok(line) => write_counted(writer, line),
        Err(_) => Err(0),
    };
    // Once any reply byte may have left, a hand-off may exist: only a matching
    // flush confirmation is positive evidence; everything else is a retained
    // unknown outcome. A write that failed before the peer took a byte handed
    // nothing, so its frames stay queued and the pulled items go
    // unacknowledged.
    let completion = pulled
        .as_ref()
        .and_then(pull::Pulled::completion)
        .or(shadow_completion.as_ref());
    let confirmation = match sent {
        Ok(()) => read_confirmation(
            reader,
            Duration::from_millis(state.timing.handoff_ms.min(30_000)),
            completion,
        ),
        Err(0) => {
            log_unconfirmed(admission, pull_text);
            let evidence = "hook took no byte of the reply";
            defer_unsent(state, frames, evidence, current_unix_millis());
            return;
        }
        Err(_) => None,
    };
    if whole_reply {
        pull::push_served(state, admission, push_first);
    }
    let outcome = match confirmation {
        Some(ChannelRequest::Flushed { digest: echoed }) if echoed == digest => {
            let mut evidence = format!(
                "hook {} pid {} flushed {}",
                admission.kind.as_str(),
                peer.pid,
                harness.as_str(),
            );
            // The wire digest confirms the rendered bytes. Keep the owner
            // note, pulled items and their derived digest out of durable
            // evidence.
            if !includes_note && pull_text.is_empty() {
                use std::fmt::Write as _;
                let _ = write!(evidence, " digest {}", &digest[..16]);
            }
            Outcome::HookSubmitted { evidence }
        }
        Some(_) => Outcome::OutcomeUnknown {
            reason: "hook confirmation did not match the handed reply".into(),
        },
        None => Outcome::OutcomeUnknown {
            reason: "hook reply possibly handed without a flush confirmation".into(),
        },
    };
    let confirmed = matches!(outcome, Outcome::HookSubmitted { .. });
    if !confirmed {
        log_unconfirmed(admission, pull_text);
    }
    let now = current_unix_millis();
    for (delivery, _) in frames {
        if state
            .delivery
            .record_outcome(&delivery, outcome.clone(), now)
            .is_err()
        {
            log_event("error", "hook_outcome_unrecorded", &[]);
        }
    }
    // Pull cookies follow only the verified flush of the reply that carried
    // all their items.
    if confirmed && let Some(pulled) = pulled {
        pull::commit_flushed(state, admission, pulled);
    }
}

/// Records, without values, a reply abandoned because its safe start passed.
fn log_reply_late(admission: &HookAdmission) {
    log_event(
        "warn",
        "pull_abandoned",
        &[
            ("hook_event", admission.kind.as_str()),
            ("code", "reply_late"),
        ],
    );
}

/// Records, without values, a reply carrying Pull items that got no matching
/// flush confirmation, so its cookies stay as they were.
fn log_unconfirmed(admission: &HookAdmission, pull_text: &str) {
    if !pull_text.is_empty() {
        log_event(
            "warn",
            "pull_unconfirmed",
            &[("hook_event", admission.kind.as_str())],
        );
    }
}

/// Reads the hook's flush confirmation under one absolute `budget`. On a
/// connection whose plan accepted `completion`, it first consumes up to
/// [`pull::MAX_COMPLETION_REPEATS`] byte-identical repeats of that line; they
/// never renew the budget, write nothing and change nothing. Any other line,
/// including one further repeat or a conflicting completion, is decoded as
/// the confirmation, which then cannot match.
fn read_confirmation(
    reader: &mut BufReader<UnixStream>,
    budget: Duration,
    completion: Option<&pull::Completion>,
) -> Option<ChannelRequest> {
    let deadline = Instant::now() + budget;
    let mut repeats = 0;
    loop {
        let line = read_line(reader, deadline.checked_duration_since(Instant::now())?)?;
        if repeats < pull::MAX_COMPLETION_REPEATS
            && completion.is_some_and(|completion| completion.repeated_by(&line))
        {
            repeats += 1;
            continue;
        }
        return serde_json::from_str(&line).ok();
    }
}

/// Records reserved hook `frames` as known unsent at `now`, with `evidence`
/// of the local fence that kept every reply byte back, so custody requeues
/// them for a later hook.
fn defer_unsent(
    state: &ChannelState,
    frames: impl IntoIterator<Item = (DeliveryRef, AttemptRecord)>,
    evidence: &str,
    now: u64,
) {
    for (delivery, _) in frames {
        let outcome = Outcome::DeferredKnownUnsent {
            evidence: evidence.into(),
        };
        if state
            .delivery
            .record_outcome(&delivery, outcome, now)
            .is_err()
        {
            log_event("error", "hook_outcome_unrecorded", &[]);
        }
    }
}

#[cfg(test)]
mod tests {
    //! Channel endpoint ownership: only a positively stale socket of this user
    //! is reclaimed, under an exclusive lock; nothing else is ever removed.
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A fresh private scratch directory (mode 0700) under `TMPDIR`.
    fn scratch(tag: &str) -> PathBuf {
        let entropy = os::random_bytes().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "{tag}{:x}",
            u64::from_le_bytes(entropy[..8].try_into().unwrap())
        ));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    /// Runs [`private_directory`] on `path` from `threads` threads released
    /// together; panics if any caller is refused, returns the owner uids.
    fn race_private_directory(path: &Path, threads: usize) -> Vec<u32> {
        let barrier = std::sync::Barrier::new(threads);
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..threads)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        private_directory(path)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap().expect("no false refusal"))
                .collect()
        })
    }

    /// Concurrent first callers of [`private_directory`] all succeed on a
    /// missing directory, which is private from the moment it exists (no
    /// window with the umask or an inherited default ACL), while an existing
    /// group-accessible directory is still refused and left unchanged.
    /// Many rounds make the former create-then-chmod window observable.
    #[test]
    fn concurrent_private_directory_creation_has_no_insecure_window() {
        let root = scratch("pd");
        for round in 0..64 {
            let path = root.join(format!("r{round}/channel"));
            let owners = race_private_directory(&path, 16);
            assert!(owners.windows(2).all(|pair| pair[0] == pair[1]));
            assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o700);
        }
        let path = root.join("r0/channel");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(private_directory(&path).is_err(), "insecure dir refused");
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o775);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Under a parent default ACL that grants the group write access, a new
    /// directory is still private (the creation mode caps the ACL mask) and
    /// concurrent creators do not refuse each other. Skipped when `setfacl`
    /// is unavailable or the filesystem rejects ACLs.
    #[test]
    fn private_directory_ignores_a_parent_default_acl() {
        let root = scratch("pa");
        let applied = std::process::Command::new("setfacl")
            .args(["-d", "-m", "g::rwx,o::rx"])
            .arg(&root)
            .status()
            .is_ok_and(|status| status.success());
        if applied {
            for round in 0..64 {
                let path = root.join(format!("c{round}"));
                race_private_directory(&path, 8);
                assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o077, 0);
            }
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A hook client still waiting is not gone, nor is one whose extra bytes are
    /// already buffered (they stay unconsumed for the confirmation read, and
    /// the stream stays blocking); a client that closed its end is gone.
    #[test]
    fn client_gone_detects_only_a_closed_peer() {
        let (server, mut client) = UnixStream::pair().unwrap();
        let mut reader = BufReader::new(server);
        assert!(!client_gone(&mut reader), "a waiting client is present");
        client.write_all(b"pending\n").unwrap();
        assert!(!client_gone(&mut reader), "unread bytes are not an exit");
        assert!(!client_gone(&mut reader), "buffered bytes are not an exit");
        drop(client);
        // A plain buffered read: macOS refuses to set a socket timeout once the
        // peer is gone, which would make `read_line` fail for a reason unrelated
        // to what this test proves.
        let mut line = String::new();
        std::io::BufRead::read_line(&mut reader, &mut line).unwrap();
        assert_eq!(
            line, "pending\n",
            "nothing was consumed and blocking reads still work"
        );
        assert!(client_gone(&mut reader), "a closed client is gone");
    }

    /// A line the peer sent before it closed is still read, on macOS too, where
    /// a socket timeout can no longer be set; then the stream has ended.
    #[test]
    fn a_line_sent_before_the_peer_closed_is_read() {
        let (server, mut client) = UnixStream::pair().unwrap();
        let mut reader = BufReader::new(server);
        client.write_all(b"flushed\n").unwrap();
        drop(client);
        let budget = Duration::from_secs(5);
        assert_eq!(read_line(&mut reader, budget).as_deref(), Some("flushed\n"));
        assert_eq!(read_line(&mut reader, budget), None);
    }

    /// A crashed server's socket (bound, listener gone) is removed; a live
    /// listener, a symlink to a stale socket, a regular file and a directory
    /// are refused and left exactly in place; an absent path is fine.
    #[test]
    fn only_a_positively_stale_own_socket_is_claimed() {
        let dir = scratch("cs");
        let uid = os::process_facts(std::process::id()).unwrap().uid.unwrap();
        let path = dir.join("c.sock");
        claim_stale_socket(&path, uid).unwrap();
        drop(UnixListener::bind(&path).unwrap());
        assert!(path.exists(), "a dropped listener leaves its socket file");
        claim_stale_socket(&path, uid).unwrap();
        assert!(!path.exists(), "the stale socket is reclaimed");
        let live = UnixListener::bind(&path).unwrap();
        let error = claim_stale_socket(&path, uid).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
        assert!(
            UnixStream::connect(&path).is_ok(),
            "the live endpoint survives"
        );
        drop(live);
        let error = claim_stale_socket(&path, uid + 1).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        assert!(path.exists(), "another user's socket is never removed");
        let link = dir.join("l.sock");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        claim_stale_socket(&link, uid).unwrap_err();
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(path.exists(), "a symlink target is never touched");
        let file = dir.join("f.sock");
        std::fs::write(&file, b"foreign").unwrap();
        claim_stale_socket(&file, uid).unwrap_err();
        assert_eq!(std::fs::read(&file).unwrap(), b"foreign");
        let directory = dir.join("d.sock");
        std::fs::create_dir(&directory).unwrap();
        claim_stale_socket(&directory, uid).unwrap_err();
        assert!(directory.is_dir());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The endpoint lock admits one holder at a time and is released on drop;
    /// a symlink at the lock path is refused untouched.
    #[test]
    fn the_endpoint_lock_is_exclusive() {
        let dir = scratch("cl");
        let path = dir.join("c.sock");
        let held = lock_endpoint(&path).unwrap();
        let error = lock_endpoint(&path).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
        drop(held);
        drop(lock_endpoint(&path).unwrap());
        let other = dir.join("o.sock");
        std::os::unix::fs::symlink(dir.join("c.sock.lock"), dir.join("o.sock.lock")).unwrap();
        lock_endpoint(&other).unwrap_err();
        assert!(
            std::fs::symlink_metadata(dir.join("o.sock.lock"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
