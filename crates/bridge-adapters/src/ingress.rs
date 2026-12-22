//! Opt-in producer ingress for one other local account (`[[producer_ingress]]`).
//!
//! Off by default: the standalone native daemon opens a listener only for an
//! explicit entry, and the Linux system service refuses the table. Each entry
//! binds one socket, one kernel peer UID and one publisher identity:
//!
//! - The kernel peer UID of every accepted connection is compared with
//!   `peer_uid` before a byte is read; any other user is closed unanswered.
//! - One strict v1 request per connection. Legacy, operator and malformed
//!   lines get a v1 refusal and are never interpreted any other way.
//! - The request credential must authenticate a publisher grant whose
//!   identity is exactly `publisher` (otherwise `auth`) before custody is
//!   touched.
//! - Only `capabilities` (narrowed to this surface), `publish` and `status`
//!   of an own event are served. A publication must name one explicit
//!   canonical address, use `message` mode and `keep_all`, not be urgent, have
//!   kind [`INGRESS_KIND`] and carry no delivery scope. Core grant, native
//!   scope, replay, expiry and custody rules still apply. Every other
//!   operation, selector or publication shape is `forbidden` and commits
//!   nothing.
//!
//! The socket lives in an existing operator-provisioned directory owned by the
//! daemon user that no group or other user can write. It is created with mode
//! 0660 and must carry the configured `socket_gid`, a group shared with the
//! peer account (inherited from a set-group-ID directory, or assigned when the
//! daemon is a member). Mode and group only make the socket reachable; the
//! kernel UID check and the credential are the authorization.
//!
//! Lifecycle:
//!
//! - **Start** has two steps. [`prepare_all`] binds and verifies every
//!   endpoint without serving any. [`ProducerIngress::serve_all`] then enables
//!   them together, so a start that fails part-way has served nothing and
//!   leaves no socket behind.
//! - **Stop** also has two steps, so a daemon never waits for one ingress
//!   before signalling the next or stopping its other servers.
//!   [`ProducerIngress::signal_stop`] stops accepting, releases the service
//!   and closes every connection still reading its request.
//!   [`ProducerIngress::finish_stop`] waits for requests already being
//!   answered, up to a deadline the caller shares across ingresses.
//! - **Service reference.** Only a request being processed holds the service,
//!   so idle, partial or slow clients cannot keep it alive past its drain.

use std::collections::HashMap;
use std::io::{self, BufReader};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use bridge_core::Running;
use bridge_core::service::{current_unix_millis, log_event};
use bridge_core::wire::{read_bounded_line, write_line};
use bridge_protocol::{
    ApiError, Capabilities, Destination, ErrorClass, Features, MAX_ID_BYTES, MAX_REQUEST_BYTES,
    Mode, MutationEffect, Operation, OperationResult, PUBLICATION_TTL_CAPABILITY, Policy,
    PolicyKind, PublishParams, Request, Response, RetryHint, StatusSelector,
    TERMINAL_CUSTODY_STATES_CAPABILITY, decode_request, encode_response, validate_id,
};
use serde::Deserialize;

/// The only event kind a producer ingress admits: the Space lab message kind.
pub const INGRESS_KIND: &str = "space.message";

/// Operation names a producer ingress may advertise; core names outside this
/// set are removed from its capabilities.
const ADVERTISED: [&str; 5] = [
    "capabilities",
    "status",
    "publish",
    TERMINAL_CUSTODY_STATES_CAPABILITY,
    PUBLICATION_TTL_CAPABILITY,
];

/// Connections served at once per ingress; later peers wait in the kernel
/// listen queue within their own client deadline.
const MAX_CONNECTIONS: usize = 16;

/// Budget for the request line (first byte and whole line) and the response.
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Longest wait, from the stop signal, for requests still being answered.
/// A daemon gives one such budget to all of its ingresses together. Idle and
/// partial readers are closed at the signal and never wait for it.
pub const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Mode of the bound socket: the daemon user and the socket group may connect.
const SOCKET_MODE: u32 = 0o660;

/// One configured producer ingress endpoint (`[[producer_ingress]]`).
///
/// It names no secret; the credential stays in the referenced grant.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressConfig {
    /// Absolute socket path inside an existing operator-provisioned directory
    /// owned by the daemon user that no group or other user can write.
    pub socket: PathBuf,
    /// The only kernel peer UID served; never 0.
    pub peer_uid: u32,
    /// Group the socket must carry with mode 0660, shared with the peer
    /// account; never 0.
    pub socket_gid: u32,
    /// Publisher identity every request credential must authenticate as.
    pub publisher: String,
}

/// Checks every configured ingress against the core and channel settings
/// before anything starts, without touching the filesystem.
///
/// Each socket must be absolute without `..`, distinct from the core socket,
/// the channel and every other ingress; `peer_uid` and `socket_gid` must be
/// non-zero; `publisher` must name a configured publisher grant with
/// `[grant.producer_v1]` (not an operator or diagnostics grant). Returns the
/// first problem as a static, value-free message.
pub fn validate(
    entries: &[IngressConfig],
    core: &bridge_core::Config,
    channel: &Path,
) -> Result<(), &'static str> {
    for (index, entry) in entries.iter().enumerate() {
        if !entry.socket.is_absolute()
            || entry.socket.file_name().is_none()
            || entry
                .socket
                .components()
                .any(|component| component == Component::ParentDir)
        {
            return Err("producer ingress socket must be an absolute path without '..'");
        }
        if entry.socket == core.socket
            || entry.socket == channel
            || entries[..index]
                .iter()
                .any(|other| other.socket == entry.socket)
        {
            return Err("producer ingress socket must differ from every other endpoint");
        }
        if entry.peer_uid == 0 || entry.socket_gid == 0 {
            return Err("producer ingress peer_uid and socket_gid must be non-zero");
        }
        if !core.grants.iter().any(|grant| {
            grant.publisher == entry.publisher
                && !grant.admin
                && !grant.diagnostics
                && grant.producer_v1.is_some()
        }) {
            return Err("producer ingress publisher has no producer v1 publisher grant");
        }
    }
    Ok(())
}

/// A bound and verified producer ingress endpoint that serves nothing yet.
///
/// A peer may already connect, but no connection is accepted or read until
/// [`ProducerIngress::serve_all`] enables every endpoint of one start
/// together. Dropping it, for example because a later endpoint failed, closes
/// it unserved (a peer that connected meanwhile gets no answer) and removes the
/// socket if it is still the bound inode; the lock file is kept.
pub struct PreparedIngress {
    /// The configuration it was prepared from.
    config: IngressConfig,
    /// The bound non-blocking listener; taken when serving starts.
    listener: Option<UnixListener>,
    /// Socket inode identity, so only this endpoint is ever removed.
    identity: (u64, u64),
    /// Exclusive `<socket>.lock`; moves to the serving ingress.
    lock: Option<std::fs::File>,
}

/// A serving producer ingress endpoint; dropping it stops it like
/// [`ProducerIngress::stop`].
pub struct ProducerIngress {
    /// The configuration it serves.
    config: IngressConfig,
    /// Socket inode identity, so a stop removes only this endpoint.
    identity: (u64, u64),
    /// State shared with the accept and connection threads.
    state: Arc<IngressState>,
    /// The accept loop; `None` once the stop has completed.
    accept: Option<JoinHandle<()>>,
    /// Exclusive `<socket>.lock`, held for the ingress's whole life.
    _lock: Option<std::fs::File>,
}

/// Shared state of one serving ingress.
struct IngressState {
    /// The only kernel peer UID served.
    peer_uid: u32,
    /// Publisher identity every credential must authenticate as.
    publisher: String,
    /// The core service until the stop signal. A connection takes it only
    /// while processing a request that it has completely read, so no idle,
    /// partial or slow client keeps the service alive past its drain.
    service: Mutex<Option<Arc<Running>>>,
    /// Set once for every endpoint of one start after all are ready; nothing
    /// is accepted before.
    enabled: Arc<AtomicBool>,
    /// Cleared to stop accepting.
    accepting: AtomicBool,
    /// Connections being served.
    active: AtomicUsize,
    /// Admitted connections whose read half the stop signal shuts down.
    readers: Mutex<Readers>,
}

/// Registry of admitted connections, so a stop can close every connection
/// that is still reading its request.
#[derive(Default)]
struct Readers {
    /// Set by the stop signal; a connection admitted later is closed at once.
    closed: bool,
    /// Key of the next registered connection.
    next: u64,
    /// A clone of each admitted stream by key.
    streams: HashMap<u64, UnixStream>,
}

/// Locks `mutex`, recovering the guard if a thread panicked while holding it.
/// Each guarded update is a single assignment, insertion or removal, so the
/// data stays consistent.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Prepares every entry in order without serving any.
///
/// # Errors
///
/// The first entry that cannot be prepared; every endpoint prepared before it
/// is closed unserved and its socket removed, so a failed start leaves nothing
/// bound.
pub fn prepare_all(entries: &[IngressConfig]) -> io::Result<Vec<PreparedIngress>> {
    entries.iter().map(PreparedIngress::prepare).collect()
}

impl PreparedIngress {
    /// Binds and verifies `config.socket` without serving it.
    ///
    /// Takes `<socket>.lock` first (a second live server refuses before
    /// anything is inspected), removes only a positively stale socket of this
    /// user, binds, gives the socket `config.socket_gid` (already inherited
    /// from a set-group-ID directory, or assigned when the daemon is a member
    /// of that group) and mode 0660, and verifies owner, group, mode and inode.
    ///
    /// # Errors
    ///
    /// An unsafe or missing directory, a live or foreign path, a group the
    /// kernel refuses to assign, or any I/O failure. A socket bound by this
    /// call is removed again when a later step fails.
    pub fn prepare(config: &IngressConfig) -> io::Result<PreparedIngress> {
        let directory = config
            .socket
            .parent()
            .ok_or_else(|| io::Error::other("producer ingress socket has no directory"))?;
        let owner = provisioned_directory(directory)?;
        let lock = lock_endpoint(&config.socket)?;
        claim_stale_socket(&config.socket, owner)?;
        let listener = UnixListener::bind(&config.socket)?;
        let bound = std::fs::symlink_metadata(&config.socket)?;
        let identity = (bound.dev(), bound.ino());
        // From here a failure drops `prepared`, which removes the socket.
        let prepared = PreparedIngress {
            config: config.clone(),
            listener: Some(listener),
            identity,
            lock: Some(lock),
        };
        assign_group_and_mode(&config.socket, identity, owner, config.socket_gid)?;
        if let Some(listener) = &prepared.listener {
            listener.set_nonblocking(true)?;
        }
        Ok(prepared)
    }

    /// The bound socket path.
    pub fn socket(&self) -> &Path {
        &self.config.socket
    }
}

impl Drop for PreparedIngress {
    /// Closes an endpoint that never served and removes its socket if it is
    /// still the bound inode; nothing to do once serving took it over.
    fn drop(&mut self) {
        if let Some(listener) = self.listener.take() {
            drop(listener);
            remove_if_same(&self.config.socket, self.identity);
        }
    }
}

impl ProducerIngress {
    /// Prepares one endpoint and serves it against `service`:
    /// [`PreparedIngress::prepare`], then [`ProducerIngress::serve_all`].
    ///
    /// # Errors
    ///
    /// As for those two steps; nothing is left bound or served.
    pub fn start(config: &IngressConfig, service: Arc<Running>) -> io::Result<ProducerIngress> {
        let prepared = PreparedIngress::prepare(config)?;
        ProducerIngress::serve_all(vec![prepared], &service)?
            .pop()
            .ok_or_else(|| io::Error::other("producer ingress did not start"))
    }

    /// Serves every prepared endpoint against `service`, all at once.
    ///
    /// Each endpoint first gets its accept thread, and no thread accepts a
    /// connection before all exist. A failure therefore serves nothing: the
    /// endpoints that already have a thread are stopped, the rest are closed,
    /// and every socket is removed. Once all serve, one
    /// `producer_ingress_started` line is logged per endpoint.
    ///
    /// # Errors
    ///
    /// A thread that cannot be created.
    pub fn serve_all(
        prepared: Vec<PreparedIngress>,
        service: &Arc<Running>,
    ) -> io::Result<Vec<ProducerIngress>> {
        let enabled = Arc::new(AtomicBool::new(false));
        let mut started = Vec::with_capacity(prepared.len());
        for endpoint in prepared {
            // On an error, `started` and the remaining endpoints are dropped.
            started.push(ProducerIngress::spawn(endpoint, service, &enabled)?);
        }
        enabled.store(true, Ordering::SeqCst);
        for ingress in &started {
            let config = &ingress.config;
            log_event(
                "info",
                "producer_ingress_started",
                &[
                    ("socket", &config.socket.display().to_string()),
                    ("peer_uid", &config.peer_uid.to_string()),
                    ("socket_gid", &config.socket_gid.to_string()),
                    ("publisher", &config.publisher),
                ],
            );
        }
        Ok(started)
    }

    /// Gives one prepared endpoint its accept thread, which accepts nothing
    /// until `enabled` is set. A thread that cannot be created closes the
    /// endpoint and removes its socket.
    fn spawn(
        mut prepared: PreparedIngress,
        service: &Arc<Running>,
        enabled: &Arc<AtomicBool>,
    ) -> io::Result<ProducerIngress> {
        let Some(listener) = prepared.listener.take() else {
            return Err(io::Error::other(
                "producer ingress endpoint is not prepared",
            ));
        };
        let state = Arc::new(IngressState {
            peer_uid: prepared.config.peer_uid,
            publisher: prepared.config.publisher.clone(),
            service: Mutex::new(Some(Arc::clone(service))),
            enabled: Arc::clone(enabled),
            accepting: AtomicBool::new(true),
            active: AtomicUsize::new(0),
            readers: Mutex::new(Readers::default()),
        });
        let accept_state = Arc::clone(&state);
        let accept = std::thread::Builder::new()
            .name("bridge-producer-ingress".into())
            .spawn(move || accept_loop(listener, accept_state));
        match accept {
            Ok(accept) => Ok(ProducerIngress {
                config: prepared.config.clone(),
                identity: prepared.identity,
                state,
                accept: Some(accept),
                _lock: prepared.lock.take(),
            }),
            Err(error) => {
                // The listener went with the unspawned closure.
                remove_if_same(&prepared.config.socket, prepared.identity);
                Err(error)
            }
        }
    }

    /// The bound socket path.
    pub fn socket(&self) -> &Path {
        &self.config.socket
    }

    /// Starts the stop without waiting, so several endpoints and the other
    /// servers of a daemon stop together.
    ///
    /// No further connection is accepted. The service is released, so a
    /// request read after this point is refused as `service_stopping`. Every
    /// admitted connection has its read half shut down: one that is still
    /// waiting for or reading its request ends at once without an answer,
    /// while a request already read is still answered. Idempotent.
    pub fn signal_stop(&self) {
        self.state.accepting.store(false, Ordering::SeqCst);
        let released = lock(&self.state.service).take();
        drop(released);
        let mut readers = lock(&self.state.readers);
        readers.closed = true;
        for stream in readers.streams.values() {
            let _ = stream.shutdown(std::net::Shutdown::Read);
        }
    }

    /// Completes the stop by `deadline`.
    ///
    /// Signals the stop if that has not happened yet and joins the accept
    /// thread. It then waits until `deadline` for connections still being
    /// answered, logging `producer_ingress_drain_timeout` if any remain.
    /// Finally it removes the socket only if it is still the inode this
    /// ingress bound. The lock file is kept, as for the other endpoints.
    pub fn finish_stop(mut self, deadline: Instant) {
        self.finish(deadline);
    }

    /// Stops now: [`ProducerIngress::signal_stop`], then
    /// [`ProducerIngress::finish_stop`] within [`DRAIN_TIMEOUT`].
    pub fn stop(self) {
        self.finish_stop(Instant::now() + DRAIN_TIMEOUT);
    }

    /// Shared completion of the stop methods and drop; idempotent.
    fn finish(&mut self, deadline: Instant) {
        self.signal_stop();
        let Some(accept) = self.accept.take() else {
            return;
        };
        let _ = accept.join();
        while self.state.active.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        if self.state.active.load(Ordering::SeqCst) > 0 {
            log_event("warn", "producer_ingress_drain_timeout", &[]);
        }
        remove_if_same(&self.config.socket, self.identity);
    }
}

impl Drop for ProducerIngress {
    /// Stops like [`ProducerIngress::stop`] unless the stop already completed.
    fn drop(&mut self) {
        self.finish(Instant::now() + DRAIN_TIMEOUT);
    }
}

/// Verifies the operator-provisioned socket directory without changing it: an
/// existing real directory owned by this daemon's user that no group or other
/// user can write. Returns the owner UID.
fn provisioned_directory(path: &Path) -> io::Result<u32> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|_| io::Error::other("producer ingress directory unavailable"))?;
    let own = crate::os::process_facts(std::process::id())
        .and_then(|facts| facts.uid)
        .ok_or_else(|| io::Error::other("own uid unreadable"))?;
    if !metadata.is_dir() || metadata.uid() != own || metadata.mode() & 0o022 != 0 {
        return Err(io::Error::other(
            "producer ingress directory must exist, be owned by this user and not be writable by group or others",
        ));
    }
    Ok(own)
}

/// Takes the exclusive advisory `<socket>.lock` (created 0600 if absent and
/// kept afterwards, since removing it would reopen the race it closes). A
/// non-regular lock path is refused untouched; a held lock refuses with
/// `WouldBlock`.
fn lock_endpoint(socket: &Path) -> io::Result<std::fs::File> {
    let mut name = socket.as_os_str().to_owned();
    name.push(".lock");
    let path = PathBuf::from(name);
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) if !metadata.file_type().is_file() => {
            return Err(io::Error::other(
                "producer ingress lock path is not a regular file",
            ));
        }
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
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
        Err(std::fs::TryLockError::WouldBlock) => Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "another server owns this producer ingress",
        )),
        Err(std::fs::TryLockError::Error(error)) => Err(error),
    }
}

/// Clears `socket` for binding only when it is positively stale; called with
/// the endpoint lock held.
///
/// Absent: nothing to do. A socket of `owner` that refuses a connection and is
/// still the inspected inode is removed. A live listener, a symlink, another
/// file type, another user's socket, a replaced inode or any connect error
/// other than a refusal is left untouched and refused.
fn claim_stale_socket(socket: &Path, owner: u32) -> io::Result<()> {
    let metadata = match std::fs::symlink_metadata(socket) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        other => other?,
    };
    if !metadata.file_type().is_socket() || metadata.uid() != owner {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "producer ingress path is not a socket of this user; left untouched",
        ));
    }
    match crate::os::connect_unix(socket, Instant::now() + Duration::from_secs(3)) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "a live server already owns the producer ingress socket",
        )),
        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
            let again = std::fs::symlink_metadata(socket)?;
            if (again.dev(), again.ino()) != (metadata.dev(), metadata.ino()) {
                return Err(io::Error::other(
                    "producer ingress socket was replaced while it was inspected",
                ));
            }
            std::fs::remove_file(socket)
        }
        Err(error) => Err(io::Error::new(
            error.kind(),
            "cannot prove the producer ingress socket is stale; left untouched",
        )),
    }
}

/// Gives the freshly bound socket group `gid` and mode 0660, then verifies the
/// same inode is a socket owned by `owner` with exactly that group and mode.
///
/// The group is changed (without following links) only when the socket did
/// not already inherit it; the kernel permits that only for a member of the
/// group, so a group neither inherited nor held refuses the start.
fn assign_group_and_mode(
    socket: &Path,
    identity: (u64, u64),
    owner: u32,
    gid: u32,
) -> io::Result<()> {
    let replaced = || io::Error::other("producer ingress socket changed while it was prepared");
    let current = std::fs::symlink_metadata(socket)?;
    if (current.dev(), current.ino()) != identity {
        return Err(replaced());
    }
    if current.gid() != gid {
        std::os::unix::fs::lchown(socket, None, Some(gid)).map_err(|_| {
            io::Error::other(
                "producer ingress socket cannot get socket_gid; use a set-group-ID directory of that group or run the daemon as a member",
            )
        })?;
    }
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(SOCKET_MODE))?;
    let verified = std::fs::symlink_metadata(socket)?;
    if !verified.file_type().is_socket()
        || (verified.dev(), verified.ino()) != identity
        || verified.uid() != owner
        || verified.gid() != gid
        || verified.mode() & 0o7777 != SOCKET_MODE
    {
        return Err(replaced());
    }
    Ok(())
}

/// Removes `socket` only while it is still the inode `identity`.
fn remove_if_same(socket: &Path, identity: (u64, u64)) {
    if std::fs::symlink_metadata(socket)
        .is_ok_and(|metadata| (metadata.dev(), metadata.ino()) == identity)
    {
        let _ = std::fs::remove_file(socket);
    }
}

/// Accepts until stopped, and nothing before every endpoint of the start is
/// enabled.
///
/// The kernel peer UID of each connection is checked before a byte is read
/// and before the connection takes a serving slot. Any other user is closed
/// unanswered and counted in a log line written at most once a second. At
/// most [`MAX_CONNECTIONS`] connections are served at once; while all are busy
/// nothing is accepted.
fn accept_loop(listener: UnixListener, state: Arc<IngressState>) {
    let mut refused: u64 = 0;
    let mut logged: Option<Instant> = None;
    while state.accepting.load(Ordering::SeqCst) {
        if !state.enabled.load(Ordering::SeqCst)
            || state.active.load(Ordering::SeqCst) >= MAX_CONNECTIONS
        {
            std::thread::sleep(Duration::from_millis(5));
            continue;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                if crate::os::peer_uid(&stream).ok() == Some(state.peer_uid) {
                    spawn_connection(stream, &state);
                } else {
                    // Dropped here: closed before any byte was read.
                    refused += 1;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
        if refused > 0 && logged.is_none_or(|last| last.elapsed() >= Duration::from_secs(1)) {
            log_event(
                "warn",
                "producer_ingress_peer_refused",
                &[("refused", &refused.to_string())],
            );
            refused = 0;
            logged = Some(Instant::now());
        }
    }
}

/// Releases one serving slot and its reader registration when its connection
/// ends, also on a panic.
struct SlotGuard {
    /// State owning the slot counter and the reader registry.
    state: Arc<IngressState>,
    /// Reader registry key, once registered.
    reader: Option<u64>,
}

impl Drop for SlotGuard {
    /// Unregisters the reader and returns the slot; never panics.
    fn drop(&mut self) {
        if let Some(key) = self.reader {
            lock(&self.state.readers).streams.remove(&key);
        }
        self.state.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Serves one admitted connection on its own thread.
///
/// The connection is first registered so the stop signal can shut its read
/// half down. A connection admitted after the signal, one that cannot be
/// registered, or one for which no thread can be created is closed unanswered
/// and its slot returned.
fn spawn_connection(stream: UnixStream, state: &Arc<IngressState>) {
    state.active.fetch_add(1, Ordering::SeqCst);
    let mut guard = SlotGuard {
        state: Arc::clone(state),
        reader: None,
    };
    let Ok(clone) = stream.try_clone() else {
        return;
    };
    {
        let mut readers = lock(&state.readers);
        if readers.closed {
            return;
        }
        let key = readers.next;
        readers.next = key.wrapping_add(1);
        readers.streams.insert(key, clone);
        guard.reader = Some(key);
    }
    let spawned = std::thread::Builder::new()
        .name("bridge-ingress-conn".into())
        .spawn(move || {
            let guard = guard;
            serve(stream, &guard.state);
        });
    // On failure the closure, its stream and its guard are dropped.
    drop(spawned);
}

/// Reads one bounded request line, answers it and closes. An idle,
/// oversized, non-UTF-8 or truncated line closes without an answer; no request
/// text, credential or payload is logged.
fn serve(stream: UnixStream, state: &IngressState) {
    let _ = stream.set_nonblocking(false);
    let Ok(read_half) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(read_half);
    let mut writer = stream;
    let Ok(Some(line)) = read_bounded_line(&mut reader, MAX_REQUEST_BYTES, IO_TIMEOUT, IO_TIMEOUT)
    else {
        return;
    };
    // A response that cannot be encoded is not acknowledged; the client
    // reconciles its own request identity.
    if let Ok(bytes) = encode_response(&answer(state, &line)) {
        let _ = write_line(&mut writer, &bytes, IO_TIMEOUT);
    }
}

/// Decodes one line strictly and builds its correlated v1 response. Mutation
/// refusals carry `not_committed` (unless the core reported otherwise) and the
/// request's reconciliation key; read refusals carry neither.
fn answer(state: &IngressState, line: &str) -> Response {
    let request = match decode_request(line.as_bytes()) {
        Ok(request) => request,
        Err(error) => {
            let class = if error.field == "api_version" {
                ErrorClass::Unsupported
            } else {
                ErrorClass::Invalid
            };
            return Response::error(request_id_of(line), refusal(class, "invalid_v1_request"));
        }
    };
    match handle(state, &request) {
        Ok(result) => Response::ok(&request.request_id, result),
        Err(mut error) => {
            if let Some(key) = request.reconciliation() {
                error.effect.get_or_insert(MutationEffect::NotCommitted);
                error.reconciliation = Some(key);
            }
            Response::error(&request.request_id, error)
        }
    }
}

/// The correlation ID of an undecodable line when it is a bounded identifier,
/// otherwise a fixed placeholder; nothing else from the line is reflected.
fn request_id_of(line: &str) -> String {
    serde_json::from_str::<serde_json::Value>(line)
        .ok()
        .and_then(|value| {
            value
                .get("request_id")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
        .filter(|id| validate_id("request_id", id, MAX_ID_BYTES).is_ok())
        .unwrap_or_else(|| "invalid-request".into())
}

/// Authenticates the configured publisher, then dispatches only the served
/// operations.
///
/// The service is taken for this request only and is released before the
/// answer is written. After the stop signal it is gone, and the request is
/// refused as `service_stopping`. Everything runs under the core storage lock,
/// which also fences the service stop exactly as on the core socket.
fn handle(state: &IngressState, request: &Request) -> Result<OperationResult, ApiError> {
    let Some(service) = lock(&state.service).clone() else {
        return Err(refusal(ErrorClass::Unavailable, "service_stopping"));
    };
    let credential = request.credential.expose();
    service.with_storage(|storage| {
        if !service.is_running() {
            return Err(refusal(ErrorClass::Unavailable, "service_stopping"));
        }
        let authorizer = storage.producer_authorizer()?;
        let grant = authorizer.authenticate(credential)?;
        if grant.producer() != state.publisher {
            return Err(refusal(ErrorClass::Auth, "invalid_producer_credential"));
        }
        match &request.operation {
            Operation::Capabilities(_) => storage
                .capabilities_v1(credential)
                .map(|capabilities| OperationResult::Capabilities(narrow(capabilities))),
            Operation::Publish(params) => {
                if !admissible(params) {
                    return Err(refusal(
                        ErrorClass::Forbidden,
                        "ingress_publication_not_allowed",
                    ));
                }
                storage
                    .publish_v1(credential, params, &current_unix_millis)
                    .map(OperationResult::Publish)
            }
            Operation::Status(params) => match params.selector {
                StatusSelector::Event { .. } | StatusSelector::EventWithTerminalStates { .. } => {
                    storage
                        .status_v1(credential, &params.selector, current_unix_millis())
                        .map(OperationResult::Status)
                }
                StatusSelector::Registration { .. } | StatusSelector::Route { .. } => {
                    Err(refusal(ErrorClass::Forbidden, "ingress_status_not_allowed"))
                }
            },
            Operation::ObserveRecipient(_)
            | Operation::ResolveRecipient(_)
            | Operation::RegisterCall(_)
            | Operation::PublishUrgent(_)
            | Operation::CloseRoute(_)
            | Operation::ConsumeAssertion(_)
            | Operation::RetireDeliveryScope(_) => Err(refusal(
                ErrorClass::Forbidden,
                "ingress_operation_not_allowed",
            )),
        }
    })
}

/// Whether a publication has the only admitted shape: one explicit address
/// already in canonical form, `message` mode, `keep_all`, not urgent, kind
/// [`INGRESS_KIND`] and no delivery scope. Grant and custody checks follow.
fn admissible(params: &PublishParams) -> bool {
    let Destination::Address { address } = &params.destination else {
        return false;
    };
    bridge_core::NativeAddress::parse(address)
        .is_ok_and(|parsed| parsed.to_canonical_string() == *address)
        && params.mode == Mode::Message
        && params.policy == Policy::KeepAll
        && !params.urgent
        && params.kind == INGRESS_KIND
        && params.delivery_scope_key.is_none()
}

/// Narrows core capabilities to what this ingress admits: only the advertised
/// operations, `message`, `keep_all` and [`INGRESS_KIND`] (when the grant
/// allows them), no reply policies, evidence variants, native contracts, open
/// routes or optional features. Other limits, versions, retention and the
/// grant's `direct_address` and `native_scopes` facts are kept, since core
/// applies nonempty native scopes to direct-address publication.
fn narrow(mut capabilities: Capabilities) -> Capabilities {
    capabilities
        .operations
        .retain(|operation| ADVERTISED.contains(&operation.as_str()));
    capabilities.limits.open_routes = 0;
    capabilities.evidence_variants.clear();
    capabilities.native_contracts.clear();
    capabilities.modes.retain(|mode| *mode == Mode::Message);
    capabilities
        .policies
        .retain(|policy| *policy == PolicyKind::KeepAll);
    capabilities.reply_policies.clear();
    let grant = &mut capabilities.grant;
    grant.allowed_modes.retain(|mode| *mode == Mode::Message);
    grant
        .allowed_policies
        .retain(|policy| *policy == PolicyKind::KeepAll);
    let kind_allowed = grant
        .allowed_kinds
        .iter()
        .any(|kind| kind == "*" || kind == INGRESS_KIND);
    grant.allowed_kinds = if kind_allowed {
        vec![INGRESS_KIND.into()]
    } else {
        Vec::new()
    };
    grant.reply_policies.clear();
    capabilities.features = Features {
        consume_assertion: false,
        delivery_scopes: false,
        host_observations: false,
    };
    capabilities
}

/// A static secret-safe refusal without mutation facts; [`answer`] adds the
/// effect and reconciliation key for mutations.
fn refusal(class: ErrorClass, reason: &str) -> ApiError {
    ApiError {
        class,
        reason: reason.into(),
        retry_hint: RetryHint::Never,
        effect: None,
        reconciliation: None,
        detail: "Bridge refused this request.".into(),
    }
}

#[cfg(test)]
mod tests {
    //! Pure admission, narrowing and configuration rules of the ingress.

    use super::*;
    use bridge_protocol::{Metadata, Payload};

    /// The exact publication shape the Space lab sends.
    fn exact() -> PublishParams {
        PublishParams {
            destination: Destination::Address {
                address: "beta-host/claude-code/claude-main/session-1".into(),
            },
            event_id: "space-event".into(),
            kind: INGRESS_KIND.into(),
            payload: Payload::new("synthetic text").unwrap(),
            mode: Mode::Message,
            urgent: false,
            policy: Policy::KeepAll,
            metadata: Metadata::new(),
            expires_at_ms: Some(4_000_000_000_000),
            ttl_ms: None,
            delivery_scope_key: None,
        }
    }

    /// Only the exact shape is admissible; each single deviation is refused.
    #[test]
    fn only_the_exact_publication_shape_is_admissible() {
        assert!(admissible(&exact()));
        let mut ttl = exact();
        ttl.expires_at_ms = None;
        ttl.ttl_ms = Some(60_000);
        assert!(admissible(&ttl), "relative expiry stays a core choice");
        let deviations: [fn(&mut PublishParams); 9] = [
            |p| {
                p.destination = Destination::Route {
                    route_key: "route".into(),
                }
            },
            |p| {
                p.destination = Destination::Address {
                    address: "beta-host/claude-code/claude-main/a%2fb".into(),
                }
            },
            |p| {
                p.destination = Destination::Address {
                    address: "not-an-address".into(),
                }
            },
            |p| p.mode = Mode::Inject,
            |p| p.mode = Mode::Auto,
            |p| {
                p.policy = Policy::Batch {
                    group: "group".into(),
                }
            },
            |p| p.urgent = true,
            |p| p.kind = "space.other".into(),
            |p| p.delivery_scope_key = Some("scope".into()),
        ];
        for deviate in deviations {
            let mut params = exact();
            deviate(&mut params);
            assert!(!admissible(&params), "{:?}", params.destination);
        }
    }

    /// Validation refuses relative, aliasing, duplicate and privileged entries
    /// and publishers without a publisher grant.
    #[test]
    fn configuration_is_validated_before_start() {
        let core: bridge_core::Config = toml::from_str(
            r#"
database = "/state/bridge.db"
socket = "/state/core.sock"
[limits]
max_admitted_events = 10
[[grant]]
token = "publisher-token-0001"
publisher = "agent-space"
recipients = []
kinds = []
modes = []
policies = []
[grant.producer_v1]
direct_address = true
[[grant]]
token = "legacy-token-0000001"
publisher = "legacy-only"
recipients = []
kinds = []
modes = []
policies = []
[[grant]]
token = "operator-token-00001"
publisher = "bridge-ops"
admin = true
recipients = []
kinds = []
modes = []
policies = []
"#,
        )
        .unwrap();
        let channel = Path::new("/state/ch/c.sock");
        let entry = IngressConfig {
            socket: "/run/space-bridge/ingress.sock".into(),
            peer_uid: 2001,
            socket_gid: 2001,
            publisher: "agent-space".into(),
        };
        assert_eq!(validate(&[], &core, channel), Ok(()));
        assert_eq!(
            validate(std::slice::from_ref(&entry), &core, channel),
            Ok(())
        );
        let invalid: [fn(&mut IngressConfig); 9] = [
            |e| e.socket = "relative.sock".into(),
            |e| e.socket = "/run/space-bridge/../core.sock".into(),
            |e| e.socket = "/state/core.sock".into(),
            |e| e.socket = "/state/ch/c.sock".into(),
            |e| e.peer_uid = 0,
            |e| e.socket_gid = 0,
            |e| e.publisher = "bridge-ops".into(),
            |e| e.publisher = "legacy-only".into(),
            |e| e.publisher = "unknown".into(),
        ];
        for change in invalid {
            let mut changed = entry.clone();
            change(&mut changed);
            assert!(validate(&[changed], &core, channel).is_err());
        }
        assert!(validate(&[entry.clone(), entry], &core, channel).is_err());
    }

    /// An unknown key in an ingress entry is a configuration error.
    #[test]
    fn entries_refuse_unknown_keys() {
        let text = r#"
socket = "/run/space-bridge/ingress.sock"
peer_uid = 2001
socket_gid = 2001
publisher = "agent-space"
kinds = ["*"]
"#;
        assert!(toml::from_str::<IngressConfig>(text).is_err());
    }
}
