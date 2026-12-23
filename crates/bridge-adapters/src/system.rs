//! One Linux system service coordinating native workers under their own UIDs.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant};

use bridge_core::dispatch::{
    AttemptFence, AttemptRecord, AttemptState, Attestation, DispatchTiming, EffectiveMode,
};
use bridge_core::recovery::EvidenceTier;
use bridge_core::service::current_unix_millis;
use bridge_core::{Harness, NativeAddress};
use serde::{Deserialize, Serialize};

use crate::system_ipc::{BindingFacts, Event, HookFrame, Request, Response, WireOutcome};
use crate::system_link::{Incoming, Link};

/// The real coordinator and worker for tests that cannot start as root.
#[cfg(feature = "test-fixtures")]
pub mod fixture;
mod supervise;

/// One root-approved native namespace served by exactly one account.
#[derive(Clone, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
struct Scope {
    /// Host component of the native address.
    host: String,
    /// Canonical native harness name.
    harness: String,
    /// Native store namespace owned by this account.
    namespace: String,
}

/// One fixed non-root account and its existing private Bridge configuration.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Account {
    /// System account name.
    name: String,
    /// Expected numeric user identity.
    uid: u32,
    /// Expected primary group identity.
    gid: u32,
    /// Expected home directory.
    home: PathBuf,
    /// Existing native daemon configuration, read only after dropping UID.
    daemon_config: PathBuf,
    /// Existing root relay configuration, read only after dropping UID.
    interfaces_config: PathBuf,
    /// Explicit fresh database path, only when the administrator approved one.
    #[serde(default)]
    new_database: Option<PathBuf>,
    /// Native namespaces this account may attest.
    scopes: Vec<Scope>,
}

/// Protected system configuration, never a source of native identity proof.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SystemConfig {
    /// Internal configuration format version.
    version: u32,
    /// Explicitly permitted Linux accounts.
    accounts: Vec<Account>,
}

/// Refuses writable, non-root or symlinked system configuration and ancestors.
fn trusted_root_file(path: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err("system configuration path is not absolute".into());
    }
    for entry in std::iter::once(path).chain(path.ancestors().skip(1)) {
        let meta = fs::symlink_metadata(entry).map_err(|_| "system path unreadable")?;
        let correct_type = if entry == path {
            meta.file_type().is_file()
        } else {
            meta.file_type().is_dir()
        };
        if !correct_type || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err("system path is not root-owned and protected".into());
        }
    }
    Ok(())
}

/// Checks the account against the host passwd database without a shell.
fn check_passwd(account: &Account) -> Result<(), String> {
    let output = Command::new("/usr/bin/getent")
        .args(["passwd", &account.name])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .output()
        .map_err(|_| "account lookup failed")?;
    if !output.status.success() {
        return Err("configured account is unavailable".into());
    }
    let text = std::str::from_utf8(&output.stdout).map_err(|_| "account record invalid")?;
    let fields: Vec<_> = text.trim_end().split(':').collect();
    if fields.len() != 7
        || fields[0] != account.name
        || fields[2].parse::<u32>().ok() != Some(account.uid)
        || fields[3].parse::<u32>().ok() != Some(account.gid)
        || Path::new(fields[5]) != account.home
    {
        return Err("configured account identity changed".into());
    }
    Ok(())
}

/// Validates fixed accounts and returns the unique native namespace map.
fn validate_config(config: &SystemConfig) -> Result<BTreeMap<Scope, u32>, String> {
    if config.version != 1 || config.accounts.is_empty() {
        return Err("unsupported or empty system configuration".into());
    }
    let mut names = HashSet::new();
    let mut uids = HashSet::new();
    let mut scopes = BTreeMap::new();
    for account in &config.accounts {
        if account.name.is_empty()
            || !account
                .name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
            || account.uid == 0
            || account.gid == 0
            || !account.home.is_absolute()
            || !account.daemon_config.is_absolute()
            || !account.interfaces_config.is_absolute()
            || account.new_database.as_ref().is_some_and(|path| {
                !path.is_absolute()
                    || !path.starts_with(account.home.join(".agent-bridge"))
                    || path
                        .components()
                        .any(|component| matches!(component, std::path::Component::ParentDir))
            })
            || !names.insert(account.name.clone())
            || !uids.insert(account.uid)
            || account.scopes.is_empty()
        {
            return Err("invalid or duplicate system account".into());
        }
        for scope in &account.scopes {
            let harness = Harness::parse(&scope.harness).map_err(|_| "invalid harness")?;
            if harness.as_str() != scope.harness
                || NativeAddress::new(&scope.host, harness, &scope.namespace, "probe").is_err()
                || scopes.insert(scope.clone(), account.uid).is_some()
            {
                return Err("invalid or duplicate native namespace".into());
            }
        }
    }
    Ok(scopes)
}

/// Rejects remaining processes from an earlier generation of this system unit.
fn check_cgroup_empty() -> Result<(), String> {
    let cgroup = fs::read_to_string("/proc/self/cgroup").map_err(|_| "cgroup unavailable")?;
    let relative = cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::/"))
        .ok_or("cgroup v2 unavailable")?;
    if relative.split('/').any(|part| part == "..") || !relative.ends_with("agent-bridge.service") {
        return Err("unexpected system service cgroup".into());
    }
    let path = Path::new("/sys/fs/cgroup").join(relative);
    let mut groups = vec![path];
    let own = std::process::id();
    while let Some(group) = groups.pop() {
        let processes = fs::read_to_string(group.join("cgroup.procs"))
            .map_err(|_| "service cgroup processes unavailable")?;
        for pid in processes.lines() {
            if pid.parse::<u32>().ok() != Some(own) {
                return Err("previous service processes still exist".into());
            }
        }
        for entry in fs::read_dir(group).map_err(|_| "service cgroup unavailable")? {
            let entry = entry.map_err(|_| "service cgroup unavailable")?;
            if entry
                .file_type()
                .map_err(|_| "service cgroup unavailable")?
                .is_dir()
            {
                groups.push(entry.path());
            }
        }
    }
    Ok(())
}

/// Runs the root-owned system service with one protected configuration path.
pub fn run_system(arguments: &[String]) -> ExitCode {
    match run_system_inner(arguments) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            bridge_core::service::log_event(
                "error",
                "system_service_failed",
                &[("detail", &error)],
            );
            ExitCode::FAILURE
        }
    }
}

/// Parses and starts the fixed system service.
fn run_system_inner(arguments: &[String]) -> Result<(), String> {
    let [path] = arguments else {
        return Err("expected one system configuration path".into());
    };
    let path = Path::new(path);
    trusted_root_file(path)?;
    let text = fs::read_to_string(path).map_err(|_| "system configuration unreadable")?;
    let config: SystemConfig = toml::from_str(&text).map_err(|_| "invalid system configuration")?;
    let scopes = validate_config(&config)?;
    for account in &config.accounts {
        check_passwd(account)?;
    }
    check_cgroup_empty()?;
    coordinate(config, scopes)
}

/// Bound of one ordinary call or binding step of one account. A call waits for
/// synced commits queued before it, each of which can take a second on a
/// saturated disk. A dead worker is noticed at once by its closed connection, so
/// this bound only finds a hung one.
const RPC_TIMEOUT: Duration = Duration::from_secs(20);
/// Bound of each phase of an orderly stop.
const STOP_TIMEOUT: Duration = Duration::from_secs(10);
/// Bound of the drain of admitted jobs during an orderly stop.
const STOP_DRAIN: Duration = Duration::from_secs(45);
/// The caller's hook deadline is three seconds; leave time for the response.
const HOOK_TIMEOUT: Duration = Duration::from_millis(2400);
/// A native hand-off can wait for its own receipt deadline.
const SEND_TIMEOUT: Duration = Duration::from_secs(65);
/// A binding waits for an earlier one of its session and for a hook that still
/// confirms its frames (at most 30 seconds and a commit).
const BINDING_WAIT: Duration = Duration::from_secs(120);
/// Bound of a worker's whole binding request. It only guards against a wedged
/// coordinator, which bounds every step itself; a lost link ends it at once.
pub(crate) const BINDING_TIMEOUT: Duration = Duration::from_secs(600);
/// Hook drains that may wait for one source at a time. Further hooks skip it,
/// so one slow account cannot take all coordinator jobs.
const MAX_SOURCE_DRAINS: usize = 4;
/// All coordinator request handlers and background jobs share this bound.
const MAX_JOBS: usize = 64;
/// Requests of one account that run at a time. Its further bindings wait and its
/// further hook drains get no frames, so one account cannot take all jobs.
const PEER_JOBS: usize = 12;
/// Accounts' requests start only below this number of jobs. The rest stays free
/// for confirmations, on which a waiting binding can depend.
const REQUEST_JOBS: usize = MAX_JOBS * 3 / 4;
/// A worker has at most this many calls open (its link's own bound).
const MAX_WAITING: usize = 64;
/// Endpoint epochs follow the clock in Unix milliseconds. One further ahead than
/// a day is wrong and would raise the epoch of every other account.
const MAX_EPOCH_LEAD_MS: u64 = 24 * 60 * 60 * 1000;
/// Retain delayed evidence without allowing an unbounded in-memory index.
const MAX_TICKETS: usize = 4096;

/// A delayed observation waiting for the initial result or another observation.
enum TicketUpdate {
    Closed,
    Outcome(WireOutcome),
    Evidence {
        publisher: String,
        event_id: String,
        tier: EvidenceTier,
        detail: String,
    },
}

/// Whether an endpoint epoch can come from a clock close to this one.
fn plausible_epoch(epoch: u64) -> bool {
    epoch <= current_unix_millis().saturating_add(MAX_EPOCH_LEAD_MS)
}

/// Source ownership and the entire immutable fence of a possible hand-off.
struct Ticket {
    source: u32,
    target: u32,
    fence: AttemptFence,
    initial: bool,
    processing: bool,
    /// The target's worker is gone; only what it already reported is recorded.
    retired: bool,
    callback_open: bool,
    updates: VecDeque<TicketUpdate>,
    hook: Option<(NativeAddress, u64)>,
}

/// How far one account's current worker has come.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// No usable worker.
    Down,
    /// Its store takes bindings, but it admits and delivers nothing.
    Prepared,
    /// It passed every startup phase.
    Serving,
}

/// One account's worker as the coordinator sees it.
struct Worker {
    /// Progress of the current worker.
    stage: Stage,
    /// Process of the current worker, 0 before the first start.
    pid: u32,
    /// Relay of the serving worker, else 0.
    relay_pid: u32,
    /// Latest bindings its store has not confirmed; at most one per address.
    owed: HashMap<NativeAddress, BindingFacts>,
}

/// The replaceable connection of one account and why it was lost.
struct Slot {
    /// Connection of the current worker.
    link: Mutex<Option<Link>>,
    /// First known cause of the current loss.
    fault: Mutex<Option<String>>,
    /// Running requests of this account, at most [`PEER_JOBS`].
    requests: AtomicUsize,
}

impl Slot {
    /// A slot for an account whose worker has not started.
    fn new() -> Self {
        Self {
            link: Mutex::new(None),
            fault: Mutex::new(None),
            requests: AtomicUsize::new(0),
        }
    }

    /// The current connection, also once it is closed.
    fn get(&self) -> Option<Link> {
        self.link.lock().ok()?.clone()
    }

    /// Closes the current connection only.
    fn close(&self) {
        if let Some(link) = self.get() {
            link.close();
        }
    }

    /// Consumes the current connection's coalesced hint.
    fn take_work_hint(&self) -> bool {
        self.get().is_some_and(|link| link.take_work_hint())
    }

    /// Keeps the first cause; later ones follow from it.
    fn note(&self, fault: String) {
        if let Ok(mut current) = self.fault.lock() {
            current.get_or_insert(fault);
        }
    }

    /// Consumes the cause of the current loss.
    fn take_fault(&self) -> String {
        let fault = self.fault.lock().ok().and_then(|mut fault| fault.take());
        fault.unwrap_or_else(|| "worker closed its connection".into())
    }
}

/// Short-held coordinator state; no lock is retained during a worker RPC.
struct CoordinatorState {
    frozen: HashSet<NativeAddress>,
    busy: HashMap<NativeAddress, bool>,
    native_busy: HashSet<u32>,
    maintenance: HashSet<u32>,
    polling: HashSet<u32>,
    /// Workers whose post-commit hint has not been picked up by a poll.
    work_hints: HashSet<u32>,
    windows: BTreeMap<u32, VecDeque<NativeAddress>>,
    cursors: BTreeMap<u32, Option<NativeAddress>>,
    turns: HashMap<NativeAddress, u32>,
    tickets: HashMap<u64, Ticket>,
    next_ticket: u64,
    /// Every configured account.
    workers: BTreeMap<u32, Worker>,
    /// Unanswered hook drains per source.
    draining: HashMap<u32, usize>,
    /// Newest endpoint epoch announced per recipient (bounded like `turns`).
    newest: HashMap<NativeAddress, u64>,
    /// Accounts whose first preparation has neither succeeded nor failed.
    first_round: HashSet<u32>,
}

impl CoordinatorState {
    /// Frees a recipient once no hook ticket of it is left.
    fn release_hook(&mut self, address: &NativeAddress) {
        let held = self.tickets.values().any(|ticket| {
            let hook = ticket.hook.as_ref();
            hook.is_some_and(|(pending, _)| pending == address)
        });
        if !held {
            self.busy.remove(address);
        }
    }

    /// Removes one ticket and, with the last one of a hook, its permit.
    fn drop_ticket(&mut self, ticket: u64) -> Option<Ticket> {
        let entry = self.tickets.remove(&ticket)?;
        if let Some((address, _)) = &entry.hook {
            self.release_hook(address);
        }
        Some(entry)
    }

    /// Claims a bounded source poll when the work window is empty.
    fn take_poll(&mut self, uid: u32, periodic: bool) -> Option<Option<NativeAddress>> {
        if (periodic || self.work_hints.contains(&uid))
            && self.windows.get(&uid).is_none_or(VecDeque::is_empty)
            && self.polling.insert(uid)
        {
            self.work_hints.remove(&uid);
            Some(self.cursors.get(&uid).cloned().unwrap_or(None))
        } else {
            None
        }
    }
}

/// Shared immutable peer mapping and bounded, separately locked state.
struct Coordinator {
    scopes: BTreeMap<Scope, u32>,
    links: BTreeMap<u32, Slot>,
    state: Mutex<CoordinatorState>,
    changed: Condvar,
    /// Scheduler thread, whose park token coalesces wakeups.
    scheduler: OnceLock<std::thread::Thread>,
    fatal: AtomicBool,
    active: AtomicBool,
    /// Highest endpoint epoch any account has reported.
    epoch: AtomicU64,
    stopping: Arc<AtomicBool>,
    jobs: AtomicUsize,
}

impl Coordinator {
    /// Fresh state for one generation that has not started its workers yet.
    fn new(scopes: BTreeMap<Scope, u32>, accounts: &[u32], stopping: Arc<AtomicBool>) -> Self {
        let worker = || Worker {
            stage: Stage::Down,
            pid: 0,
            relay_pid: 0,
            owed: HashMap::new(),
        };
        Self {
            scopes,
            links: accounts.iter().map(|&uid| (uid, Slot::new())).collect(),
            state: Mutex::new(CoordinatorState {
                frozen: HashSet::new(),
                busy: HashMap::new(),
                native_busy: HashSet::new(),
                maintenance: HashSet::new(),
                polling: HashSet::new(),
                work_hints: HashSet::new(),
                windows: BTreeMap::new(),
                cursors: BTreeMap::new(),
                turns: HashMap::new(),
                tickets: HashMap::new(),
                next_ticket: 1,
                workers: accounts.iter().map(|&uid| (uid, worker())).collect(),
                draining: HashMap::new(),
                newest: HashMap::new(),
                first_round: accounts.iter().copied().collect(),
            }),
            changed: Condvar::new(),
            scheduler: OnceLock::new(),
            fatal: AtomicBool::new(false),
            active: AtomicBool::new(false),
            epoch: AtomicU64::new(0),
            stopping,
            jobs: AtomicUsize::new(0),
        }
    }

    /// Closes admission after a fault of the coordinator itself, which no
    /// restart of one account can repair.
    fn fail(&self) {
        self.fatal.store(true, Ordering::SeqCst);
        self.active.store(false, Ordering::SeqCst);
        self.changed.notify_all();
    }

    /// Whether no worker may be started any more.
    fn ending(&self) -> bool {
        self.fatal.load(Ordering::SeqCst) || self.stopping.load(Ordering::SeqCst)
    }

    /// Gives up the current worker of one account; its supervisor replaces it.
    /// Safe under the state lock.
    fn lose(&self, uid: u32, reason: &str) {
        if let Some(slot) = self.links.get(&uid) {
            slot.note(reason.to_owned());
            slot.close();
        }
        self.changed.notify_all();
    }

    /// Connects the next worker of one account, still unused.
    fn install(&self, uid: u32, link: Link, pid: u32) -> Result<(), String> {
        let mut state = self.state.lock().map_err(|_| "state unavailable")?;
        let worker = state.workers.get_mut(&uid).ok_or("unknown account")?;
        worker.pid = pid;
        let slot = &self.links[&uid];
        *slot.fault.lock().map_err(|_| "state unavailable")? = None;
        *slot.link.lock().map_err(|_| "state unavailable")? = Some(link.clone());
        if let Some(scheduler) = self.scheduler.get() {
            link.set_scheduler(scheduler.clone());
        }
        Ok(())
    }

    /// Admits a worker that passed every startup phase, unless the service is
    /// ending: a stop addresses only the workers that serve when it begins.
    fn serve(&self, uid: u32, relay_pid: u32) -> Result<(), String> {
        let mut state = self.state.lock().map_err(|_| "state unavailable")?;
        if self.ending() {
            return Err("startup interrupted".into());
        }
        let worker = state.workers.get_mut(&uid).ok_or("unknown account")?;
        worker.stage = Stage::Serving;
        worker.relay_pid = relay_pid;
        drop(state);
        self.wake_scheduler();
        Ok(())
    }

    /// Forgets what only the lost worker of `uid` could have settled.
    ///
    /// Its unreported attempts stay `invoking` in the source store and become a
    /// retained unknown outcome at their deadline, exactly as after a service
    /// restart. A ticket whose report is queued or being recorded stays until
    /// that is done. Tickets of which `uid` is the source stay: another account's
    /// worker still owns their hand-off and holds its recipient until it reports.
    fn retire(&self, uid: u32) {
        let Ok(mut state) = self.state.lock() else {
            self.fail();
            return;
        };
        if let Some(worker) = state.workers.get_mut(&uid) {
            worker.stage = Stage::Down;
            worker.relay_pid = 0;
        }
        state.windows.remove(&uid);
        let mut dropped = Vec::new();
        state.tickets.retain(|_, ticket| {
            if ticket.target != uid {
                return true;
            }
            ticket.retired = true;
            // An initial ticket is settled by the job that still owns its call.
            let keep = ticket.processing || ticket.initial;
            if !keep {
                dropped.extend(ticket.hook.take().map(|(address, _)| address));
            }
            keep
        });
        for address in dropped {
            state.release_hook(&address);
        }
        self.changed.notify_all();
    }

    /// Drops the tickets of a hook reply that its lost worker never confirmed
    /// to have received, and with them the recipient's permit.
    fn retire_unanswered(&self, tickets: &[u64]) {
        let Ok(mut state) = self.state.lock() else {
            self.fail();
            return;
        };
        for ticket in tickets {
            state.drop_ticket(*ticket);
        }
        self.changed.notify_all();
    }

    /// Reserves one of the few hook drains that may wait for `source`.
    fn admit_drain(&self, source: u32) -> bool {
        let Ok(mut state) = self.state.lock() else {
            self.fail();
            return false;
        };
        let waiting = state.draining.entry(source).or_default();
        let admitted = *waiting < MAX_SOURCE_DRAINS;
        *waiting += usize::from(admitted);
        admitted
    }

    /// Ends one drain admitted by [`Coordinator::admit_drain`].
    fn end_drain(&self, source: u32) {
        match self.state.lock() {
            Ok(mut state) => {
                if let Some(waiting) = state.draining.get_mut(&source) {
                    *waiting = waiting.saturating_sub(1);
                }
            }
            Err(_) => self.fail(),
        }
    }

    /// Ends the hand-off of a ticket whose call failed.
    ///
    /// Reports that overtook the failure are recorded. Without one the ticket
    /// stays for reports still queued, until its worker is retired; a hand-off
    /// that never left has none.
    fn abandon(&self, ticket: u64, written: bool) {
        let Ok(mut state) = self.state.lock() else {
            self.fail();
            return;
        };
        let Some(entry) = state.tickets.get_mut(&ticket) else {
            return;
        };
        entry.initial = false;
        if !entry.updates.is_empty() {
            entry.processing = true;
            drop(state);
            process_ticket(self, ticket);
        } else if entry.retired || !written {
            state.drop_ticket(ticket);
        }
    }

    /// The accounts that serve, or that at least take bindings, in UID order.
    fn accounts_at(&self, serving: bool) -> Vec<u32> {
        let Ok(state) = self.state.lock() else {
            self.fail();
            return Vec::new();
        };
        let admitted = |stage| stage == Stage::Serving || (!serving && stage == Stage::Prepared);
        let workers = state.workers.iter();
        workers
            .filter(|(_, worker)| admitted(worker.stage))
            .map(|(&uid, _)| uid)
            .collect()
    }

    /// Whether the account's worker passed every startup phase.
    fn serving(&self, uid: u32) -> bool {
        self.accounts_at(true).contains(&uid)
    }

    /// Marks the first preparation of `uid` as decided.
    fn passed_first_round(&self, uid: u32) {
        match self.state.lock() {
            Ok(mut state) => {
                state.first_round.remove(&uid);
            }
            Err(_) => self.fail(),
        }
    }

    /// Whether every account's first preparation is decided.
    fn first_round_over(&self) -> bool {
        self.state
            .lock()
            .is_ok_and(|state| state.first_round.is_empty())
    }

    /// The next binding the store of `uid` lacks. Without one the account takes
    /// bindings directly from now on, decided under the same lock.
    fn owed_binding(&self, uid: u32) -> Result<Option<BindingFacts>, String> {
        let mut state = self.state.lock().map_err(|_| "state unavailable")?;
        let worker = state.workers.get_mut(&uid).ok_or("unknown account")?;
        let next = worker.owed.values().next().cloned();
        if next.is_none() {
            worker.stage = Stage::Prepared;
        }
        Ok(next)
    }

    /// Records that the store of `uid` answered for this exact binding.
    fn settle_binding(&self, uid: u32, binding: &BindingFacts) {
        let Ok(mut state) = self.state.lock() else {
            self.fail();
            return;
        };
        if let Some(worker) = state.workers.get_mut(&uid)
            && worker.owed.get(&binding.address) == Some(binding)
        {
            worker.owed.remove(&binding.address);
        }
    }

    /// Wakes the scheduler, including signals racing its next park.
    fn wake_scheduler(&self) {
        if let Some(thread) = self.scheduler.get() {
            thread.unpark();
        }
    }

    /// Looks up a validated native address using exact structured components.
    fn target(&self, address: &NativeAddress) -> Option<u32> {
        address.validate().ok()?;
        self.scopes
            .get(&Scope {
                host: address.host_id.clone(),
                harness: address.harness.as_str().to_owned(),
                namespace: address.native_store_namespace.clone(),
            })
            .copied()
    }

    /// Validates facts against the fixed worker identity before trusting them.
    fn valid_binding(&self, peer: u32, binding: &BindingFacts) -> bool {
        binding.recipient_note_bytes <= bridge_core::framing::MAX_RECIPIENT_NOTE_BYTES
            && plausible_epoch(binding.endpoint_epoch)
            && binding.producers.as_ref().is_none_or(|producers| {
                producers.names.len() <= bridge_core::dispatch::MAX_ACCEPTED_PRODUCERS
            })
            && self.target(&binding.address) == Some(peer)
            && Attestation::verified(
                binding.address.clone(),
                binding.actor.clone(),
                binding.endpoint_epoch,
                binding.lifecycle,
                binding.capabilities,
                binding.proof_ref.clone(),
            )
            .is_ok()
    }

    /// Reserves one bounded task slot before spawning a thread.
    fn spawn(self: &Arc<Self>, task: impl FnOnce(Arc<Self>) + Send + 'static) -> bool {
        self.spawn_below(MAX_JOBS, task)
    }

    /// Like [`Coordinator::spawn`], but only while fewer than `limit` jobs run.
    fn spawn_below(
        self: &Arc<Self>,
        limit: usize,
        task: impl FnOnce(Arc<Self>) + Send + 'static,
    ) -> bool {
        if self
            .jobs
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < limit).then_some(n + 1)
            })
            .is_err()
        {
            return false;
        }
        let shared = Arc::clone(self);
        let spawn = std::thread::Builder::new()
            .name("bridge-system-job".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    task(Arc::clone(&shared))
                }));
                if result.is_err() {
                    shared.fail();
                }
                shared.jobs.fetch_sub(1, Ordering::SeqCst);
                shared.changed.notify_all();
            });
        if spawn.is_err() {
            self.jobs.fetch_sub(1, Ordering::SeqCst);
            self.fail();
            return false;
        }
        true
    }

    /// Calls a fixed peer; an uncertain transport loses that account's worker.
    /// An account without a usable worker is refused: its next worker may still
    /// be in preparation, which has its own bound.
    fn call(&self, uid: u32, request: Request, timeout: Duration) -> Result<Response, ()> {
        self.call_progress(uid, request, timeout, &mut false)
    }

    /// Like [`Coordinator::call`]; sets `written` once any byte of the request
    /// may have reached the worker.
    fn call_progress(
        &self,
        uid: u32,
        request: Request,
        timeout: Duration,
        written: &mut bool,
    ) -> Result<Response, ()> {
        let slot = self.links.get(&uid).ok_or(())?;
        let link = {
            // Under one lock, so that the link belongs to the admitted worker.
            let state = self.state.lock().map_err(|_| self.fail())?;
            let up = |worker: &Worker| worker.stage != Stage::Down;
            state.workers.get(&uid).filter(|row| up(row)).ok_or(())?;
            slot.get().filter(|link| !link.is_closed()).ok_or(())?
        };
        link.call_progress(request.within(uid), timeout, written)
            .map_err(|error| {
                // Only this connection: its replacement may already be installed.
                slot.note(error.to_owned());
                link.close();
                self.changed.notify_all();
            })
    }

    /// Requires an explicit successful acknowledgement.
    fn ack(&self, uid: u32, request: Request, timeout: Duration) -> Result<(), ()> {
        match self.call(uid, request, timeout)? {
            Response::Ok {} => Ok(()),
            _ => {
                self.lose(uid, "worker refused an operation");
                Err(())
            }
        }
    }

    /// Judges a store's answer to a binding; anything but these two answers
    /// loses the account. A refusal means that the store already knows a newer
    /// endpoint of that recipient: the binding is settled there.
    fn binding_answered(&self, uid: u32, response: &Response) -> bool {
        match response {
            Response::Ok {} => true,
            Response::Failed {} => {
                bridge_core::service::log_event(
                    "warn",
                    "system_binding_refused",
                    &[("uid", &uid.to_string())],
                );
                true
            }
            _ => {
                self.lose(uid, "worker refused an operation");
                false
            }
        }
    }

    /// Releases a recipient and optional carrier slot after its immediate work.
    fn release(&self, address: &NativeAddress, target: Option<u32>) {
        if let Ok(mut state) = self.state.lock() {
            state.busy.remove(address);
            if let Some(uid) = target {
                state.native_busy.remove(&uid);
            }
            self.changed.notify_all();
        } else {
            self.fail();
        }
    }

    /// Checks whether an admitted job was invalidated by a binding change.
    fn current(&self, address: &NativeAddress) -> bool {
        match self.state.lock() {
            Ok(state) => {
                state.busy.get(address) == Some(&false)
                    && !state.frozen.contains(address)
                    && self.active.load(Ordering::SeqCst)
                    && !self.fatal.load(Ordering::SeqCst)
            }
            Err(_) => {
                self.fail();
                false
            }
        }
    }

    /// Allocates the correlation ticket before a payload can reach the target.
    fn ticket(
        &self,
        source: u32,
        target: u32,
        record: &AttemptRecord,
        initial: bool,
        hook: bool,
    ) -> Option<u64> {
        let mut state = self.state.lock().ok()?;
        let hook_target = if hook {
            let address = NativeAddress::parse(&record.fence.recipient).ok()?;
            if state.busy.get(&address) != Some(&false)
                || state.frozen.contains(&address)
                || !self.active.load(Ordering::SeqCst)
                || self.fatal.load(Ordering::SeqCst)
            {
                return None;
            }
            Some(address)
        } else {
            None
        };
        if state.tickets.len() >= MAX_TICKETS {
            return None;
        }
        let ticket = state.next_ticket;
        state.next_ticket = ticket.checked_add(1)?;
        state.tickets.insert(
            ticket,
            Ticket {
                source,
                target,
                fence: record.fence.clone(),
                initial,
                processing: false,
                retired: false,
                callback_open: false,
                updates: VecDeque::new(),
                hook: hook_target.map(|address| (address, record.deadline_ms)),
            },
        );
        Some(ticket)
    }

    /// Allocates all tickets for one native hook flush, or leaves the index unchanged.
    fn hook_tickets(
        &self,
        source: u32,
        peer: u32,
        address: &NativeAddress,
        records: Vec<AttemptRecord>,
    ) -> Result<Vec<HookFrame>, Vec<AttemptRecord>> {
        let Some(mut state) = self.state.lock().ok() else {
            return Err(records);
        };
        if state.busy.get(address) != Some(&false)
            || state.frozen.contains(address)
            || !self.active.load(Ordering::SeqCst)
            || self.fatal.load(Ordering::SeqCst)
            || records.len() > MAX_TICKETS - state.tickets.len()
        {
            return Err(records);
        }
        let first = state.next_ticket;
        let Some(end) = first.checked_add(records.len() as u64) else {
            return Err(records);
        };
        state.next_ticket = end;
        Ok((first..end)
            .zip(records)
            .map(|(ticket, record)| {
                state.tickets.insert(
                    ticket,
                    Ticket {
                        source,
                        target: peer,
                        fence: record.fence.clone(),
                        initial: false,
                        processing: false,
                        retired: false,
                        callback_open: false,
                        updates: VecDeque::new(),
                        hook: Some((address.clone(), record.deadline_ms)),
                    },
                );
                HookFrame { ticket, record }
            })
            .collect())
    }
}

/// A status account contains only process identities and nonsecret health.
#[derive(Serialize)]
struct AccountStatus {
    uid: u32,
    worker_pid: u32,
    relay_pid: u32,
    state: &'static str,
    version: &'static str,
}

/// Root-owned external status contract for the running systemd invocation.
#[derive(Serialize)]
struct ServiceStatus {
    version: u32,
    service_pid: u32,
    invocation_id: String,
    updated_unix_ms: u64,
    state: &'static str,
    accounts: BTreeMap<String, AccountStatus>,
}

/// Writes a mode-0600 snapshot through a protected directory and atomic rename.
fn write_status(status: &Mutex<ServiceStatus>) -> Result<(), String> {
    let directory = Path::new("/run/agent-bridge");
    let metadata = fs::symlink_metadata(directory).map_err(|_| "status directory unavailable")?;
    if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err("status directory is not root-owned and protected".into());
    }
    let mut status = status.lock().map_err(|_| "status state unavailable")?;
    status.updated_unix_ms = current_unix_millis();
    let temporary = directory.join(format!(".status-{}.tmp", status.invocation_id));
    let mut created = false;
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|_| "status snapshot creation failed")?;
        created = true;
        let meta = file.metadata().map_err(|_| "status metadata unavailable")?;
        if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o777 != 0o600 {
            return Err("status snapshot permissions are invalid");
        }
        serde_json::to_writer(&mut file, &*status).map_err(|_| "status serialization failed")?;
        file.write_all(b"\n")
            .and_then(|()| file.sync_all())
            .map_err(|_| "status snapshot write failed")?;
        fs::rename(&temporary, directory.join("status.json"))
            .map_err(|_| "status snapshot replacement failed")?;
        Ok(())
    })();
    if result.is_err() && created {
        let _ = fs::remove_file(&temporary);
    }
    result.map_err(str::to_owned)
}

/// Launches exactly the configured account through the protected setpriv binary.
fn start_child(
    account: &Account,
    executable: &Path,
    generation: u64,
) -> Result<(Child, UnixStream), String> {
    let (parent, worker) = UnixStream::pair().map_err(|_| "worker channel unavailable")?;
    let worker_output = worker
        .try_clone()
        .map_err(|_| "worker channel unavailable")?;
    let tmp = account.home.join(".agent-bridge/tmp");
    let runtime = PathBuf::from(format!("/run/user/{}", account.uid));
    let mut command = Command::new("/usr/bin/setpriv");
    command
        .args([
            "--reuid",
            &account.uid.to_string(),
            "--regid",
            &account.gid.to_string(),
            "--clear-groups",
            "--no-new-privs",
            "--inh-caps=-all",
            "--ambient-caps=-all",
            "--bounding-set=-all",
        ])
        .arg(executable)
        .arg("--system-worker")
        .arg(&account.daemon_config)
        .arg(&account.interfaces_config)
        .arg(generation.to_string());
    if let Some(path) = &account.new_database {
        command.arg("--new-database").arg(path);
    }
    command
        .env_clear()
        .env("HOME", &account.home)
        .env("USER", &account.name)
        .env("LOGNAME", &account.name)
        .env("PATH", "/usr/bin:/bin")
        .env("TMPDIR", &tmp)
        .env("TMP", &tmp)
        .env("TEMP", &tmp)
        .env("XDG_RUNTIME_DIR", runtime)
        .stdin(Stdio::from(OwnedFd::from(worker)))
        .stdout(Stdio::from(OwnedFd::from(worker_output)))
        .process_group(0);
    let child = command
        .spawn()
        .map_err(|_| "worker process could not start")?;
    Ok((child, parent))
}

/// Confirms every kernel credential field after the worker has prepared.
///
/// It must not reap the worker: its process group is killed by number later.
fn verify_child(account: &Account, pid: u32) -> Result<(), String> {
    if supervise::exited(pid) {
        return Err("worker exited during startup".into());
    }
    let status = fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|_| "worker kernel credentials unavailable")?;
    let field = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .map(str::trim)
    };
    let ids_match = |name, expected: u32| {
        field(name).is_some_and(|value| {
            let ids: Vec<_> = value.split_whitespace().collect();
            ids.len() == 4
                && ids
                    .iter()
                    .all(|id| id.parse::<u32>().ok() == Some(expected))
        })
    };
    let no_caps = |name| field(name).is_some_and(|value| u64::from_str_radix(value, 16) == Ok(0));
    if !ids_match("Uid:", account.uid)
        || !ids_match("Gid:", account.gid)
        || !field("Groups:").is_some_and(str::is_empty)
        || !["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"]
            .into_iter()
            .all(no_caps)
        || field("NoNewPrivs:") != Some("1")
        || supervise::exited(pid)
    {
        return Err("worker credential check failed".into());
    }
    Ok(())
}

/// Runs one shutdown phase concurrently on every serving worker; returns
/// whether all of them acknowledged it.
fn phase(shared: &Coordinator, request: impl Fn() -> Request, timeout: Duration) -> bool {
    std::thread::scope(|scope| {
        let calls: Vec<_> = shared
            .accounts_at(true)
            .into_iter()
            .map(|uid| {
                let request = request();
                scope.spawn(move || shared.ack(uid, request, timeout).is_ok())
            })
            .collect();
        let failed = calls
            .into_iter()
            .filter_map(|call| (!call.join().unwrap_or(false)).then_some(()));
        failed.count() == 0
    })
}

/// Installs an update barrier for one recipient and applies its verified binding
/// in every store.
///
/// Each account answers for its own steps only: one that fails or is too slow is
/// lost alone and gets the binding again before it serves next. An account that
/// is down gets it then too.
fn apply_binding(shared: &Coordinator, peer: u32, binding: BindingFacts) -> Result<(), ()> {
    if !shared.valid_binding(peer, &binding) {
        shared.lose(peer, "invalid binding facts");
        return Err(());
    }
    shared
        .epoch
        .fetch_max(binding.endpoint_epoch, Ordering::SeqCst);
    let deadline = Instant::now() + BINDING_WAIT;
    let target = binding.address.clone();
    let accounts: Vec<u32> = {
        let mut state = shared.state.lock().map_err(|_| shared.fail())?;
        let mut frozen = false;
        loop {
            if !frozen && !state.frozen.contains(&target) {
                frozen = true;
                state.frozen.insert(target.clone());
                if let Some(invalidated) = state.busy.get_mut(&target) {
                    *invalidated = true;
                }
            }
            let handed = state.tickets.values().any(|ticket| {
                let hook = ticket.hook.as_ref();
                hook.is_some_and(|(address, _)| *address == target)
            });
            if frozen && !handed {
                break;
            }
            let left = deadline.checked_duration_since(Instant::now());
            let Some(left) = left.filter(|_| !shared.fatal.load(Ordering::SeqCst)) else {
                if frozen {
                    state.frozen.remove(&target);
                }
                shared.lose(peer, "recipient stayed busy during a binding");
                return Err(());
            };
            state = shared
                .changed
                .wait_timeout(state, left)
                .map_err(|_| shared.fail())?
                .0;
        }
        // Callbacks run concurrently, so an older binding can arrive second. The
        // newer one stands; every store would refuse the older.
        let newest = state.newest.get(&target).copied().unwrap_or(0);
        if newest > binding.endpoint_epoch {
            state.frozen.remove(&target);
            shared.changed.notify_all();
            return Ok(());
        }
        if state.newest.len() >= MAX_TICKETS {
            state.newest.clear();
        }
        state.newest.insert(target.clone(), binding.endpoint_epoch);
        for worker in state.workers.values_mut() {
            worker.owed.insert(target.clone(), binding.clone());
        }
        let workers = state.workers.iter();
        workers
            .filter(|(_, worker)| worker.stage != Stage::Down)
            .map(|(&uid, _)| uid)
            .collect()
    };
    let step = |accounts: Vec<u32>, request: &dyn Fn() -> Request| -> Vec<u32> {
        let mut accounts = accounts;
        accounts.retain(|&uid| shared.ack(uid, request(), RPC_TIMEOUT).is_ok());
        accounts
    };
    let accounts = step(accounts, &|| Request::Freeze {
        target: target.clone(),
    });
    let mut accounts = accounts;
    accounts.retain(|&uid| {
        let request = Request::ApplyBinding {
            binding: binding.clone(),
            now_ms: current_unix_millis(),
        };
        shared
            .call(uid, request, RPC_TIMEOUT)
            .is_ok_and(|response| shared.binding_answered(uid, &response))
    });
    let accounts = step(accounts, &|| Request::Unfreeze {
        target: target.clone(),
    });
    for &uid in &accounts {
        shared.settle_binding(uid, &binding);
    }
    let mut state = shared.state.lock().map_err(|_| shared.fail())?;
    state.frozen.remove(&target);
    shared.changed.notify_all();
    accounts.contains(&peer).then_some(()).ok_or(())
}

/// Checks the full source-produced fence and path before a payload is routed.
fn valid_attempt(
    record: &AttemptRecord,
    target: &NativeAddress,
    binding: &BindingFacts,
    state: AttemptState,
    mode: EffectiveMode,
) -> bool {
    record.state == state
        && record.effective_mode == mode
        && record.fence.recipient == target.to_canonical_string()
        && record.fence.endpoint_epoch == binding.endpoint_epoch
}

/// Records a stream of ticket observations in order without holding the index lock.
fn process_ticket(shared: &Coordinator, ticket: u64) {
    loop {
        let (source, update) = {
            let Ok(mut state) = shared.state.lock() else {
                shared.fail();
                return;
            };
            // The target's worker is gone and took the ticket with it.
            let Some(entry) = state.tickets.get_mut(&ticket) else {
                return;
            };
            let Some(update) = entry.updates.pop_front() else {
                entry.processing = false;
                if entry.retired {
                    state.drop_ticket(ticket);
                    shared.changed.notify_all();
                }
                return;
            };
            (entry.source, update)
        };
        if matches!(update, TicketUpdate::Closed) {
            let Ok(mut state) = shared.state.lock() else {
                shared.fail();
                return;
            };
            let Some(entry) = state.tickets.get_mut(&ticket) else {
                return;
            };
            if entry.initial
                || !entry.callback_open
                || entry.hook.is_some()
                || !entry.updates.is_empty()
            {
                if entry.retired {
                    // Its worker is lost already; a new one is not to blame.
                    continue;
                }
                let target = entry.target;
                // Only the retirement of its worker settles this ticket now: a
                // ticket left in processing would hold its recipient for ever.
                entry.processing = false;
                drop(state);
                shared.lose(target, "callback closed out of order");
                return;
            }
            state.tickets.remove(&ticket);
            return;
        }
        let (request, terminal, callback_open) =
            match update {
                TicketUpdate::Closed => unreachable!(),
                TicketUpdate::Outcome(outcome) => {
                    let terminal = !matches!(
                        outcome,
                        WireOutcome::NativeHeld { .. } | WireOutcome::WrittenNoReceipt { .. }
                    );
                    let fence = match shared.state.lock().ok().and_then(|state| {
                        state.tickets.get(&ticket).map(|entry| entry.fence.clone())
                    }) {
                        Some(fence) => fence,
                        None => return,
                    };
                    (
                        Request::RecordOutcome {
                            fence,
                            outcome,
                            now_ms: current_unix_millis(),
                        },
                        terminal,
                        !terminal,
                    )
                }
                TicketUpdate::Evidence {
                    publisher,
                    event_id,
                    tier,
                    detail,
                } => {
                    // A member-local receipt cannot close correlation for siblings.
                    let terminal = false;
                    let fence = match shared.state.lock().ok().and_then(|state| {
                        state.tickets.get(&ticket).map(|entry| entry.fence.clone())
                    }) {
                        Some(fence) => fence,
                        None => return,
                    };
                    (
                        Request::RecordEvidence {
                            publisher,
                            event_id,
                            fence,
                            tier,
                            detail,
                            now_ms: current_unix_millis(),
                        },
                        terminal,
                        false,
                    )
                }
            };
        // A lost source keeps its attempt uncertain; the callbacks still have to
        // release the recipient.
        if shared.ack(source, request, RPC_TIMEOUT).is_err() {
            bridge_core::service::log_event("warn", "delivery_report_unrecorded", &[]);
        }
        if callback_open {
            let Ok(mut state) = shared.state.lock() else {
                shared.fail();
                return;
            };
            let Some(entry) = state.tickets.get_mut(&ticket) else {
                return;
            };
            entry.callback_open = true;
        }
        if terminal {
            let Ok(mut state) = shared.state.lock() else {
                shared.fail();
                return;
            };
            let Some(entry) = state.drop_ticket(ticket) else {
                return;
            };
            if !entry.updates.is_empty() && !entry.retired {
                shared.lose(entry.target, "callback after a final outcome");
            }
            shared.changed.notify_all();
            return;
        }
    }
}

/// Authenticates a callback using the fixed peer, source and every fence field.
/// Returns whether its ticket still waits for a job to record it.
fn observe_ticket(
    shared: &Arc<Coordinator>,
    peer: u32,
    source: u32,
    ticket: u64,
    fence: AttemptFence,
    update: TicketUpdate,
) -> bool {
    let run = {
        let Ok(mut state) = shared.state.lock() else {
            shared.fail();
            return false;
        };
        let Some(entry) = state.tickets.get_mut(&ticket) else {
            shared.lose(peer, "callback without a ticket");
            return false;
        };
        if entry.target != peer
            || entry.source != source
            || entry.fence != fence
            || entry.updates.len() >= 16
        {
            shared.lose(peer, "callback does not match its ticket");
            return false;
        }
        entry.updates.push_back(update);
        if entry.initial || entry.processing {
            false
        } else {
            entry.processing = true;
            true
        }
    };
    run && !shared.spawn(move |shared| process_ticket(&shared, ticket))
}

/// Places the immediate native outcome before callbacks that raced its response.
fn initial_outcome(shared: &Coordinator, ticket: u64, outcome: WireOutcome) {
    let run = {
        let Ok(mut state) = shared.state.lock() else {
            shared.fail();
            return;
        };
        let Some(entry) = state.tickets.get_mut(&ticket) else {
            return;
        };
        if !entry.initial {
            shared.fail();
            return;
        }
        entry.initial = false;
        entry.updates.push_front(TicketUpdate::Outcome(outcome));
        if entry.processing {
            false
        } else {
            entry.processing = true;
            true
        }
    };
    if run {
        process_ticket(shared, ticket);
    }
}

/// The fences by which a source knows its attempts.
fn fences(records: &[AttemptRecord]) -> Vec<AttemptFence> {
    records.iter().map(|record| record.fence.clone()).collect()
}

/// Returns attempts that no recipient saw to their source as known unsent.
fn defer_unsent(shared: &Coordinator, source: u32, fences: impl IntoIterator<Item = AttemptFence>) {
    for fence in fences {
        let request = Request::RecordOutcome {
            fence,
            outcome: WireOutcome::DeferredKnownUnsent {
                evidence: "delivery unavailable before handoff".into(),
            },
            now_ms: current_unix_millis(),
        };
        if shared.ack(source, request, RPC_TIMEOUT).is_err() {
            return;
        }
    }
}

/// Asks one source for frames within `left`, the rest of the hook's own time.
///
/// The hook's time says nothing about the source, which keeps the ordinary RPC
/// bound. Frames it reserves after the hook gave up were never handed out.
fn drain_source(
    shared: &Arc<Coordinator>,
    source: u32,
    request: Request,
    left: Duration,
) -> Option<Response> {
    if !shared.admit_drain(source) {
        return None;
    }
    // A rendezvous: the reply is either taken here or returned to the sender.
    let (sender, receiver) = mpsc::sync_channel(0);
    let admitted = shared.spawn(move |shared| {
        if let Ok(response) = shared.call(source, request, RPC_TIMEOUT)
            && let Err(mpsc::SendError(Response::InjectFrames { records })) = sender.send(response)
        {
            defer_unsent(&shared, source, fences(&records));
        }
        shared.end_drain(source);
    });
    if !admitted {
        shared.end_drain(source);
        return None;
    }
    receiver.recv_timeout(left).ok()
}

/// Selects the first source with frames, stopping on a superseded binding.
/// Registers each selected frame before handing it out.
///
/// Every source receives the same `reserved_wire_bytes`, so it reserves only
/// frames that fit beside them. A reservation above the hook reply bound
/// from the fixed peer is a protocol failure, like invalid binding facts.
fn drain_hook(
    shared: &Arc<Coordinator>,
    peer: u32,
    binding: BindingFacts,
    tool_boundary: bool,
    reserved_wire_bytes: usize,
) -> Result<Response, ()> {
    if !shared.valid_binding(peer, &binding)
        || reserved_wire_bytes > bridge_core::dispatch::MAX_HOOK_RESERVED_WIRE_BYTES
    {
        shared.lose(peer, "invalid hook drain");
        return Err(());
    }
    let target = binding.address.clone();
    let idle = || Response::HookFrames {
        source_uid: 0,
        frames: Vec::new(),
    };
    let mut sources = shared.accounts_at(true);
    {
        let mut state = shared.state.lock().map_err(|_| {
            shared.fail();
        })?;
        if !shared.active.load(Ordering::SeqCst)
            || state.frozen.contains(&target)
            || state.busy.contains_key(&target)
            || state.tickets.len() >= MAX_TICKETS
        {
            return Ok(idle());
        }
        state.busy.insert(target.clone(), false);
        let previous = state.turns.get(&target).copied().unwrap_or(0);
        let pivot = sources.iter().position(|uid| *uid > previous).unwrap_or(0);
        sources.rotate_left(pivot);
    }
    let deadline = Instant::now() + HOOK_TIMEOUT;
    let timing = DispatchTiming::default();
    for source in sources {
        if !shared.current(&target) {
            break;
        }
        let Some(left) = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
        else {
            break;
        };
        let request = Request::DrainInject {
            binding: binding.clone(),
            tool_boundary,
            now_ms: current_unix_millis(),
            lease_ms: timing.lease_ms,
            handoff_ms: timing.handoff_ms,
            reserved_wire_bytes,
        };
        let Some(response) = drain_source(shared, source, request, left) else {
            continue;
        };
        match response {
            Response::InjectFrames { records } if records.is_empty() => {}
            // Only empty replies reach another source, so no earlier frame needs settlement.
            Response::InjectSuperseded {} => break,
            Response::InjectFrames { records } => {
                if !records.iter().all(|record| {
                    valid_attempt(
                        record,
                        &target,
                        &binding,
                        AttemptState::Invoking,
                        EffectiveMode::Inject,
                    )
                }) {
                    shared.lose(source, "drained frames do not match the hook");
                    break;
                }
                let frames = match shared.hook_tickets(source, peer, &target, records) {
                    Ok(frames) => frames,
                    Err(records) => {
                        // The hook must not wait for these commits. This job
                        // needs no limit: each running drain starts at most one.
                        shared.spawn_below(usize::MAX, move |shared| {
                            defer_unsent(&shared, source, fences(&records));
                        });
                        shared.release(&target, None);
                        return Ok(idle());
                    }
                };
                if let Ok(mut state) = shared.state.lock() {
                    if state.turns.len() >= MAX_TICKETS && !state.turns.contains_key(&target) {
                        state.turns.clear();
                    }
                    state.turns.insert(target.clone(), source);
                } else {
                    shared.fail();
                    return Err(());
                }
                return Ok(Response::HookFrames {
                    source_uid: source,
                    frames,
                });
            }
            _ => shared.lose(source, "worker refused a hook drain"),
        }
    }
    shared.release(&target, None);
    Ok(idle())
}

/// Time after which a recipient gets no further consecutive attempt; the
/// standalone dispatch pass uses its maintenance interval of the same length.
const SLOW_RECIPIENT: Duration = Duration::from_secs(1);

/// Keeps the same scheduling slot for ready overflow, with a fairness budget.
///
/// Only a proven hand-off lets the next attempt follow at once: during a turn
/// for urgent work, otherwise for a multi-event route of an idle recipient.
/// An account's recipients share one native send, so a recipient whose attempts
/// already took [`SLOW_RECIPIENT`] yields, as in the standalone dispatch pass.
fn dispatch_message(shared: &Coordinator, source: u32, target_uid: u32, target: NativeAddress) {
    /// Number of immediately consecutive attempts before yielding to other recipients.
    const BURST: usize = 4;
    let attempt = || -> Result<bool, ()> {
        let attested = if shared.serving(target_uid) {
            shared.call(
                target_uid,
                Request::AttestMessage {
                    target: target.clone(),
                },
                RPC_TIMEOUT,
            )?
        } else {
            // Its account is being restarted: a visible hold, like any other.
            Response::Held {
                reason: "target unavailable".into(),
            }
        };
        let first = match attested {
            Response::Binding { binding } => binding,
            response @ (Response::Held { .. } | Response::Failed {}) => {
                let reason = match response {
                    Response::Held { reason } => crate::system_worker::safe_hold_reason(&reason),
                    _ => "target attestation failed",
                };
                shared.ack(
                    source,
                    Request::RecordHold {
                        target: target.clone(),
                        reason: reason.into(),
                        now_ms: current_unix_millis(),
                    },
                    RPC_TIMEOUT,
                )?;
                return Ok(false);
            }
            _ => {
                shared.lose(target_uid, "invalid attestation reply");
                return Err(());
            }
        };
        if first.address != target || !shared.valid_binding(target_uid, &first) {
            shared.lose(target_uid, "invalid attestation");
            return Err(());
        }
        if !shared.current(&target) {
            return Ok(false);
        }
        let timing = DispatchTiming::default();
        let reserved = match shared.call(
            source,
            Request::ReserveMessage {
                binding: first.clone(),
                now_ms: current_unix_millis(),
                lease_ms: timing.lease_ms,
                handoff_ms: timing.handoff_ms,
            },
            RPC_TIMEOUT,
        )? {
            Response::Attempt {
                attempt: Some(record),
                ..
            } => record,
            Response::Attempt { attempt: None, .. } | Response::Held { .. } => return Ok(false),
            _ => {
                shared.lose(source, "worker refused a reservation");
                return Err(());
            }
        };
        if !valid_attempt(
            &reserved,
            &target,
            &first,
            AttemptState::Reserved,
            EffectiveMode::Message,
        ) {
            shared.lose(source, "reservation does not match");
            return Err(());
        }
        let fresh = if shared.current(&target) {
            match shared.call(
                target_uid,
                Request::AttestMessage {
                    target: target.clone(),
                },
                RPC_TIMEOUT,
            ) {
                Ok(Response::Binding { binding })
                    if binding.address == target && shared.valid_binding(target_uid, &binding) =>
                {
                    Some(binding)
                }
                Ok(Response::Held { .. } | Response::Failed {}) | Err(()) => None,
                _ => {
                    shared.lose(target_uid, "invalid attestation");
                    None
                }
            }
        } else {
            None
        };
        let Some(fresh) = fresh.filter(|_| shared.current(&target)) else {
            shared.ack(
                source,
                Request::ReleaseAttempt {
                    fence: reserved.fence.clone(),
                },
                RPC_TIMEOUT,
            )?;
            return Ok(false);
        };
        let (invoking, delivery_scope) = match shared.call(
            source,
            Request::MarkInvoking {
                fence: reserved.fence.clone(),
                binding: fresh.clone(),
                now_ms: current_unix_millis(),
            },
            RPC_TIMEOUT,
        )? {
            Response::Attempt {
                attempt: Some(record),
                delivery_scope,
            } => (record, delivery_scope),
            Response::Released { .. } => return Ok(false),
            _ => {
                shared.lose(source, "worker refused an invocation");
                return Err(());
            }
        };
        if invoking.fence != reserved.fence
            || !valid_attempt(
                &invoking,
                &target,
                &fresh,
                AttemptState::Invoking,
                EffectiveMode::Message,
            )
        {
            shared.lose(source, "invocation does not match");
            return Err(());
        }
        if !shared.current(&target) {
            shared.ack(
                source,
                Request::RecordOutcome {
                    fence: invoking.fence.clone(),
                    outcome: WireOutcome::DeferredKnownUnsent {
                        evidence: "binding changed before native handoff".into(),
                    },
                    now_ms: current_unix_millis(),
                },
                RPC_TIMEOUT,
            )?;
            return Ok(false);
        }
        let Some(ticket) = shared.ticket(source, target_uid, &invoking, true, false) else {
            // The index is full. Nothing was sent yet.
            defer_unsent(shared, source, [invoking.fence]);
            return Ok(false);
        };
        let active_input = invoking.active_input();
        let fence = invoking.fence.clone();
        let mut written = false;
        let delivered = match shared
            .call_progress(
                target_uid,
                Request::SendMessage {
                    source_uid: source,
                    ticket,
                    binding: fresh,
                    attempt: invoking,
                    delivery_scope,
                },
                SEND_TIMEOUT,
                &mut written,
            )
            .inspect_err(|()| {
                shared.abandon(ticket, written);
                // Uncertain as soon as any byte may have left.
                if !written {
                    defer_unsent(shared, source, [fence]);
                }
            })? {
            Response::Outcome { outcome } => {
                let accepted = matches!(
                    outcome,
                    WireOutcome::NativeAccepted { .. }
                        | WireOutcome::ContextObserved { .. }
                        | WireOutcome::HookSubmitted { .. }
                );
                initial_outcome(shared, ticket, outcome);
                accepted
            }
            _ => {
                shared.lose(target_uid, "worker refused a hand-off");
                shared.abandon(ticket, true);
                return Err(());
            }
        };
        Ok(delivered
            && (active_input
                || (first.multi_event_frames
                    && first.lifecycle == bridge_core::dispatch::Lifecycle::Inactive)))
    };
    let mut more = false;
    let started = Instant::now();
    for index in 0..BURST {
        if index > 0 && started.elapsed() >= SLOW_RECIPIENT {
            more = false;
            break;
        }
        match attempt() {
            Ok(true) => more = true,
            Ok(false) => {
                more = false;
                break;
            }
            Err(()) => {
                more = false;
                break;
            }
        }
    }
    if more && let Ok(mut state) = shared.state.lock() {
        state.work_hints.insert(source);
    }
    shared.release(&target, Some(target_uid));
}

/// Processes the inbound callbacks of one worker until its connection ends,
/// while startup and normal calls remain reentrant.
fn dispatch_incoming(
    shared: &Arc<Coordinator>,
    peer_uid: u32,
    link: &Link,
    incoming: &mpsc::Receiver<Incoming>,
) {
    let mut backlog = Backlog::default();
    loop {
        let interrupted = shared.stopping.load(Ordering::SeqCst) && !shared.serving(peer_uid);
        if interrupted || shared.fatal.load(Ordering::SeqCst) {
            link.close();
            break;
        }
        backlog.start(shared, link, peer_uid);
        let pause = if backlog.is_empty() { 100 } else { 10 };
        match incoming.recv_timeout(Duration::from_millis(pause)) {
            Ok(input @ (Incoming::Request { .. } | Incoming::Event { .. })) => {
                handle_incoming(shared, link, input, &mut backlog);
            }
            // The closing notice itself is dropped when the queue is full.
            Err(mpsc::RecvTimeoutError::Timeout) if !link.is_closed() => {}
            _ => break,
        }
    }
    link.close();
    // What the worker reported is recorded before it is replaced.
    for ticket in backlog.tickets {
        if shared.fatal.load(Ordering::SeqCst) {
            break;
        }
        process_ticket(shared, ticket);
    }
}

/// Callbacks of one worker that wait for a job.
#[derive(Default)]
struct Backlog {
    /// Requests by number, with the bindings they apply.
    bindings: VecDeque<(u64, BindingFacts)>,
    /// Tickets with a queued report.
    tickets: VecDeque<u64>,
}

impl Backlog {
    /// Whether nothing waits.
    fn is_empty(&self) -> bool {
        self.bindings.is_empty() && self.tickets.is_empty()
    }

    /// Starts what the limits admit now, reports first: bindings can depend on
    /// them.
    fn start(&mut self, shared: &Arc<Coordinator>, link: &Link, peer: u32) {
        while let Some(&ticket) = self.tickets.front() {
            if !shared.spawn(move |shared| process_ticket(&shared, ticket)) {
                return;
            }
            self.tickets.pop_front();
        }
        while let Some((request_id, binding)) = self.bindings.front().cloned() {
            let apply = move |shared: &Arc<Coordinator>| {
                apply_binding(shared, peer, binding).map(|()| Response::Ok {})
            };
            if !start_request(shared, link, peer, request_id, apply) {
                return;
            }
            self.bindings.pop_front();
        }
    }
}

/// Runs one request of an account as a job, if its share and the common limit
/// admit one more; returns whether they did.
fn start_request(
    shared: &Arc<Coordinator>,
    link: &Link,
    peer: u32,
    request_id: u64,
    handle: impl FnOnce(&Arc<Coordinator>) -> Result<Response, ()> + Send + 'static,
) -> bool {
    let Some(slot) = shared.links.get(&peer) else {
        return false;
    };
    // Only this account's one dispatcher adds requests.
    if slot.requests.load(Ordering::SeqCst) >= PEER_JOBS {
        return false;
    }
    slot.requests.fetch_add(1, Ordering::SeqCst);
    // The reply belongs to this connection, never to its replacement.
    let link = link.clone();
    let started = shared.spawn_below(REQUEST_JOBS, move |shared| {
        let response = handle(&shared).unwrap_or(Response::Failed {});
        answer(&shared, &link, request_id, response);
        shared.links[&peer].requests.fetch_sub(1, Ordering::SeqCst);
    });
    if !started {
        slot.requests.fetch_sub(1, Ordering::SeqCst);
    }
    started
}

/// Answers one request. Frames for a hook whose worker is gone go back to their
/// source if no byte of them can have left; otherwise they stay uncertain.
fn answer(shared: &Coordinator, link: &Link, request_id: u64, response: Response) {
    let (source, handed): (u32, Vec<_>) = match &response {
        Response::HookFrames { source_uid, frames } => {
            let handed = |frame: &HookFrame| (frame.ticket, frame.record.fence.clone());
            (*source_uid, frames.iter().map(handed).collect())
        }
        _ => (0, Vec::new()),
    };
    let mut written = false;
    let sent = link.respond_progress(request_id, response, &mut written);
    if sent.is_err() && !handed.is_empty() {
        let (tickets, fences): (Vec<_>, Vec<_>) = handed.into_iter().unzip();
        if !written {
            defer_unsent(shared, source, fences);
        }
        shared.retire_unanswered(&tickets);
    }
}

/// Starts, queues or routes one inbound callback of the worker behind `link`.
fn handle_incoming(shared: &Arc<Coordinator>, link: &Link, input: Incoming, backlog: &mut Backlog) {
    let mut wait_for = |ticket, waits| {
        if waits {
            backlog.tickets.push_back(ticket);
        }
    };
    match input {
        Incoming::Closed { .. } => {}
        Incoming::Request {
            peer_uid,
            request_id,
            request,
        } => {
            match request {
                // Many sessions may start at once: their bindings wait in turn.
                Request::ApplyBinding { binding, .. } => {
                    if backlog.bindings.len() >= MAX_WAITING {
                        shared.lose(peer_uid, "too many waiting bindings");
                        return;
                    }
                    backlog.bindings.push_back((request_id, binding));
                    backlog.start(shared, link, peer_uid);
                }
                // A hook cannot wait: it gets nothing and its frames stay queued.
                Request::HookDrain {
                    binding,
                    tool_boundary,
                    reserved_wire_bytes,
                } => {
                    let drain = move |shared: &Arc<Coordinator>| {
                        drain_hook(
                            shared,
                            peer_uid,
                            binding,
                            tool_boundary,
                            reserved_wire_bytes,
                        )
                    };
                    if !start_request(shared, link, peer_uid, request_id, drain) {
                        answer(
                            shared,
                            link,
                            request_id,
                            Response::HookFrames {
                                source_uid: 0,
                                frames: Vec::new(),
                            },
                        );
                    }
                }
                _ => {
                    shared.lose(peer_uid, "unexpected worker request");
                    let _ = link.respond(request_id, Response::Failed {});
                }
            }
        }
        Incoming::Event { peer_uid, event } => match event {
            Event::Hello {} | Event::Ready {} => {}
            Event::HookFinished {
                source_uid,
                ticket,
                fence,
                outcome,
            }
            | Event::LateOutcome {
                source_uid,
                ticket,
                fence,
                outcome,
            } => wait_for(
                ticket,
                observe_ticket(
                    shared,
                    peer_uid,
                    source_uid,
                    ticket,
                    fence,
                    TicketUpdate::Outcome(outcome),
                ),
            ),
            Event::LateEvidence {
                source_uid,
                ticket,
                publisher,
                event_id,
                fence,
                tier,
                detail,
            } => wait_for(
                ticket,
                observe_ticket(
                    shared,
                    peer_uid,
                    source_uid,
                    ticket,
                    fence,
                    TicketUpdate::Evidence {
                        publisher,
                        event_id,
                        tier,
                        detail,
                    },
                ),
            ),
            Event::CallbackClosed {
                source_uid,
                ticket,
                fence,
            } => wait_for(
                ticket,
                observe_ticket(
                    shared,
                    peer_uid,
                    source_uid,
                    ticket,
                    fence,
                    TicketUpdate::Closed,
                ),
            ),
            _ => shared.lose(peer_uid, "unexpected worker event"),
        },
    }
}

/// Refreshes one source's bounded work window and rotating cursor.
fn poll_source(shared: &Coordinator, source: u32, after: Option<NativeAddress>) {
    let response = shared.call(
        source,
        Request::ListWork {
            now_ms: current_unix_millis(),
            limit: 16,
            after,
        },
        RPC_TIMEOUT,
    );
    let Ok(mut state) = shared.state.lock() else {
        shared.fail();
        return;
    };
    state.polling.remove(&source);
    match response {
        Ok(Response::Work { recipients }) if recipients.len() <= 16 => {
            let next = recipients.last().cloned();
            state.cursors.insert(source, next);
            state
                .windows
                .insert(source, recipients.into_iter().collect());
        }
        Ok(_) => shared.lose(source, "worker refused to list its work"),
        Err(()) => {}
    }
    shared.wake_scheduler();
}

/// Schedules independent maintenance and fair source windows without waiting for carriers.
fn schedule(shared: &Arc<Coordinator>) {
    let thread = std::thread::current();
    let _ = shared.scheduler.set(thread.clone());
    for link in shared.links.values().filter_map(Slot::get) {
        link.set_scheduler(thread.clone());
    }
    let mut maintenance_due = Instant::now();
    let mut poll_due = Instant::now();
    while !shared.fatal.load(Ordering::SeqCst) && !shared.stopping.load(Ordering::SeqCst) {
        let serving = shared.accounts_at(true);
        let now = Instant::now();
        if now >= maintenance_due {
            maintenance_due = now + Duration::from_secs(1);
            for &uid in &serving {
                let admitted = shared
                    .state
                    .lock()
                    .map(|mut state| state.maintenance.insert(uid))
                    .unwrap_or(false);
                if admitted
                    && !shared.spawn(move |shared| {
                        let _ = shared.ack(
                            uid,
                            Request::Maintenance {
                                now_ms: current_unix_millis(),
                            },
                            RPC_TIMEOUT,
                        );
                        if let Ok(mut state) = shared.state.lock() {
                            state.maintenance.remove(&uid);
                        } else {
                            shared.fail();
                        }
                    })
                {
                    if let Ok(mut state) = shared.state.lock() {
                        state.maintenance.remove(&uid);
                    } else {
                        shared.fail();
                    }
                }
            }
        }
        let periodic_poll = now >= poll_due;
        if periodic_poll {
            poll_due = now + Duration::from_millis(300);
        }
        for &uid in &serving {
            let cursor = match shared.state.lock() {
                Ok(mut state) => {
                    if shared.links[&uid].take_work_hint() {
                        state.work_hints.insert(uid);
                    }
                    state.take_poll(uid, periodic_poll)
                }

                Err(_) => {
                    shared.fail();
                    None
                }
            };
            if let Some(cursor) = cursor
                && !shared.spawn(move |shared| poll_source(&shared, uid, cursor))
            {
                if let Ok(mut state) = shared.state.lock() {
                    state.polling.remove(&uid);
                } else {
                    shared.fail();
                }
            }
        }
        let selected = {
            let Ok(mut state) = shared.state.lock() else {
                shared.fail();
                break;
            };
            for ticket in state.tickets.values() {
                let hook = ticket.hook.as_ref();
                if !ticket.processing
                    && hook.is_some_and(|(_, deadline)| *deadline <= current_unix_millis())
                {
                    // The hook may still be flushing; only stopping its worker makes another handoff safe.
                    shared.lose(ticket.target, "hook outlived its hand-off deadline");
                }
            }
            let mut candidates: HashMap<NativeAddress, Vec<u32>> = HashMap::new();
            for (&source, window) in &state.windows {
                for target in window {
                    if shared.target(target).is_some() {
                        candidates.entry(target.clone()).or_default().push(source);
                    }
                }
            }
            let mut selected = Vec::new();
            if state.tickets.len() < MAX_TICKETS {
                for (target, mut sources) in candidates {
                    let Some(uid) = shared.target(&target) else {
                        continue;
                    };
                    if state.frozen.contains(&target)
                        || state.busy.contains_key(&target)
                        || state.native_busy.contains(&uid)
                    {
                        continue;
                    }
                    sources.sort_unstable();
                    sources.dedup();
                    let previous = state.turns.get(&target).copied().unwrap_or(0);
                    let source = sources
                        .iter()
                        .copied()
                        .find(|source| *source > previous)
                        .unwrap_or(sources[0]);
                    if let Some(window) = state.windows.get_mut(&source)
                        && let Some(index) = window.iter().position(|address| *address == target)
                    {
                        window.remove(index);
                    }
                    if state.turns.len() >= MAX_TICKETS && !state.turns.contains_key(&target) {
                        state.turns.clear();
                    }
                    state.turns.insert(target.clone(), source);
                    state.busy.insert(target.clone(), false);
                    state.native_busy.insert(uid);
                    selected.push((source, uid, target));
                }
            }
            // Advance past unavailable recipients so one slow carrier cannot pin a whole window.
            let busy: HashSet<_> = state
                .busy
                .keys()
                .chain(state.frozen.iter())
                .cloned()
                .collect();
            let native_busy = state.native_busy.clone();
            for window in state.windows.values_mut() {
                window.retain(|target| {
                    !busy.contains(target)
                        && shared
                            .target(target)
                            .is_some_and(|uid| !native_busy.contains(&uid))
                });
            }
            selected
        };
        for (source, uid, target) in selected {
            let cleanup = target.clone();
            if !shared.spawn(move |shared| dispatch_message(&shared, source, uid, target)) {
                shared.release(&cleanup, Some(uid));
            }
        }
        std::thread::park_timeout(Duration::from_millis(100));
    }
}

/// Runs one generation. A lost worker is replaced by its account's supervisor;
/// only a stop signal or a fault of the coordinator itself ends the service.
fn coordinate(config: SystemConfig, scopes: BTreeMap<Scope, u32>) -> Result<(), String> {
    let invocation =
        std::env::var("INVOCATION_ID").map_err(|_| "systemd invocation unavailable")?;
    if invocation.len() != 32
        || !invocation.bytes().all(|byte| byte.is_ascii_hexdigit())
        || invocation.bytes().all(|byte| byte == b'0')
    {
        return Err("invalid systemd invocation".into());
    }
    let generation = u64::from_str_radix(&invocation[..16], 16)
        .map_err(|_| "invalid invocation")?
        ^ u64::from_str_radix(&invocation[16..], 16).map_err(|_| "invalid invocation")?;
    let generation = generation.max(1);
    let executable = std::env::current_exe().map_err(|_| "worker executable unavailable")?;
    trusted_root_file(&executable)?;
    trusted_root_file(Path::new("/usr/bin/setpriv"))?;
    let stopped = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&stopped))
        .map_err(|_| "signal handler unavailable")?;
    signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&stopped))
        .map_err(|_| "signal handler unavailable")?;
    let status = Arc::new(Mutex::new(ServiceStatus {
        version: 1,
        service_pid: std::process::id(),
        invocation_id: invocation,
        updated_unix_ms: 0,
        state: "starting",
        accounts: config
            .accounts
            .iter()
            .map(|account| {
                (
                    account.name.clone(),
                    AccountStatus {
                        uid: account.uid,
                        worker_pid: 0,
                        relay_pid: 0,
                        state: "starting",
                        version: env!("CARGO_PKG_VERSION"),
                    },
                )
            })
            .collect(),
    }));
    write_status(&status)?;
    let accounts: Vec<u32> = config.accounts.iter().map(|account| account.uid).collect();
    let shared = Arc::new(Coordinator::new(scopes, &accounts, Arc::clone(&stopped)));
    shared.active.store(true, Ordering::SeqCst);
    let supervisors: Vec<_> = config
        .accounts
        .into_iter()
        .map(|account| {
            let shared = Arc::clone(&shared);
            let uid = account.uid;
            let mut launcher = supervise::AccountLauncher {
                account,
                executable: executable.clone(),
                generation,
            };
            std::thread::spawn(move || {
                supervise::supervise(&shared, uid, generation, &mut launcher)
            })
        })
        .collect();
    let status_done = Arc::new(AtomicBool::new(false));
    let status_thread = {
        let shared = Arc::clone(&shared);
        let status = Arc::clone(&status);
        let done = Arc::clone(&status_done);
        std::thread::spawn(move || {
            let mut due = Instant::now();
            while !done.load(Ordering::SeqCst) {
                let changed = refresh_status(&shared, &status);
                if changed || Instant::now() >= due {
                    due = Instant::now() + Duration::from_secs(2);
                    if write_status(&status).is_err() {
                        shared.fail();
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        })
    };
    schedule(&shared);
    let run = finish(&shared, supervisors);
    status_done.store(true, Ordering::SeqCst);
    let _ = status_thread.join();
    if let Ok(mut status) = status.lock() {
        status.state = if run.is_ok() { "stopped" } else { "failed" };
        let final_state = status.state;
        for account in status.accounts.values_mut() {
            account.state = final_state;
        }
    }
    run.and(write_status(&status))
}

/// Ends the generation after its scheduler returned: in order on a stop signal,
/// abruptly after a fault of the coordinator. Every worker is gone afterwards.
fn finish(
    shared: &Coordinator,
    supervisors: Vec<std::thread::JoinHandle<bool>>,
) -> Result<(), String> {
    let run = if shared.fatal.load(Ordering::SeqCst) {
        Err("coordinator failed".to_owned())
    } else {
        stop_workers(shared)
    };
    if run.is_err() {
        shared.fail();
    }
    let mut clean = true;
    for supervisor in supervisors {
        clean &= supervisor.join().unwrap_or(false);
    }
    run.and(if clean {
        Ok(())
    } else {
        Err("worker shutdown timed out".into())
    })
}

/// Copies the workers' progress into the status; returns whether it changed.
///
/// The service is `ready` only while every configured account serves. After it
/// was ready once, a lost account shows as `degraded` until it serves again.
fn refresh_status(shared: &Coordinator, status: &Mutex<ServiceStatus>) -> bool {
    let (Ok(state), Ok(mut status)) = (shared.state.lock(), status.lock()) else {
        shared.fail();
        return false;
    };
    let mut changed = false;
    for account in status.accounts.values_mut() {
        let Some(worker) = state.workers.get(&account.uid) else {
            continue;
        };
        let name = match worker.stage {
            Stage::Serving => "ready",
            _ if account.state == "starting" => "starting",
            _ => "restarting",
        };
        // The last process is gone and its number may belong to another one.
        let pid = if name == "restarting" { 0 } else { worker.pid };
        let next = (pid, worker.relay_pid, name);
        changed |= next != (account.worker_pid, account.relay_pid, account.state);
        (account.worker_pid, account.relay_pid, account.state) = next;
    }
    let ready = status.accounts.values().all(|row| row.state == "ready");
    status.state = match (ready, status.state) {
        (true, _) => "ready",
        (false, "starting") => "starting",
        (false, _) => "degraded",
    };
    changed
}

/// Fences new ingress, drains admitted jobs within a bound, then stops every
/// serving worker. A worker lost meanwhile does not keep the others from it.
fn stop_workers(shared: &Coordinator) -> Result<(), String> {
    shared.active.store(false, Ordering::SeqCst);
    let mut clean = phase(shared, || Request::Quiesce {}, STOP_TIMEOUT);
    let deadline = Instant::now() + STOP_DRAIN;
    while Instant::now() < deadline && !shared.fatal.load(Ordering::SeqCst) {
        let hooks = match shared.state.lock() {
            Ok(state) => state.tickets.values().any(|ticket| ticket.hook.is_some()),
            Err(_) => return Err("coordinator failed during shutdown".into()),
        };
        if shared.jobs.load(Ordering::SeqCst) == 0 && !hooks {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    clean &= phase(shared, || Request::Stop {}, STOP_TIMEOUT);
    if clean && !shared.fatal.load(Ordering::SeqCst) {
        Ok(())
    } else {
        Err("worker failed during shutdown".into())
    }
}

/// Starts a same-user worker with its inherited private coordinator connection.
pub fn run_worker(arguments: &[String]) -> ExitCode {
    let (daemon, interfaces, generation, new_database) = match arguments {
        [daemon, interfaces, generation] => (daemon, interfaces, generation, None),
        [daemon, interfaces, generation, flag, path] if flag == "--new-database" => {
            (daemon, interfaces, generation, Some(Path::new(path)))
        }
        _ => {
            eprintln!("bridge-native-daemon: invalid system worker arguments");
            return ExitCode::FAILURE;
        }
    };
    let Ok(generation) = generation.parse::<u64>() else {
        eprintln!("bridge-native-daemon: invalid system worker generation");
        return ExitCode::FAILURE;
    };
    let result = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map(UnixStream::from)
        .map_err(|_| "worker channel unavailable".to_string())
        .and_then(|stream| {
            let peer = crate::os::peer_identity(&stream)
                .map_err(|_| "worker parent identity unavailable".to_string())?;
            let parent = crate::os::process_facts(std::process::id())
                .and_then(|facts| facts.parent)
                .ok_or_else(|| "worker parent unavailable".to_string())?;
            if peer.uid != 0 || peer.pid != parent {
                return Err("worker channel is not owned by its root parent".into());
            }
            crate::system_worker::run(
                Path::new(daemon),
                Path::new(interfaces),
                generation,
                stream,
                new_database,
            )
        });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            bridge_core::service::log_event("error", "system_worker_failed", &[("detail", &error)]);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    //! Synthetic socketpairs exercise routing and callback ownership only.
    use super::*;
    use bridge_core::dispatch::{Capabilities, Lifecycle, MemberRef};

    /// Fresh stores are explicit and must remain within the account's Bridge home.
    #[test]
    fn fresh_database_is_limited_to_its_account() {
        let mut config = SystemConfig {
            version: 1,
            accounts: vec![Account {
                name: "agent".into(),
                uid: 1001,
                gid: 1001,
                home: "/home/agent".into(),
                daemon_config: "/home/agent/.agent-bridge/daemon.toml".into(),
                interfaces_config: "/home/agent/.agent-bridge/interfaces.toml".into(),
                new_database: Some("/home/agent/.agent-bridge/system.db".into()),
                scopes: vec![Scope {
                    host: "host".into(),
                    harness: "codex".into(),
                    namespace: "store".into(),
                }],
            }],
        };
        assert!(validate_config(&config).is_ok());
        config.accounts[0].new_database = Some("/home/agent/.agent-bridge/../outside.db".into());
        assert!(validate_config(&config).is_err());
        config.accounts[0].new_database = Some("/home/other/.agent-bridge/system.db".into());
        assert!(validate_config(&config).is_err());
    }

    /// Builds one fixed-address binding without a live native process.
    pub(super) fn binding() -> BindingFacts {
        BindingFacts {
            address: NativeAddress::new("host", Harness::CLAUDE_CODE, "store/one", "session")
                .unwrap(),
            actor: "session".into(),
            endpoint_epoch: 1,
            lifecycle: Lifecycle::Inactive,
            capabilities: Capabilities {
                inject: false,
                message: true,
            },
            proof_ref: "proof".into(),
            multi_event_frames: false,
            active_input: false,
            recipient_note_bytes: 0,
            producers: None,
        }
    }

    /// Builds the same source attempt in either reservation state.
    fn attempt(binding: &BindingFacts, state: AttemptState) -> Box<AttemptRecord> {
        Box::new(AttemptRecord {
            fence: AttemptFence {
                attempt_seq: 1,
                recipient: binding.address.to_canonical_string(),
                endpoint_epoch: 1,
                manifest_hash: "hash".into(),
            },
            state,
            requested_mode: bridge_core::Mode::Message,
            effective_mode: EffectiveMode::Message,
            actor: "session".into(),
            proof_ref: "proof".into(),
            granted: "message".into(),
            members: vec![MemberRef {
                publisher: "source".into(),
                event_id: "event".into(),
                envelope_hash: "hash".into(),
            }],
            manifest: "payload".into(),
            recipient_note: None,
            delivery_scope: None,
            deadline_ms: current_unix_millis() + 60_000,
            lease_expires_ms: None,
            recheck_ms: None,
            duplicate_risk: false,
            created_ms: 0,
            accept_to_dispatch_ms: None,
            updated_ms: 0,
            note: None,
        })
    }

    /// Creates an isolated coordinator with fixed namespaces and no OS processes.
    fn coordinator(links: BTreeMap<u32, Link>) -> Arc<Coordinator> {
        let accounts: Vec<u32> = links.keys().copied().collect();
        let scopes = [Harness::CLAUDE_CODE, Harness::OPENCODE]
            .map(|harness| {
                let scope = Scope {
                    host: "host".into(),
                    harness: harness.as_str().into(),
                    namespace: "store/one".into(),
                };
                (scope, 2000)
            })
            .into();
        let coordinator = Coordinator::new(scopes, &accounts, Arc::new(AtomicBool::new(false)));
        for (uid, link) in links {
            coordinator.install(uid, link, 0).unwrap();
            coordinator.serve(uid, 0).unwrap();
        }
        coordinator.active.store(true, Ordering::SeqCst);
        Arc::new(coordinator)
    }

    /// Handles the callbacks of all synthetic workers from their one queue.
    fn dispatch_all(shared: Arc<Coordinator>, incoming: mpsc::Receiver<Incoming>) {
        let mut backlog = Backlog::default();
        while let Ok(input) = incoming.recv_timeout(Duration::from_secs(10)) {
            let (Incoming::Request { peer_uid, .. }
            | Incoming::Event { peer_uid, .. }
            | Incoming::Closed { peer_uid }) = &input;
            if matches!(input, Incoming::Closed { .. }) {
                break;
            }
            let link = shared.links[peer_uid].get().unwrap();
            handle_incoming(&shared, &link, input, &mut backlog);
        }
    }

    /// Supplies a real source store behind a synthetic coordinator RPC peer.
    struct HookWorker {
        /// The source's private IPC endpoint.
        link: Link,
        /// Requests received from the coordinator.
        incoming: mpsc::Receiver<Incoming>,
        /// Isolated source custody.
        storage: bridge_core::Storage,
    }

    impl HookWorker {
        /// Pairs a worker and its coordinator link without starting a service.
        fn new(uid: u32, incoming: mpsc::SyncSender<Incoming>) -> (Link, Self) {
            let (parent, child) = UnixStream::pair().unwrap();
            let (tx, rx) = mpsc::sync_channel(8);
            (
                Link::new(parent, 7, uid, incoming).unwrap(),
                Self {
                    link: Link::new(child, 7, 0, tx).unwrap(),
                    incoming: rx,
                    storage: bridge_core::Storage::open_in_memory(bridge_core::Limits::new(1000))
                        .unwrap(),
                },
            )
        }

        /// Receives a request, allowing the test to delay its storage decision.
        fn request(&self) -> (u64, Request) {
            let Incoming::Request {
                request_id,
                request,
                ..
            } = self.incoming.recv_timeout(Duration::from_secs(2)).unwrap()
            else {
                panic!("expected a request");
            };
            (request_id, request)
        }

        /// Makes the production source drain decision and replies over the private wire.
        fn drain(&mut self, (id, request): (u64, Request), epoch: u64) {
            let Request::DrainInject {
                binding,
                now_ms,
                lease_ms,
                handoff_ms,
                tool_boundary,
                reserved_wire_bytes,
            } = request
            else {
                panic!("expected an inject drain");
            };
            assert_eq!(binding.endpoint_epoch, epoch);
            let reply = crate::system_worker::drain_inject(
                &mut self.storage,
                &binding,
                now_ms,
                &DispatchTiming {
                    lease_ms,
                    handoff_ms,
                },
                tool_boundary,
                reserved_wire_bytes,
            );
            self.link.respond(id, reply).unwrap();
        }
    }

    /// Installs a renewal through the complete coordinator barrier on both sources.
    fn renew_hook_binding(
        shared: &Coordinator,
        binding: BindingFacts,
        mut workers: [&mut HookWorker; 2],
    ) {
        std::thread::scope(|scope| {
            let apply = scope.spawn(|| apply_binding(shared, 2000, binding));
            for phase in 0..3 {
                for worker in &mut workers {
                    let (id, request) = worker.request();
                    match (phase, request) {
                        (0, Request::Freeze { target }) => {
                            worker.storage.freeze_recipient(&target).unwrap();
                        }
                        (1, Request::ApplyBinding { binding, now_ms }) => {
                            let attestation = Attestation::verified(
                                binding.address,
                                binding.actor,
                                binding.endpoint_epoch,
                                binding.lifecycle,
                                binding.capabilities,
                                binding.proof_ref,
                            )
                            .unwrap();
                            worker
                                .storage
                                .observe_binding(&attestation, now_ms)
                                .unwrap();
                        }
                        (2, Request::Unfreeze { target }) => {
                            worker.storage.unfreeze_recipient(&target).unwrap();
                        }
                        _ => panic!("unexpected binding barrier request"),
                    }
                    worker.link.respond(id, Response::Ok {}).unwrap();
                }
            }
            apply.join().unwrap().unwrap();
        });
    }

    /// A delayed old hook leaves custody and accounting intact in either renewal ordering.
    #[test]
    fn superseded_hook_stops_scanning_and_fresh_hook_delivers_once() {
        use bridge_core::{Envelope, EventId, Kind, Metadata, Mode, Payload, Policy, PublisherId};

        for renew_before_admission in [true, false] {
            let (tx, _rx) = mpsc::sync_channel(8);
            let (source_link, mut source) = HookWorker::new(1000, tx.clone());
            let (next_link, mut next) = HookWorker::new(2000, tx);
            let shared = coordinator(BTreeMap::from([(1000, source_link), (2000, next_link)]));
            let mut old = binding();
            old.lifecycle = Lifecycle::Active;
            old.capabilities.inject = true;
            let mut fresh = old.clone();
            fresh.endpoint_epoch += 1;
            let event = Envelope::new(
                PublisherId::new("source").unwrap(),
                EventId::new("event").unwrap(),
                old.address.clone(),
                Kind::new("worker.completed").unwrap(),
                Mode::Inject,
                Policy::KeepAll,
                Payload::new("fixture context").unwrap(),
                Metadata::new(),
                None,
            )
            .unwrap();
            source
                .storage
                .register_source_tag("source", "source")
                .unwrap();
            source
                .storage
                .publish(&event, current_unix_millis())
                .unwrap();

            if renew_before_admission {
                renew_hook_binding(&shared, fresh.clone(), [&mut source, &mut next]);
            }
            std::thread::scope(|scope| {
                let drain = scope.spawn(|| drain_hook(&shared, 2000, old.clone(), true, 0));
                let request = source.request();
                // Receipt establishes that current() passed, while selection is still pending.
                if !renew_before_admission {
                    renew_hook_binding(&shared, fresh.clone(), [&mut source, &mut next]);
                }
                source.drain(request, old.endpoint_epoch);
                assert!(matches!(
                    drain.join().unwrap().unwrap(),
                    Response::HookFrames { source_uid: 0, frames } if frames.is_empty()
                ));
            });
            assert!(next.incoming.try_recv().is_err());
            assert!(source.storage.attempt(1).unwrap().is_none());
            assert!(shared.active.load(Ordering::SeqCst));
            {
                let state = shared.state.lock().unwrap();
                assert!(state.busy.is_empty());
                assert!(state.tickets.is_empty());
                assert!(state.turns.is_empty());
            }

            let frame = std::thread::scope(|scope| {
                let drain = scope.spawn(|| drain_hook(&shared, 2000, fresh.clone(), true, 0));
                let request = source.request();
                source.drain(request, fresh.endpoint_epoch);
                let Response::HookFrames {
                    source_uid: 1000,
                    mut frames,
                } = drain.join().unwrap().unwrap()
                else {
                    panic!("expected fresh context from the first source");
                };
                assert_eq!(frames.len(), 1);
                frames.pop().unwrap()
            });
            assert!(next.incoming.try_recv().is_err());
            assert_eq!(frame.record.fence.attempt_seq, 1);
            assert_eq!(frame.record.fence.endpoint_epoch, fresh.endpoint_epoch);
            assert!(matches!(
                drain_hook(&shared, 2000, fresh.clone(), true, 0).unwrap(),
                Response::HookFrames { source_uid: 0, frames } if frames.is_empty()
            ));

            std::thread::scope(|scope| {
                let callback = scope.spawn(|| {
                    observe_ticket(
                        &shared,
                        2000,
                        1000,
                        frame.ticket,
                        frame.record.fence.clone(),
                        TicketUpdate::Outcome(WireOutcome::HookSubmitted {
                            evidence: "fixture flush".into(),
                        }),
                    )
                });
                let (id, request) = source.request();
                let Request::RecordOutcome {
                    fence,
                    outcome,
                    now_ms,
                } = request
                else {
                    panic!("expected original ticket settlement");
                };
                assert_eq!(fence, frame.record.fence);
                source
                    .storage
                    .record_outcome(&fence, outcome.into(), now_ms)
                    .unwrap();
                source.link.respond(id, Response::Ok {}).unwrap();
                callback.join().unwrap();
            });
            let state = shared.state.lock().unwrap();
            let (state, _) = shared
                .changed
                .wait_timeout_while(state, Duration::from_secs(2), |state| {
                    !state.tickets.is_empty()
                })
                .unwrap();
            assert!(state.tickets.is_empty());
            assert!(state.busy.is_empty());
            drop(state);

            std::thread::scope(|scope| {
                let drain = scope.spawn(|| drain_hook(&shared, 2000, fresh.clone(), true, 0));
                // A successful delivery rotates the next scan to the other source.
                let request = next.request();
                next.drain(request, fresh.endpoint_epoch);
                let request = source.request();
                source.drain(request, fresh.endpoint_epoch);
                assert!(matches!(
                    drain.join().unwrap().unwrap(),
                    Response::HookFrames { source_uid: 0, frames } if frames.is_empty()
                ));
            });
            assert!(source.storage.attempt(2).unwrap().is_none());
            assert!(!shared.fatal.load(Ordering::SeqCst));
        }
    }

    /// Only a strictly older epoch for the addressed actor can stop the scan nonfatally.
    #[test]
    fn superseded_hook_requires_valid_identity_and_epoch() {
        let (tx, _rx) = mpsc::sync_channel(8);
        let (link, mut source) = HookWorker::new(1000, tx);
        let shared = coordinator(BTreeMap::from([(1000, link)]));
        let mut current = binding();
        current.endpoint_epoch = 2;
        source
            .storage
            .observe_binding(
                &Attestation::verified(
                    current.address.clone(),
                    current.actor.clone(),
                    current.endpoint_epoch,
                    current.lifecycle,
                    current.capabilities,
                    current.proof_ref.clone(),
                )
                .unwrap(),
                1,
            )
            .unwrap();

        let mut wrong_actor = binding();
        wrong_actor.actor = "different-actor".into();
        let mut invalid_epoch = binding();
        invalid_epoch.endpoint_epoch = 0;
        let mut invalid_note = binding();
        invalid_note.recipient_note_bytes = bridge_core::framing::MAX_RECIPIENT_NOTE_BYTES + 1;
        for invalid in [&wrong_actor, &invalid_epoch, &invalid_note] {
            assert!(matches!(
                crate::system_worker::drain_inject(
                    &mut source.storage,
                    invalid,
                    2,
                    &DispatchTiming::default(),
                    true,
                    0,
                ),
                Response::Failed {}
            ));
        }
        let mut other_recipient = binding();
        other_recipient.address.native_session_id = "other-session".into();
        other_recipient.actor = "other-session".into();
        let mut future = current.clone();
        future.endpoint_epoch += 1;
        for valid in [&other_recipient, &current, &future] {
            assert!(matches!(
                crate::system_worker::drain_inject(
                    &mut source.storage, valid, 2, &DispatchTiming::default(), true, 0,
                ),
                Response::InjectFrames { records } if records.is_empty()
            ));
        }

        std::thread::scope(|scope| {
            let drain = scope.spawn(|| drain_hook(&shared, 2000, wrong_actor.clone(), true, 0));
            let request = source.request();
            source.drain(request, wrong_actor.endpoint_epoch);
            assert!(matches!(
                drain.join().unwrap().unwrap(),
                Response::HookFrames { frames, .. } if frames.is_empty()
            ));
        });
        // The refusing source is lost, the hook and the service are not.
        assert!(shared.links[&1000].get().unwrap().is_closed());
        assert!(!shared.fatal.load(Ordering::SeqCst));
        assert!(source.storage.attempt(1).unwrap().is_none());

        let (tx, _rx) = mpsc::sync_channel(8);
        let (link, _worker) = HookWorker::new(1000, tx);
        let shared = coordinator(BTreeMap::from([(1000, link)]));
        assert!(drain_hook(&shared, 1000, binding(), true, 0).is_err());
        assert!(shared.links[&1000].get().unwrap().is_closed());
    }

    /// Payload bytes per keep-all event: two never share one frame.
    const LARGE_PAYLOAD_BYTES: usize = 50 * 1024;

    /// A multi-frame inject binding with a configured destination note budget,
    /// on a harness without a context limit so that large frames share a reply.
    fn keep_all_binding() -> BindingFacts {
        let mut target = binding();
        target.address.harness = Harness::OPENCODE;
        target.lifecycle = Lifecycle::Active;
        target.capabilities.inject = true;
        target.multi_event_frames = true;
        target.recipient_note_bytes = 101;
        target
    }

    /// Restores the verified attestation a source derives from binding facts.
    fn attestation_of(binding: &BindingFacts) -> Attestation {
        Attestation::verified(
            binding.address.clone(),
            binding.actor.clone(),
            binding.endpoint_epoch,
            binding.lifecycle,
            binding.capabilities,
            binding.proof_ref.clone(),
        )
        .unwrap()
        .with_multi_event_frames(binding.multi_event_frames)
        .with_active_input(binding.active_input)
    }

    /// A source holding three large keep-all inject events accepted at one fixed time,
    /// so every such source renders byte-identical frames.
    fn keep_all_source(
        incoming: mpsc::SyncSender<Incoming>,
        binding: &BindingFacts,
        accepted_ms: u64,
    ) -> (Link, HookWorker) {
        use bridge_core::{Envelope, EventId, Kind, Metadata, Mode, Payload, Policy, PublisherId};

        let (link, mut source) = HookWorker::new(1000, incoming);
        source
            .storage
            .register_source_tag("source", "source")
            .unwrap();
        source
            .storage
            .observe_binding(&attestation_of(binding), accepted_ms)
            .unwrap();
        for index in 0..3 {
            let event = Envelope::new(
                PublisherId::new("source").unwrap(),
                EventId::new(format!("event-{index}")).unwrap(),
                binding.address.clone(),
                Kind::new("worker.completed").unwrap(),
                Mode::Inject,
                Policy::KeepAll,
                Payload::new("x".repeat(LARGE_PAYLOAD_BYTES)).unwrap(),
                Metadata::new(),
                None,
            )
            .unwrap();
            source.storage.publish(&event, accepted_ms).unwrap();
        }
        (link, source)
    }

    /// Bytes one frame takes of the hook reply: its manifest escaped twice plus
    /// the note budget, which can expand to four bytes per byte.
    fn hook_frame_bytes(record: &AttemptRecord, note_bytes: usize) -> usize {
        assert!(record.manifest.len() + note_bytes <= bridge_core::framing::MAX_FRAMED_BYTES);
        serde_json::to_vec(&record.manifest).unwrap().len() * 2 + note_bytes * 4
    }

    /// Unwraps a direct source decision into its invoking frames.
    fn inject_frames(response: Response) -> Vec<AttemptRecord> {
        let Response::InjectFrames { records } = response else {
            panic!("expected inject frames");
        };
        assert!(
            records
                .iter()
                .all(|record| record.state == AttemptState::Invoking)
        );
        records
    }

    /// Event identifiers carried by each frame, in frame order.
    fn frame_events(records: &[AttemptRecord]) -> Vec<Vec<String>> {
        records
            .iter()
            .map(|record| {
                record
                    .members
                    .iter()
                    .map(|member| member.event_id.clone())
                    .collect()
            })
            .collect()
    }

    /// A near-limit reservation travels the coordinator to the source; only
    /// frames that fit beside it and the note become invoking with tickets,
    /// and the rest stay queued for a fresh attempt. Zero matches the legacy drain.
    #[test]
    fn reserved_hook_drain_invokes_only_fitting_frames() {
        use bridge_core::dispatch::{InjectDrain, MAX_HOOK_RESERVED_WIRE_BYTES};

        let accepted_ms = current_unix_millis();
        let target = keep_all_binding();
        let note_bytes = target.recipient_note_bytes;
        let (tx, _rx) = mpsc::sync_channel(8);

        // Legacy public API, never reserving: the reference frames.
        let (_legacy_link, mut legacy) = keep_all_source(tx.clone(), &target, accepted_ms);
        let InjectDrain::Frames(reference) = legacy
            .storage
            .drain_system_inject(
                &attestation_of(&target),
                current_unix_millis(),
                &DispatchTiming::default(),
                true,
                note_bytes,
            )
            .unwrap()
        else {
            panic!("expected reference frames");
        };
        assert_eq!(
            frame_events(&reference),
            [["event-0"], ["event-1"], ["event-2"]]
        );
        let sizes: Vec<_> = reference
            .iter()
            .map(|record| hook_frame_bytes(record, note_bytes))
            .collect();

        // Zero reservation through the coordinator matches the legacy drain.
        let (link, mut zero) = keep_all_source(tx.clone(), &target, accepted_ms);
        let shared = coordinator(BTreeMap::from([(1000, link)]));
        let frames = std::thread::scope(|scope| {
            let drain = scope.spawn(|| drain_hook(&shared, 2000, target.clone(), true, 0));
            let request = zero.request();
            assert!(matches!(
                &request.1,
                Request::DrainInject {
                    reserved_wire_bytes: 0,
                    ..
                }
            ));
            zero.drain(request, target.endpoint_epoch);
            let Response::HookFrames {
                source_uid: 1000,
                frames,
            } = drain.join().unwrap().unwrap()
            else {
                panic!("expected zero-reservation frames");
            };
            frames
        });
        assert_eq!(
            frames
                .iter()
                .map(|frame| &frame.record.manifest)
                .collect::<Vec<_>>(),
            reference
                .iter()
                .map(|record| &record.manifest)
                .collect::<Vec<_>>()
        );

        // Exactly two frames fit beside this reservation and the note.
        let reserved = MAX_HOOK_RESERVED_WIRE_BYTES - (sizes[0] + sizes[1]);
        assert!(reserved > sizes[2]);
        let (link, mut near) = keep_all_source(tx.clone(), &target, accepted_ms);
        let shared = coordinator(BTreeMap::from([(1000, link)]));
        let frames = std::thread::scope(|scope| {
            let drain = scope.spawn(|| drain_hook(&shared, 2000, target.clone(), true, reserved));
            let request = near.request();
            assert!(matches!(
                &request.1,
                Request::DrainInject {
                    reserved_wire_bytes,
                    ..
                } if *reserved_wire_bytes == reserved
            ));
            near.drain(request, target.endpoint_epoch);
            let Response::HookFrames {
                source_uid: 1000,
                frames,
            } = drain.join().unwrap().unwrap()
            else {
                panic!("expected the fitting frames");
            };
            frames
        });
        assert_eq!(frames.len(), 2);
        for (frame, expected) in frames.iter().zip(&reference) {
            assert_ne!(frame.ticket, 0);
            assert_eq!(frame.record.state, AttemptState::Invoking);
            assert_eq!(frame.record.manifest, expected.manifest);
            let stored = near
                .storage
                .attempt(frame.record.fence.attempt_seq)
                .unwrap()
                .unwrap();
            assert_eq!(stored.state, AttemptState::Invoking);
        }
        assert_ne!(frames[0].ticket, frames[1].ticket);
        {
            let state = shared.state.lock().unwrap();
            assert_eq!(state.tickets.len(), 2);
            assert!(state.busy.contains_key(&target.address));
        }
        assert!(!shared.fatal.load(Ordering::SeqCst));
        // The frame that did not fit was never reserved; a later hook freezes
        // it as a fresh attempt.
        let fresh = inject_frames(crate::system_worker::drain_inject(
            &mut near.storage,
            &target,
            current_unix_millis(),
            &DispatchTiming::default(),
            true,
            0,
        ));
        assert_eq!(frame_events(&fresh), [["event-2"]]);
        assert_eq!(fresh[0].manifest, reference[2].manifest);
        assert!(
            frames
                .iter()
                .all(|frame| frame.record.fence.attempt_seq != fresh[0].fence.attempt_seq)
        );

        // One byte more leaves room for only the first frame.
        let (_link, mut tighter) = keep_all_source(tx, &target, accepted_ms);
        let first = inject_frames(crate::system_worker::drain_inject(
            &mut tighter.storage,
            &target,
            current_unix_millis(),
            &DispatchTiming::default(),
            true,
            reserved + 1,
        ));
        assert_eq!(frame_events(&first), [["event-0"]]);
        let rest = inject_frames(crate::system_worker::drain_inject(
            &mut tighter.storage,
            &target,
            current_unix_millis(),
            &DispatchTiming::default(),
            true,
            0,
        ));
        assert_eq!(frame_events(&rest), [["event-1"], ["event-2"]]);
    }

    /// An out-of-bound reservation fails before selection at the source and is
    /// fatal at the coordinator before any source is asked; the bound itself
    /// selects nothing and leaves custody queued.
    #[test]
    fn invalid_hook_reservation_is_refused_without_reserving() {
        use bridge_core::dispatch::MAX_HOOK_RESERVED_WIRE_BYTES;

        let accepted_ms = current_unix_millis();
        let target = keep_all_binding();
        let (tx, _rx) = mpsc::sync_channel(8);
        let (link, mut source) = keep_all_source(tx, &target, accepted_ms);
        for invalid in [MAX_HOOK_RESERVED_WIRE_BYTES + 1, usize::MAX] {
            assert!(matches!(
                crate::system_worker::drain_inject(
                    &mut source.storage,
                    &target,
                    current_unix_millis(),
                    &DispatchTiming::default(),
                    true,
                    invalid,
                ),
                Response::Failed {}
            ));
            assert!(source.storage.attempt(1).unwrap().is_none());
        }
        assert!(
            inject_frames(crate::system_worker::drain_inject(
                &mut source.storage,
                &target,
                current_unix_millis(),
                &DispatchTiming::default(),
                true,
                MAX_HOOK_RESERVED_WIRE_BYTES,
            ))
            .is_empty()
        );

        let shared = coordinator(BTreeMap::from([(1000, link)]));
        assert!(
            drain_hook(
                &shared,
                2000,
                target.clone(),
                true,
                MAX_HOOK_RESERVED_WIRE_BYTES + 1
            )
            .is_err()
        );
        // No innocent source is asked or lost.
        assert!(!shared.links[&1000].get().unwrap().is_closed());
        assert!(source.incoming.try_recv().is_err());
        {
            let state = shared.state.lock().unwrap();
            assert!(state.busy.is_empty());
            assert!(state.tickets.is_empty());
        }

        // Nothing above was consumed: all three frames are still available.
        let all = inject_frames(crate::system_worker::drain_inject(
            &mut source.storage,
            &target,
            current_unix_millis(),
            &DispatchTiming::default(),
            true,
            0,
        ));
        assert_eq!(frame_events(&all), [["event-0"], ["event-1"], ["event-2"]]);
    }

    /// An authenticated work hint admits a source poll ahead of its recovery timer.
    #[test]
    fn work_acceptance_hint_admits_poll_before_recovery() {
        let (incoming_tx, _incoming_rx) = mpsc::sync_channel(8);
        let (coordinator_socket, worker_socket) = UnixStream::pair().unwrap();
        let link = Link::new(coordinator_socket, 7, 1000, incoming_tx).unwrap();
        let (worker_tx, _worker_rx) = mpsc::sync_channel(8);
        let worker = Link::new(worker_socket, 7, 0, worker_tx).unwrap();
        let shared = coordinator(BTreeMap::from([(1000, link)]));
        assert_eq!(shared.state.lock().unwrap().take_poll(1000, false), None);
        worker.send_work_hint();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if shared.links[&1000].take_work_hint() {
                shared.state.lock().unwrap().work_hints.insert(1000);
            }
            if shared
                .state
                .lock()
                .unwrap()
                .take_poll(1000, false)
                .is_some()
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "accepted work did not admit a poll"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        shared.state.lock().unwrap().polling.remove(&1000);
        assert_eq!(shared.state.lock().unwrap().take_poll(1000, false), None);
        shared.fail();
        worker.close();
    }

    /// Scope lookup and callbacks are fenced by the actual fixed peer and every fence field.
    #[test]
    fn exact_scope_and_forged_ticket_are_refused() {
        let (tx, _rx) = mpsc::sync_channel(8);
        let (forger, _forger) = HookWorker::new(1000, tx.clone());
        let (honest, _honest) = HookWorker::new(2000, tx);
        let shared = coordinator(BTreeMap::from([(1000, forger), (2000, honest)]));
        let binding = binding();
        assert_eq!(shared.target(&binding.address), Some(2000));
        let mut wrong = binding.address.clone();
        wrong.native_store_namespace = "store".into();
        assert_eq!(shared.target(&wrong), None);
        assert!(shared.valid_binding(2000, &binding));
        assert!(!shared.valid_binding(1000, &binding));
        let record = attempt(&binding, AttemptState::Invoking);
        shared
            .state
            .lock()
            .unwrap()
            .busy
            .insert(binding.address.clone(), false);
        let ticket = shared.ticket(1000, 2000, &record, false, true).unwrap();
        observe_ticket(
            &shared,
            1000,
            1000,
            ticket,
            record.fence.clone(),
            TicketUpdate::Outcome(WireOutcome::NativeAccepted {
                evidence: "forged".into(),
            }),
        );
        // The forger alone loses its connection; nothing was recorded.
        assert!(shared.links[&1000].get().unwrap().is_closed());
        assert!(!shared.links[&2000].get().unwrap().is_closed());
        assert!(!shared.fatal.load(Ordering::SeqCst));
        let state = shared.state.lock().unwrap();
        assert!(state.tickets[&ticket].updates.is_empty());
    }

    /// Held reasons are recorded only after validating the worker's category.
    #[test]
    fn message_hold_diagnostics_filter_worker_responses() {
        for (reason, expected) in [
            (
                "native thread state unavailable",
                "native thread state unavailable",
            ),
            ("session binding inactive", "session binding inactive"),
            ("no qualified message route", "no qualified message route"),
            (
                "native owner attestation failed",
                "native owner attestation failed",
            ),
            ("secret /private/path payload", "target unavailable"),
        ] {
            let (incoming_tx, incoming_rx) = mpsc::sync_channel(8);
            let (source_coord, source_worker) = UnixStream::pair().unwrap();
            let (target_coord, target_worker) = UnixStream::pair().unwrap();
            let mut links = BTreeMap::new();
            links.insert(
                1000,
                Link::new(source_coord, 7, 1000, incoming_tx.clone()).unwrap(),
            );
            links.insert(2000, Link::new(target_coord, 7, 2000, incoming_tx).unwrap());
            let (source_tx, source_rx) = mpsc::sync_channel(8);
            let (target_tx, target_rx) = mpsc::sync_channel(8);
            let source = Link::new(source_worker, 7, 0, source_tx).unwrap();
            let target = Link::new(target_worker, 7, 0, target_tx).unwrap();
            let shared = coordinator(links);
            let dispatcher_shared = Arc::clone(&shared);
            let dispatcher =
                std::thread::spawn(move || dispatch_all(dispatcher_shared, incoming_rx));
            let target_thread = std::thread::spawn(move || {
                let Incoming::Request {
                    request_id,
                    request: Request::AttestMessage { .. },
                    ..
                } = target_rx.recv_timeout(Duration::from_secs(3)).unwrap()
                else {
                    panic!("attest request")
                };
                target
                    .respond(
                        request_id,
                        Response::Held {
                            reason: reason.into(),
                        },
                    )
                    .unwrap();
            });
            let source_thread = std::thread::spawn(move || {
                let Incoming::Request {
                    request_id,
                    request: Request::RecordHold { reason, .. },
                    ..
                } = source_rx.recv_timeout(Duration::from_secs(3)).unwrap()
                else {
                    panic!("hold request")
                };
                assert_eq!(reason, expected);
                source.respond(request_id, Response::Ok {}).unwrap();
            });
            dispatch_message(&shared, 1000, 2000, binding().address);
            source_thread.join().unwrap();
            target_thread.join().unwrap();
            shared.fatal.store(true, Ordering::SeqCst);
            for link in shared.links.values() {
                link.close();
            }
            dispatcher.join().unwrap();
        }
    }

    /// Exercises a callback racing the response while routing through two fake workers.
    fn check_racing_callback(close_callback: bool) {
        let (incoming_tx, incoming_rx) = mpsc::sync_channel(64);
        let (source_coord, source_worker) = UnixStream::pair().unwrap();
        let (target_coord, target_worker) = UnixStream::pair().unwrap();
        let mut links = BTreeMap::new();
        links.insert(
            1000,
            Link::new(source_coord, 7, 1000, incoming_tx.clone()).unwrap(),
        );
        links.insert(2000, Link::new(target_coord, 7, 2000, incoming_tx).unwrap());
        let (source_tx, source_rx) = mpsc::sync_channel(8);
        let (target_tx, target_rx) = mpsc::sync_channel(8);
        let source = Link::new(source_worker, 7, 0, source_tx).unwrap();
        let target = Link::new(target_worker, 7, 0, target_tx).unwrap();
        let shared = coordinator(links);
        let binding = binding();
        {
            let mut state = shared.state.lock().unwrap();
            state.busy.insert(binding.address.clone(), false);
            state.native_busy.insert(2000);
        }
        let (observed_tx, observed_rx) = mpsc::sync_channel(4);
        let (finish_source_tx, finish_source_rx) = mpsc::channel();
        let (finish_target_tx, finish_target_rx) = mpsc::channel();
        let source_binding = binding.clone();
        let source_thread = std::thread::spawn(move || {
            loop {
                let Incoming::Request {
                    request_id,
                    request,
                    ..
                } = source_rx.recv_timeout(Duration::from_secs(3)).unwrap()
                else {
                    panic!("source request")
                };
                let response = match request {
                    Request::ReserveMessage { .. } => Response::Attempt {
                        attempt: Some(attempt(&source_binding, AttemptState::Reserved)),
                        delivery_scope: None,
                    },
                    Request::MarkInvoking { .. } => Response::Attempt {
                        attempt: Some(attempt(&source_binding, AttemptState::Invoking)),
                        delivery_scope: None,
                    },
                    Request::RecordOutcome { outcome, .. } => {
                        let terminal = matches!(outcome, WireOutcome::NativeAccepted { .. });
                        observed_tx.send(terminal).unwrap();
                        if terminal || close_callback {
                            source.respond(request_id, Response::Ok {}).unwrap();
                            break;
                        }
                        Response::Ok {}
                    }
                    _ => panic!("unexpected source operation"),
                };
                source.respond(request_id, response).unwrap();
            }
            finish_source_rx
                .recv_timeout(Duration::from_secs(3))
                .unwrap();
        });
        let target_binding = binding.clone();
        let target_thread = std::thread::spawn(move || {
            loop {
                let Incoming::Request {
                    request_id,
                    request,
                    ..
                } = target_rx.recv_timeout(Duration::from_secs(3)).unwrap()
                else {
                    panic!("target request")
                };
                match request {
                    Request::AttestMessage { .. } => target
                        .respond(
                            request_id,
                            Response::Binding {
                                binding: target_binding.clone(),
                            },
                        )
                        .unwrap(),
                    Request::SendMessage {
                        source_uid,
                        ticket,
                        attempt,
                        ..
                    } => {
                        assert_eq!(source_uid, 1000);
                        let event = if close_callback {
                            Event::CallbackClosed {
                                source_uid,
                                ticket,
                                fence: attempt.fence.clone(),
                            }
                        } else {
                            Event::LateOutcome {
                                source_uid,
                                ticket,
                                fence: attempt.fence.clone(),
                                outcome: WireOutcome::NativeAccepted {
                                    evidence: "accepted".into(),
                                },
                            }
                        };
                        target.event(event).unwrap();
                        target
                            .respond(
                                request_id,
                                Response::Outcome {
                                    outcome: WireOutcome::NativeHeld {
                                        recheck_ms: current_unix_millis() + 5_000,
                                    },
                                },
                            )
                            .unwrap();
                        break;
                    }
                    _ => panic!("unexpected target operation"),
                }
            }
            finish_target_rx
                .recv_timeout(Duration::from_secs(3))
                .unwrap();
        });
        let dispatcher_shared = Arc::clone(&shared);
        let dispatcher = std::thread::spawn(move || dispatch_all(dispatcher_shared, incoming_rx));
        dispatch_message(&shared, 1000, 2000, binding.address.clone());
        assert!(!observed_rx.recv_timeout(Duration::from_secs(3)).unwrap());
        if !close_callback {
            assert!(observed_rx.recv_timeout(Duration::from_secs(3)).unwrap());
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while !shared.state.lock().unwrap().tickets.is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(shared.state.lock().unwrap().tickets.is_empty());
        assert!(!shared.fatal.load(Ordering::SeqCst));
        shared.stopping.store(true, Ordering::SeqCst);
        shared.fatal.store(true, Ordering::SeqCst);
        for link in shared.links.values() {
            link.close();
        }
        finish_source_tx.send(()).unwrap();
        finish_target_tx.send(()).unwrap();
        source_thread.join().unwrap();
        target_thread.join().unwrap();
        dispatcher.join().unwrap();
    }

    /// Native acceptance cannot overtake the original held outcome.
    #[test]
    fn message_routes_once_and_orders_racing_callback() {
        check_racing_callback(false);
    }

    /// Callback expiry before the first response removes only the original ticket.
    #[test]
    fn racing_callback_close_follows_initial_outcome() {
        check_racing_callback(true);
    }

    /// Synthetic credential of the source account's one publisher.
    const ACTIVE_TOKEN: &str = "synthetic-active-input-token-0001";

    /// A running recipient whose owner takes input during a turn.
    fn running_binding() -> BindingFacts {
        let mut target = binding();
        target.lifecycle = Lifecycle::Active;
        target.capabilities.inject = true;
        target.active_input = true;
        target
    }

    /// A source store holding these urgent messages for the fixed recipient,
    /// all in the delivery scope `life`.
    fn urgent_source(events: &[&str]) -> bridge_core::Storage {
        use bridge_core::{Metadata, ProducerAuthorizer, ProducerPolicy};
        use bridge_protocol::{Mode, Payload, Policy};

        let grant = bridge_core::GrantConfig {
            token: ACTIVE_TOKEN.into(),
            publisher: "source".into(),
            recipients: vec!["*".into()],
            kinds: vec!["done".into()],
            modes: vec!["message".into(), "inject".into()],
            policies: vec!["keep_all".into()],
            admin: false,
            managed_feedback: false,
            diagnostics: false,
            producer_v1: Some(ProducerPolicy {
                direct_address: true,
                delivery_scopes: true,
                ..ProducerPolicy::default()
            }),
        };
        let mut storage =
            bridge_core::Storage::open_in_memory(bridge_core::Limits::new(100)).unwrap();
        storage
            .install_producer_authorizer(Arc::new(ProducerAuthorizer::new(&[grant]).unwrap()))
            .unwrap();
        storage.register_source_tag("source", "source").unwrap();
        for event in events {
            let params = bridge_protocol::PublishParams {
                destination: bridge_protocol::Destination::Address {
                    address: binding().address.to_canonical_string(),
                },
                event_id: (*event).into(),
                kind: "done".into(),
                payload: Payload::new(*event).unwrap(),
                mode: Mode::Message,
                urgent: true,
                policy: Policy::KeepAll,
                metadata: Metadata::new(),
                expires_at_ms: None,
                ttl_ms: None,
                delivery_scope_key: Some("life".into()),
            };
            storage
                .publish_v1(ACTIVE_TOKEN, &params, &current_unix_millis)
                .unwrap();
        }
        storage
    }

    /// The hand-offs of one [`dispatch_message`] call, as `(event, scope)`.
    type Sent = Vec<(String, Option<String>)>;

    /// Runs one [`dispatch_message`] over the product decisions of a source
    /// account that owns `storage` and a target worker that attests `bindings`
    /// in turn (the last one repeats) and answers every send with `outcome`
    /// after `delay`. `before_mark` runs in the source between reservation and
    /// invocation. The coordinator must survive.
    fn dispatch_active(
        storage: bridge_core::Storage,
        bindings: Vec<BindingFacts>,
        outcome: &WireOutcome,
        delay: Duration,
        before_mark: impl Fn(&mut bridge_core::Storage) + Send + 'static,
    ) -> (bridge_core::Storage, Sent) {
        let (incoming_tx, incoming_rx) = mpsc::sync_channel(64);
        let (source_link, mut source) = HookWorker::new(1000, incoming_tx.clone());
        let (target_link, target) = HookWorker::new(2000, incoming_tx);
        let shared = coordinator(BTreeMap::from([(1000, source_link), (2000, target_link)]));
        {
            let mut state = shared.state.lock().unwrap();
            state.busy.insert(binding().address, false);
            state.native_busy.insert(2000);
        }
        source.storage = storage;
        let source_thread = std::thread::spawn(move || {
            while let Ok(Incoming::Request {
                request_id,
                request,
                ..
            }) = source.incoming.recv()
            {
                let storage = &mut source.storage;
                let response = match request {
                    Request::ReserveMessage {
                        binding,
                        now_ms,
                        lease_ms,
                        handoff_ms,
                    } => crate::system_worker::reserve_message(
                        storage,
                        &binding,
                        now_ms,
                        &DispatchTiming {
                            lease_ms,
                            handoff_ms,
                        },
                    ),
                    Request::MarkInvoking {
                        fence,
                        binding,
                        now_ms,
                    } => {
                        before_mark(storage);
                        crate::system_worker::mark_invoking(storage, &fence, &binding, now_ms)
                    }
                    Request::ReleaseAttempt { fence } => {
                        crate::system_worker::release_attempt(storage, &fence)
                    }
                    Request::RecordOutcome {
                        fence,
                        outcome,
                        now_ms,
                    } => {
                        storage
                            .record_outcome(&fence, outcome.into(), now_ms)
                            .unwrap();
                        Response::Ok {}
                    }
                    _ => panic!("unexpected source operation"),
                };
                source.link.respond(request_id, response).unwrap();
            }
            source.storage
        });
        let reply = outcome.clone();
        let target_thread = std::thread::spawn(move || {
            let mut bindings = bindings.into_iter().peekable();
            let mut sent = Sent::new();
            while let Ok(Incoming::Request {
                request_id,
                request,
                ..
            }) = target.incoming.recv()
            {
                let response = match request {
                    Request::AttestMessage { .. } => {
                        let binding = bindings.next().unwrap();
                        if bindings.peek().is_none() {
                            bindings = vec![binding.clone()].into_iter().peekable();
                        }
                        Response::Binding { binding }
                    }
                    Request::SendMessage {
                        attempt,
                        delivery_scope,
                        ..
                    } => {
                        assert!(attempt.active_input());
                        sent.push((attempt.members[0].event_id.clone(), delivery_scope));
                        std::thread::sleep(delay);
                        Response::Outcome {
                            outcome: reply.clone(),
                        }
                    }
                    _ => panic!("unexpected target operation"),
                };
                target.link.respond(request_id, response).unwrap();
            }
            sent
        });
        let dispatcher = {
            let shared = Arc::clone(&shared);
            std::thread::spawn(move || dispatch_all(shared, incoming_rx))
        };
        dispatch_message(&shared, 1000, 2000, binding().address);
        let deadline = Instant::now() + Duration::from_secs(3);
        while !shared.state.lock().unwrap().tickets.is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(shared.state.lock().unwrap().tickets.is_empty());
        assert!(!shared.fatal.load(Ordering::SeqCst));
        shared.stopping.store(true, Ordering::SeqCst);
        shared.fatal.store(true, Ordering::SeqCst);
        for link in shared.links.values() {
            link.close();
        }
        dispatcher.join().unwrap();
        (source_thread.join().unwrap(), target_thread.join().unwrap())
    }

    /// The receipt of a Claude owner that wrote the input to its harness.
    fn written() -> WireOutcome {
        WireOutcome::HookSubmitted {
            evidence: "stdin frame written".into(),
        }
    }

    /// Whatever changes between reservation and invocation releases the attempt
    /// before any hand-off, without failing the service: the turn ended, the
    /// owner withdrew the feature, the endpoint or its proof was renewed. The
    /// next look at the running recipient hands the message over once, named
    /// with its delivery scope. A scope retired meanwhile is never handed over.
    #[test]
    fn an_active_message_is_fenced_until_its_invocation() {
        let running = running_binding();
        let mut ended = running.clone();
        ended.lifecycle = Lifecycle::Inactive;
        let mut withdrawn = running.clone();
        withdrawn.active_input = false;
        let mut renewed = running.clone();
        renewed.endpoint_epoch = 2;
        let mut reproved = running.clone();
        reproved.proof_ref = "other-proof".into();
        for (case, changed) in [
            ("ended turn", ended),
            ("withdrawn feature", withdrawn),
            ("renewed endpoint", renewed.clone()),
            ("changed proof", reproved),
        ] {
            let (storage, sent) = dispatch_active(
                urgent_source(&["steer"]),
                vec![running.clone(), changed],
                &written(),
                Duration::ZERO,
                |_| {},
            );
            assert_eq!(sent, [], "{case}");
            assert_ne!(
                storage.attempt(1).unwrap().unwrap().state,
                AttemptState::Invoking,
                "{case}"
            );
            let (storage, sent) = dispatch_active(
                storage,
                vec![renewed.clone()],
                &written(),
                Duration::ZERO,
                |_| {},
            );
            assert_eq!(
                sent,
                [("steer".to_owned(), Some("life".to_owned()))],
                "{case}"
            );
            let (_, sent) = dispatch_active(
                storage,
                vec![renewed.clone()],
                &written(),
                Duration::ZERO,
                |_| {},
            );
            assert_eq!(sent, [], "{case}");
        }

        let mut storage = urgent_source(&["steer"]);
        for _ in 0..2 {
            let (after, sent) = dispatch_active(
                storage,
                vec![running.clone()],
                &written(),
                Duration::ZERO,
                |storage| {
                    storage
                        .retire_delivery_scope(
                            ACTIVE_TOKEN,
                            "retire",
                            &bridge_protocol::RetireDeliveryScopeParams {
                                scope_key: "life".into(),
                                action: bridge_protocol::RetirementAction::RetireUnhanded,
                            },
                            &current_unix_millis,
                        )
                        .unwrap();
                },
            );
            storage = after;
            assert_eq!(sent, []);
        }
    }

    /// Several urgent messages enter one turn back to back while each hand-off
    /// is proven, by `written` as by `accepted`. An unproven one ends the pass
    /// and is not repeated; a slow recipient yields after its first message.
    #[test]
    fn urgent_messages_follow_only_a_proven_and_quick_hand_off() {
        let events = ["first", "second", "third"];
        let accepted = WireOutcome::NativeAccepted {
            evidence: "accepted".into(),
        };
        let unknown = WireOutcome::OutcomeUnknown {
            reason: "receipt lost".into(),
        };
        for (case, outcome, delay, expected) in [
            ("written", written(), Duration::ZERO, &events[..]),
            ("accepted", accepted, Duration::ZERO, &events[..]),
            ("unknown", unknown, Duration::ZERO, &events[..1]),
            ("slow", written(), SLOW_RECIPIENT, &events[..1]),
        ] {
            let names = |sent: Sent| -> Vec<String> { sent.into_iter().map(|one| one.0).collect() };
            let source = urgent_source(&events);
            let bindings = || vec![running_binding()];
            let (storage, sent) = dispatch_active(source, bindings(), &outcome, delay, |_| {});
            assert_eq!(names(sent), expected, "{case}");
            let (_, sent) =
                dispatch_active(storage, bindings(), &written(), Duration::ZERO, |_| {});
            assert_eq!(names(sent), events[expected.len()..], "{case}");
        }
    }

    /// A refused urgent message is backed off by the source store on the owner
    /// route alone: the coordinator asks again only when the delay has elapsed,
    /// other messages are not held behind it, and the next PostToolUse or idle
    /// delivery takes it at once.
    #[test]
    fn a_refused_urgent_message_backs_off_on_the_owner_route_only() {
        let running = running_binding();
        let mut ended = running.clone();
        ended.lifecycle = Lifecycle::Inactive;
        let timing = DispatchTiming::default();
        let refused = WireOutcome::DeferredKnownUnsent {
            evidence: "not_idle".into(),
        };
        let owner_is_asked = |storage: &mut bridge_core::Storage, now_ms: u64| {
            match crate::system_worker::reserve_message(storage, &running, now_ms, &timing) {
                Response::Attempt { attempt, .. } => attempt.is_some(),
                Response::Held { .. } => false,
                _ => panic!("reservation failed"),
            }
        };
        let dispatch = |storage| {
            dispatch_active(
                storage,
                vec![running.clone()],
                &refused,
                Duration::ZERO,
                |_| {},
            )
        };
        let names = |sent: Sent| -> Vec<String> { sent.into_iter().map(|one| one.0).collect() };

        for boundary in [true, false] {
            let before = current_unix_millis();
            let (storage, sent) = dispatch(urgent_source(&["first", "second"]));
            assert_eq!(names(sent), ["first"]);
            // The refused message does not hold the next one back.
            let (mut storage, sent) = dispatch(storage);
            assert_eq!(names(sent), ["second"]);
            assert!(!owner_is_asked(&mut storage, before + 999));
            let now_ms = current_unix_millis();
            let taken = if boundary {
                inject_frames(crate::system_worker::drain_inject(
                    &mut storage,
                    &running,
                    now_ms,
                    &timing,
                    true,
                    0,
                ))
                .iter()
                .flat_map(|record| record.members.iter())
                .map(|member| member.event_id.clone())
                .collect()
            } else {
                match crate::system_worker::reserve_message(&mut storage, &ended, now_ms, &timing) {
                    Response::Attempt {
                        attempt: Some(record),
                        ..
                    } => vec![record.members[0].event_id.clone()],
                    _ => Vec::new(),
                }
            };
            assert_eq!(
                taken.first().map(String::as_str),
                Some("first"),
                "{boundary}"
            );
        }

        // The delay grows with each refusal: here from 1 s to 2 s.
        let (storage, _) = dispatch(urgent_source(&["only"]));
        std::thread::sleep(Duration::from_millis(1_100));
        let before = current_unix_millis();
        let (mut storage, sent) = dispatch(storage);
        assert_eq!(names(sent), ["only"]);
        let after = current_unix_millis();
        assert!(!owner_is_asked(&mut storage, before + 1_999));
        assert!(owner_is_asked(&mut storage, after + 2_000));
    }

    /// An owner that proves it sent nothing, without marking the refusal as
    /// temporary (unavailable, out of budget, socket down), never uses up the
    /// urgent message: PostToolUse still takes it after more such refusals than
    /// the automatic attempt budget holds.
    #[test]
    fn an_unsent_active_input_never_exhausts_the_urgent_message() {
        let running = running_binding();
        let timing = DispatchTiming::default();
        let unsent = WireOutcome::KnownUnsent {
            evidence: "native owner route did not send: owner socket unavailable".into(),
        };
        let (mut storage, sent) = dispatch_active(
            urgent_source(&["only"]),
            vec![running.clone()],
            &unsent,
            Duration::ZERO,
            |_| {},
        );
        assert_eq!(sent.len(), 1);
        let mut now_ms = current_unix_millis();
        for round in 0..8 {
            now_ms += 61_000;
            let Response::Attempt {
                attempt: Some(record),
                ..
            } = crate::system_worker::reserve_message(&mut storage, &running, now_ms, &timing)
            else {
                panic!("round {round}: the owner is not asked again");
            };
            let Response::Attempt {
                attempt: Some(invoking),
                ..
            } = crate::system_worker::mark_invoking(&mut storage, &record.fence, &running, now_ms)
            else {
                panic!("round {round}: invocation refused");
            };
            storage
                .record_outcome(&invoking.fence, unsent.clone().into(), now_ms)
                .unwrap();
        }
        let records = inject_frames(crate::system_worker::drain_inject(
            &mut storage,
            &running,
            now_ms,
            &timing,
            true,
            0,
        ));
        assert_eq!(frame_events(&records), [["only"]]);
    }

    /// A binding update fences admission until an already-issued hook finishes.
    #[test]
    fn binding_update_waits_for_issued_hook() {
        let shared = coordinator(BTreeMap::new());
        let binding = binding();
        let record = attempt(&binding, AttemptState::Invoking);
        shared
            .state
            .lock()
            .unwrap()
            .busy
            .insert(binding.address.clone(), false);
        let ticket = shared.ticket(1000, 2000, &record, false, true).unwrap();
        let (done_tx, done_rx) = mpsc::channel();
        let task_shared = Arc::clone(&shared);
        let task_binding = binding.clone();
        let task = std::thread::spawn(move || {
            done_tx
                .send(apply_binding(&task_shared, 2000, task_binding))
                .unwrap();
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        while !shared
            .state
            .lock()
            .unwrap()
            .frozen
            .contains(&binding.address)
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(
            shared
                .state
                .lock()
                .unwrap()
                .frozen
                .contains(&binding.address)
        );
        assert!(done_rx.try_recv().is_err());
        assert!(shared.ticket(1000, 2000, &record, false, true).is_none());
        {
            let mut state = shared.state.lock().unwrap();
            state.tickets.remove(&ticket);
            state.busy.remove(&binding.address);
            shared.changed.notify_all();
        }
        // No account is connected here, so only the barrier itself is judged.
        let _ = done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        task.join().unwrap();
        assert!(
            !shared
                .state
                .lock()
                .unwrap()
                .frozen
                .contains(&binding.address)
        );
    }

    /// The status is `ready` only while every account serves; a later loss shows
    /// as `degraded` with the one account that is being restarted.
    #[test]
    fn status_is_ready_only_while_every_account_serves() {
        let stopping = Arc::new(AtomicBool::new(false));
        let shared = Coordinator::new(BTreeMap::new(), &[1000, 2000], stopping);
        let account = |uid| AccountStatus {
            uid,
            worker_pid: 0,
            relay_pid: 0,
            state: "starting",
            version: "test",
        };
        let status = Mutex::new(ServiceStatus {
            version: 1,
            service_pid: 1,
            invocation_id: String::new(),
            updated_unix_ms: 0,
            state: "starting",
            accounts: [("a", 1000), ("b", 2000)]
                .map(|(name, uid)| (name.to_owned(), account(uid)))
                .into(),
        });
        let states = || {
            refresh_status(&shared, &status);
            let status = status.lock().unwrap();
            let [a, b] = ["a", "b"].map(|name| status.accounts[name].state);
            [status.state, a, b]
        };
        assert_eq!(states(), ["starting"; 3]);
        shared.serve(1000, 11).unwrap();
        shared.retire(1000);
        assert_eq!(states(), ["starting"; 3]);
        shared.serve(1000, 11).unwrap();
        assert_eq!(states(), ["starting", "ready", "starting"]);
        shared
            .state
            .lock()
            .unwrap()
            .workers
            .get_mut(&2000)
            .unwrap()
            .pid = 77;
        shared.serve(2000, 12).unwrap();
        assert_eq!(states(), ["ready"; 3]);
        assert_eq!(status.lock().unwrap().accounts["b"].worker_pid, 77);
        shared.retire(2000);
        assert_eq!(states(), ["degraded", "ready", "restarting"]);
        assert_eq!(status.lock().unwrap().accounts["b"].worker_pid, 0);
        shared.serve(2000, 13).unwrap();
        assert_eq!(states(), ["ready"; 3]);
        assert!(!refresh_status(&shared, &status));
        shared.stopping.store(true, Ordering::SeqCst);
        assert!(shared.serve(2000, 14).is_err());
    }

    /// Every account may take a one-second commit for a binding: their time does
    /// not add up against one shared deadline.
    #[test]
    fn a_binding_allows_every_account_its_own_slow_commit() {
        let (tx, _rx) = mpsc::sync_channel(8);
        let mut links = BTreeMap::new();
        let mut workers = Vec::new();
        for uid in [1000, 1001, 1002, 1003, 2000] {
            let (link, worker) = HookWorker::new(uid, tx.clone());
            links.insert(uid, link);
            workers.push((worker.link, worker.incoming));
        }
        let shared = coordinator(links);
        std::thread::scope(|scope| {
            for (link, incoming) in &mut workers {
                scope.spawn(move || {
                    for _ in 0..3 {
                        let input = incoming.recv_timeout(Duration::from_secs(15));
                        let Ok(Incoming::Request {
                            request_id,
                            request,
                            ..
                        }) = input
                        else {
                            return;
                        };
                        if matches!(request, Request::ApplyBinding { .. }) {
                            std::thread::sleep(Duration::from_secs(1));
                        }
                        let _ = link.respond(request_id, Response::Ok {});
                    }
                });
            }
            assert!(apply_binding(&shared, 2000, binding()).is_ok());
        });
        assert!(!shared.fatal.load(Ordering::SeqCst));
        assert!(workers.iter().all(|(link, _)| !link.is_closed()));
    }

    /// A binding overtaken by a newer one of its session changes no store and
    /// costs no account its worker.
    #[test]
    fn an_overtaken_binding_reaches_no_store() {
        let (tx, _rx) = mpsc::sync_channel(8);
        let (link, mut worker) = HookWorker::new(2000, tx.clone());
        let (other_link, mut other) = HookWorker::new(1000, tx);
        let shared = coordinator(BTreeMap::from([(1000, other_link), (2000, link)]));
        let older = binding();
        let mut newer = binding();
        newer.endpoint_epoch += 1;
        renew_hook_binding(&shared, newer, [&mut other, &mut worker]);
        assert!(apply_binding(&shared, 2000, older).is_ok());
        assert!(worker.incoming.try_recv().is_err());
        assert!(other.incoming.try_recv().is_err());
        let state = shared.state.lock().unwrap();
        assert!(state.frozen.is_empty());
        assert!(state.workers.values().all(|worker| worker.owed.is_empty()));
    }

    /// A multi-frame flush keeps the recipient busy until every original fence settles.
    #[test]
    fn multi_frame_hook_keeps_permit_until_all_tickets_settle() {
        let (incoming_tx, _incoming_rx) = mpsc::sync_channel(8);
        let (coordinator_socket, worker_socket) = UnixStream::pair().unwrap();
        let link = Link::new(coordinator_socket, 7, 1000, incoming_tx).unwrap();
        let (worker_tx, worker_rx) = mpsc::sync_channel(8);
        let worker = Link::new(worker_socket, 7, 0, worker_tx).unwrap();
        let shared = coordinator(BTreeMap::from([(1000, link)]));
        let binding = binding();
        let first = attempt(&binding, AttemptState::Invoking);
        let mut second = first.clone();
        second.fence.attempt_seq = 2;
        shared
            .state
            .lock()
            .unwrap()
            .busy
            .insert(binding.address.clone(), false);
        let frames = shared
            .hook_tickets(1000, 2000, &binding.address, vec![*first, *second])
            .unwrap();
        let worker_thread = std::thread::spawn(move || {
            for seq in 1..=2 {
                let Incoming::Request {
                    request_id,
                    request,
                    ..
                } = worker_rx.recv_timeout(Duration::from_secs(2)).unwrap()
                else {
                    panic!("expected a hook outcome");
                };
                let Request::RecordOutcome {
                    fence,
                    outcome: WireOutcome::HookSubmitted { .. },
                    ..
                } = request
                else {
                    panic!("expected original attempt confirmation");
                };
                assert_eq!(fence.attempt_seq, seq);
                worker.respond(request_id, Response::Ok {}).unwrap();
            }
        });
        for (i, frame) in frames.into_iter().enumerate() {
            shared
                .state
                .lock()
                .unwrap()
                .tickets
                .get_mut(&frame.ticket)
                .unwrap()
                .updates
                .push_back(TicketUpdate::Outcome(WireOutcome::HookSubmitted {
                    evidence: "fixture flush".into(),
                }));
            process_ticket(&shared, frame.ticket);
            assert_eq!(shared.current(&binding.address), i == 0);
        }
        worker_thread.join().unwrap();
    }

    /// An overdue hook costs only its own worker, and its recipient stays
    /// reserved until that worker is retired.
    #[test]
    fn expired_hook_loses_its_worker_before_releasing_the_permit() {
        let (tx, _rx) = mpsc::sync_channel(8);
        let (source, _source) = HookWorker::new(1000, tx.clone());
        let (target, _target) = HookWorker::new(2000, tx);
        let shared = coordinator(BTreeMap::from([(1000, source), (2000, target)]));
        let binding = binding();
        let mut record = attempt(&binding, AttemptState::Invoking);
        record.deadline_ms = 1;
        {
            let mut state = shared.state.lock().unwrap();
            state.busy.insert(binding.address.clone(), false);
        }
        let ticket = shared.ticket(1000, 2000, &record, false, true).unwrap();
        let scheduler = {
            let shared = Arc::clone(&shared);
            std::thread::spawn(move || schedule(&shared))
        };
        let lost = shared.links[&2000].get().unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !lost.is_closed() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(lost.is_closed());
        assert!(!shared.links[&1000].get().unwrap().is_closed());
        assert!(!shared.fatal.load(Ordering::SeqCst));
        {
            let state = shared.state.lock().unwrap();
            assert!(state.busy.contains_key(&binding.address));
            assert!(state.tickets.contains_key(&ticket));
        }
        shared.stopping.store(true, Ordering::SeqCst);
        scheduler.join().unwrap();
        shared.retire(2000);
        let state = shared.state.lock().unwrap();
        assert!(!state.busy.contains_key(&binding.address));
        assert!(!state.tickets.contains_key(&ticket));
    }

    /// Frames that a source reserved after the hook's time ran out go back to
    /// it as known unsent; the source keeps its connection.
    #[test]
    fn late_drained_frames_return_to_their_source() {
        let (tx, _rx) = mpsc::sync_channel(8);
        let (link, source) = HookWorker::new(1000, tx);
        let shared = coordinator(BTreeMap::from([(1000, link)]));
        let mut target = binding();
        target.lifecycle = Lifecycle::Active;
        target.capabilities.inject = true;
        std::thread::scope(|scope| {
            let drain = scope.spawn(|| drain_hook(&shared, 2000, target.clone(), true, 0));
            let (id, request) = source.request();
            assert!(matches!(request, Request::DrainInject { .. }));
            assert!(matches!(
                drain.join().unwrap().unwrap(),
                Response::HookFrames { frames, .. } if frames.is_empty()
            ));
            let mut record = attempt(&target, AttemptState::Invoking);
            record.effective_mode = EffectiveMode::Inject;
            let fence = record.fence.clone();
            let records = vec![*record];
            let reply = Response::InjectFrames { records };
            source.link.respond(id, reply).unwrap();
            let (id, request) = source.request();
            assert!(matches!(
                request,
                Request::RecordOutcome { fence: settled, outcome: WireOutcome::DeferredKnownUnsent { .. }, .. }
                    if settled == fence
            ));
            source.link.respond(id, Response::Ok {}).unwrap();
        });
        assert!(!shared.links[&1000].get().unwrap().is_closed());
        let state = shared.state.lock().unwrap();
        assert!(state.tickets.is_empty() && state.busy.is_empty());
    }

    /// Connects synthetic workers, each with its own product dispatcher, which
    /// ends with the worker's connection.
    fn dispatched<const N: usize>(uids: [u32; N]) -> (Arc<Coordinator>, [HookWorker; N]) {
        let mut links = BTreeMap::new();
        let mut queues = Vec::new();
        let workers = uids.map(|uid| {
            let (tx, rx) = mpsc::sync_channel(64);
            let (link, worker) = HookWorker::new(uid, tx);
            links.insert(uid, link.clone());
            queues.push((uid, link, rx));
            worker
        });
        let shared = coordinator(links);
        for (uid, link, rx) in queues {
            let shared = Arc::clone(&shared);
            std::thread::spawn(move || dispatch_incoming(&shared, uid, &link, &rx));
        }
        (shared, workers)
    }

    /// Waits up to five seconds for a condition on the coordinator state.
    fn settles(shared: &Coordinator, condition: impl Fn(&CoordinatorState) -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if condition(&shared.state.lock().unwrap()) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        false
    }

    /// A context hook's own request for frames.
    fn hook_drain() -> Request {
        let mut target = binding();
        target.lifecycle = Lifecycle::Active;
        target.capabilities.inject = true;
        Request::HookDrain {
            binding: target,
            tool_boundary: true,
            reserved_wire_bytes: 0,
        }
    }

    /// Asserts that `source` gets exactly this attempt back as known unsent.
    fn returned_unsent(source: &HookWorker, expected: &AttemptFence) {
        let (id, request) = source.request();
        assert!(matches!(
            request,
            Request::RecordOutcome { fence, outcome: WireOutcome::DeferredKnownUnsent { .. }, .. }
                if fence == *expected
        ));
        source.link.respond(id, Response::Ok {}).unwrap();
    }

    /// Many sessions of one account start at once while other accounts hold jobs
    /// too: their bindings wait in turn, a hook is answered, nobody is lost.
    #[test]
    fn a_burst_of_bindings_costs_no_account_its_worker() {
        let (shared, [worker]) = dispatched([2000]);
        shared.jobs.fetch_add(4, Ordering::SeqCst);
        let address = binding().address;
        shared.state.lock().unwrap().frozen.insert(address.clone());
        let HookWorker { link, incoming, .. } = worker;
        std::thread::scope(|scope| {
            let calls: Vec<_> = (0..63)
                .map(|_| {
                    let request = Request::ApplyBinding {
                        binding: binding(),
                        now_ms: 1,
                    };
                    scope.spawn(|| link.call(request, Duration::from_secs(30)))
                })
                .collect();
            std::thread::sleep(Duration::from_millis(500));
            let asked = Instant::now();
            let reply = link.call(hook_drain(), Duration::from_secs(5));
            assert!(
                matches!(reply, Ok(Response::HookFrames { frames, .. }) if frames.is_empty()),
                "the hook was not answered"
            );
            assert!(asked.elapsed() < Duration::from_secs(1));
            assert!(shared.jobs.load(Ordering::SeqCst) <= 4 + 12);
            let responder = link.clone();
            std::thread::spawn(move || {
                while let Ok(Incoming::Request { request_id, .. }) = incoming.recv() {
                    let _ = responder.respond(request_id, Response::Ok {});
                }
            });
            shared.state.lock().unwrap().frozen.remove(&address);
            shared.changed.notify_all();
            for call in calls {
                assert!(matches!(call.join().unwrap(), Ok(Response::Ok {})));
            }
        });
        assert!(!link.is_closed() && !shared.fatal.load(Ordering::SeqCst));
    }

    /// While other accounts hold every job, a hook gets an empty answer, and a
    /// report or a binding waits until a job is free.
    #[test]
    fn a_full_coordinator_loses_no_innocent_account() {
        let (shared, [source, target]) = dispatched([1000, 2000]);
        let binding = binding();
        let record = attempt(&binding, AttemptState::Invoking);
        let busy = |state: &mut CoordinatorState| state.busy.insert(record_address(), false);
        busy(&mut shared.state.lock().unwrap());
        let ticket = shared.ticket(1000, 2000, &record, false, true).unwrap();
        shared.jobs.fetch_add(MAX_JOBS, Ordering::SeqCst);
        let reply = target.link.call(hook_drain(), Duration::from_secs(5));
        assert!(
            matches!(reply, Ok(Response::HookFrames { frames, .. }) if frames.is_empty()),
            "the hook was not answered"
        );
        let finished = Event::HookFinished {
            source_uid: 1000,
            ticket,
            fence: record.fence.clone(),
            outcome: WireOutcome::HookSubmitted {
                evidence: "fixture flush".into(),
            },
        };
        target.link.event(finished).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        assert!(!target.link.is_closed());
        assert!(source.incoming.try_recv().is_err());
        shared.jobs.fetch_sub(MAX_JOBS, Ordering::SeqCst);
        let (id, request) = source.request();
        assert!(matches!(
            request,
            Request::RecordOutcome {
                outcome: WireOutcome::HookSubmitted { .. },
                ..
            }
        ));
        source.link.respond(id, Response::Ok {}).unwrap();
        assert!(settles(&shared, |state| state.tickets.is_empty()));
    }

    /// The one recipient address of these tests.
    fn record_address() -> NativeAddress {
        binding().address
    }

    /// An epoch far ahead of the clock costs its own account the worker and
    /// reaches neither the common epoch nor another store.
    #[test]
    fn a_far_future_binding_stays_with_its_account() {
        let (tx, _rx) = mpsc::sync_channel(8);
        let (other_link, other) = HookWorker::new(1000, tx.clone());
        let (link, worker) = HookWorker::new(2000, tx);
        let shared = coordinator(BTreeMap::from([(1000, other_link), (2000, link)]));
        let mut future = binding();
        future.endpoint_epoch = current_unix_millis() + 2 * 24 * 60 * 60 * 1000;
        // An accepted binding would ask the other store and end with its worker.
        other.link.close();
        assert!(apply_binding(&shared, 2000, future).is_err());
        assert_eq!(shared.epoch.load(Ordering::SeqCst), 0);
        let state = shared.state.lock().unwrap();
        assert!(state.newest.is_empty());
        assert!(state.workers.values().all(|worker| worker.owed.is_empty()));
        // The loss itself is announced, but nothing was asked.
        let asked = worker.incoming.try_recv();
        assert!(!matches!(asked, Ok(Incoming::Request { .. })));
        assert!(shared.links[&2000].get().unwrap().is_closed());
        let mut near = binding();
        near.endpoint_epoch = current_unix_millis() + 60 * 60 * 1000;
        assert!(shared.valid_binding(2000, &near));
    }

    /// Frames reserved for a hook whose worker died before any byte of the reply
    /// go back to their source.
    #[test]
    fn frames_for_a_dead_hook_worker_return_to_their_source() {
        let (shared, [source, target]) = dispatched([1000, 2000]);
        let hook = std::thread::spawn({
            let link = target.link.clone();
            move || link.call(hook_drain(), Duration::from_secs(5))
        });
        let (id, request) = source.request();
        let Request::DrainInject { binding, .. } = request else {
            panic!("expected an inject drain");
        };
        shared.lose(2000, "test loss");
        shared.retire(2000);
        shared
            .state
            .lock()
            .unwrap()
            .busy
            .insert(binding.address.clone(), false);
        let mut record = attempt(&binding, AttemptState::Invoking);
        record.effective_mode = EffectiveMode::Inject;
        let fence = record.fence.clone();
        let records = vec![*record];
        let reply = Response::InjectFrames { records };
        source.link.respond(id, reply).unwrap();
        returned_unsent(&source, &fence);
        assert!(settles(&shared, |state| {
            state.tickets.is_empty() && state.busy.is_empty()
        }));
        assert!(hook.join().unwrap().is_err());
    }

    /// Routes one message whose target is lost either before or after it took
    /// the hand-off; returns the source and the attempt's fence.
    fn lose_target_of_message(taken: bool) -> (HookWorker, AttemptFence) {
        let (shared, [source, target]) = dispatched([1000, 2000]);
        let binding = binding();
        let address = binding.address.clone();
        shared
            .state
            .lock()
            .unwrap()
            .busy
            .insert(address.clone(), false);
        let task = std::thread::spawn({
            let shared = Arc::clone(&shared);
            move || dispatch_message(&shared, 1000, 2000, address)
        });
        let attest = || {
            let (id, request) = target.request();
            assert!(matches!(request, Request::AttestMessage { .. }));
            let binding = binding.clone();
            target
                .link
                .respond(id, Response::Binding { binding })
                .unwrap();
        };
        let grant = |state| {
            let (id, _) = source.request();
            if state == AttemptState::Invoking && !taken {
                shared.lose(2000, "test loss");
            }
            let reply = Response::Attempt {
                attempt: Some(attempt(&binding, state)),
                delivery_scope: None,
            };
            source.link.respond(id, reply).unwrap();
        };
        attest();
        grant(AttemptState::Reserved);
        attest();
        grant(AttemptState::Invoking);
        let fence = attempt(&binding, AttemptState::Invoking).fence.clone();
        if taken {
            let (_, request) = target.request();
            assert!(matches!(request, Request::SendMessage { .. }));
            shared.lose(2000, "test loss");
        } else {
            returned_unsent(&source, &fence);
        }
        task.join().unwrap();
        shared.retire(2000);
        assert!(shared.state.lock().unwrap().tickets.is_empty());
        (source, fence)
    }

    /// A message whose target was lost before any byte left stays queued.
    #[test]
    fn a_message_that_never_left_returns_to_its_source() {
        lose_target_of_message(false);
    }

    /// A message that the target may have seen stays uncertain.
    #[test]
    fn a_message_that_may_have_left_is_never_deferred() {
        let (source, _) = lose_target_of_message(true);
        let more = source.incoming.recv_timeout(Duration::from_millis(300));
        assert!(more.is_err());
    }

    /// What a worker reported before its loss is still recorded, in order.
    #[test]
    fn a_retired_worker_keeps_its_queued_reports() {
        let (shared, [source, _target]) = dispatched([1000, 2000]);
        let binding = binding();
        let record = attempt(&binding, AttemptState::Invoking);
        shared
            .state
            .lock()
            .unwrap()
            .busy
            .insert(binding.address.clone(), false);
        let ticket = shared.ticket(1000, 2000, &record, false, true).unwrap();
        let report = |update| {
            observe_ticket(&shared, 2000, 1000, ticket, record.fence.clone(), update);
        };
        report(TicketUpdate::Evidence {
            publisher: "source".into(),
            event_id: "event".into(),
            tier: EvidenceTier::HookEmitted,
            detail: "fixture".into(),
        });
        let (id, request) = source.request();
        assert!(matches!(request, Request::RecordEvidence { .. }));
        report(TicketUpdate::Outcome(WireOutcome::HookSubmitted {
            evidence: "fixture flush".into(),
        }));
        shared.retire(2000);
        source.link.respond(id, Response::Ok {}).unwrap();
        let (id, request) = source.request();
        assert!(matches!(
            request,
            Request::RecordOutcome {
                outcome: WireOutcome::HookSubmitted { .. },
                ..
            }
        ));
        source.link.respond(id, Response::Ok {}).unwrap();
        assert!(settles(&shared, |state| {
            state.tickets.is_empty() && state.busy.is_empty()
        }));
    }

    /// A callback closed out of order loses the worker, not the recipient.
    #[test]
    fn a_callback_closed_out_of_order_frees_its_recipient() {
        let (shared, [_source, _target]) = dispatched([1000, 2000]);
        let binding = binding();
        let record = attempt(&binding, AttemptState::Invoking);
        shared
            .state
            .lock()
            .unwrap()
            .busy
            .insert(binding.address.clone(), false);
        let ticket = shared.ticket(1000, 2000, &record, false, true).unwrap();
        let fence = record.fence.clone();
        observe_ticket(&shared, 2000, 1000, ticket, fence, TicketUpdate::Closed);
        assert!(settles(&shared, |state| {
            state.tickets.values().all(|entry| !entry.processing)
        }));
        assert!(
            shared.links[&2000]
                .get()
                .is_none_or(|link| link.is_closed())
        );
        shared.retire(2000);
        let state = shared.state.lock().unwrap();
        assert!(state.tickets.is_empty() && state.busy.is_empty());
    }

    /// An ordinary call never reaches a worker that is still in preparation.
    #[test]
    fn a_worker_in_preparation_gets_no_ordinary_call() {
        let (shared, [_old]) = dispatched([1000]);
        shared.retire(1000);
        let (tx, _rx) = mpsc::sync_channel(8);
        let (link, next) = HookWorker::new(1000, tx);
        shared.install(1000, link.clone(), 1).unwrap();
        let request = Request::Maintenance { now_ms: 1 };
        let reply = shared.call(1000, request, Duration::from_millis(100));
        assert!(reply.is_err());
        assert!(!link.is_closed());
        assert!(next.incoming.try_recv().is_err());
    }

    /// A store that knows a newer endpoint refuses a binding and keeps its worker.
    #[test]
    fn a_refused_binding_is_settled() {
        let (shared, [other, own]) = dispatched([1000, 2000]);
        std::thread::scope(|scope| {
            let apply = scope.spawn(|| apply_binding(&shared, 2000, binding()));
            for _ in 0..3 {
                for (worker, refuses) in [(&other, true), (&own, false)] {
                    let (id, request) = worker.request();
                    let refused = refuses && matches!(request, Request::ApplyBinding { .. });
                    let reply = if refused {
                        Response::Failed {}
                    } else {
                        Response::Ok {}
                    };
                    worker.link.respond(id, reply).unwrap();
                }
            }
            assert!(apply.join().unwrap().is_ok());
        });
        assert!(!other.link.is_closed() && !own.link.is_closed());
        let state = shared.state.lock().unwrap();
        assert!(state.workers.values().all(|worker| worker.owed.is_empty()));
    }
}
