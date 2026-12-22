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
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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

/// Bound ordinary calls independently from native hand-off and startup.
const RPC_TIMEOUT: Duration = Duration::from_secs(5);
/// The caller's hook deadline is three seconds; leave time for the response.
const HOOK_TIMEOUT: Duration = Duration::from_millis(2400);
/// A native hand-off can wait for its own receipt deadline.
const SEND_TIMEOUT: Duration = Duration::from_secs(65);
/// All coordinator request handlers and background jobs share this bound.
const MAX_JOBS: usize = 64;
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

/// Source ownership and the entire immutable fence of a possible hand-off.
struct Ticket {
    source: u32,
    target: u32,
    fence: AttemptFence,
    initial: bool,
    processing: bool,
    callback_open: bool,
    updates: VecDeque<TicketUpdate>,
    hook: Option<(NativeAddress, u64)>,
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
}

impl CoordinatorState {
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
    links: BTreeMap<u32, Link>,
    state: Mutex<CoordinatorState>,
    changed: Condvar,
    /// Scheduler thread, whose park token coalesces wakeups.
    scheduler: OnceLock<std::thread::Thread>,
    fatal: AtomicBool,
    active: AtomicBool,
    starting: AtomicBool,
    stopping: Arc<AtomicBool>,
    jobs: AtomicUsize,
}

impl Coordinator {
    /// Fresh state for one generation that has not started its workers yet.
    fn new(
        scopes: BTreeMap<Scope, u32>,
        links: BTreeMap<u32, Link>,
        stopping: Arc<AtomicBool>,
    ) -> Self {
        Self {
            scopes,
            links,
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
            }),
            changed: Condvar::new(),
            scheduler: OnceLock::new(),
            fatal: AtomicBool::new(false),
            active: AtomicBool::new(false),
            starting: AtomicBool::new(true),
            stopping,
            jobs: AtomicUsize::new(0),
        }
    }

    /// Closes admission after an IPC, protocol or coordinator failure.
    fn fail(&self) {
        self.fatal.store(true, Ordering::SeqCst);
        self.active.store(false, Ordering::SeqCst);
        self.changed.notify_all();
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
        if self
            .jobs
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < MAX_JOBS).then_some(n + 1)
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

    /// Calls a fixed peer and converts transport uncertainty into service failure.
    fn call(&self, uid: u32, request: Request, timeout: Duration) -> Result<Response, ()> {
        let Some(link) = self.links.get(&uid) else {
            self.fail();
            return Err(());
        };
        match link.call(request, timeout) {
            Ok(response) => Ok(response),
            Err(_) => {
                self.fail();
                Err(())
            }
        }
    }

    /// Requires an explicit successful acknowledgement.
    fn ack(&self, uid: u32, request: Request, timeout: Duration) -> Result<(), ()> {
        match self.call(uid, request, timeout)? {
            Response::Ok {} => Ok(()),
            _ => {
                self.fail();
                Err(())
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

/// Owns the worker children and always kills and reaps them on early exit.
struct Children(Vec<Child>);

impl Children {
    /// Allows acknowledged workers a bounded interval to reap their own relays.
    fn wait(&mut self, timeout: Duration) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        loop {
            let mut alive = false;
            for child in &mut self.0 {
                alive |= child
                    .try_wait()
                    .map_err(|_| "worker state unavailable")?
                    .is_none();
            }
            if !alive {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err("worker shutdown timed out".into());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Children {
    /// Kills all remaining workers before waiting for any one of them.
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
        }
        for child in &mut self.0 {
            let _ = child.wait();
        }
    }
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
fn verify_child(account: &Account, child: &mut Child) -> Result<(), String> {
    if child
        .try_wait()
        .map_err(|_| "worker state unavailable")?
        .is_some()
    {
        return Err("worker exited during startup".into());
    }
    let status = fs::read_to_string(format!("/proc/{}/status", child.id()))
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
        || child
            .try_wait()
            .map_err(|_| "worker state unavailable")?
            .is_some()
    {
        return Err("worker credential check failed".into());
    }
    Ok(())
}

/// Runs each startup or shutdown phase concurrently without retaining state locks.
fn phase(
    shared: &Coordinator,
    request: impl Fn(u32) -> Request + Sync,
    timeout: Duration,
) -> Result<Vec<(u32, Response)>, String> {
    std::thread::scope(|scope| {
        let calls: Vec<_> = shared
            .links
            .keys()
            .map(|&uid| {
                let request = request(uid);
                scope.spawn(move || (uid, shared.call(uid, request, timeout)))
            })
            .collect();
        calls
            .into_iter()
            .map(|call| {
                let (uid, result) = call.join().map_err(|_| "worker phase panicked")?;
                result
                    .map(|response| (uid, response))
                    .map_err(|_| "worker phase failed".to_string())
            })
            .collect()
    })
}

/// Installs an update barrier, applies the verified binding everywhere and unfreezes only on full success.
fn apply_binding(shared: &Coordinator, peer: u32, binding: BindingFacts) -> Result<(), ()> {
    if !shared.valid_binding(peer, &binding) {
        shared.fail();
        return Err(());
    }
    let deadline = Instant::now() + Duration::from_secs(4);
    let target = binding.address.clone();
    {
        let mut state = shared.state.lock().map_err(|_| {
            shared.fail();
        })?;
        while state.frozen.contains(&target) {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                shared.fail();
                return Err(());
            };
            let (next, wait) = shared.changed.wait_timeout(state, left).map_err(|_| {
                shared.fail();
            })?;
            state = next;
            if wait.timed_out() || shared.fatal.load(Ordering::SeqCst) {
                shared.fail();
                return Err(());
            }
        }
        state.frozen.insert(target.clone());
        if let Some(invalidated) = state.busy.get_mut(&target) {
            *invalidated = true;
        }
        while state.tickets.values().any(|ticket| {
            ticket
                .hook
                .as_ref()
                .is_some_and(|(address, _)| *address == target)
        }) {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                shared.fail();
                return Err(());
            };
            let (next, wait) = shared.changed.wait_timeout(state, left).map_err(|_| {
                shared.fail();
            })?;
            state = next;
            if wait.timed_out() || shared.fatal.load(Ordering::SeqCst) {
                shared.fail();
                return Err(());
            }
        }
    }
    let result: Result<(), ()> = (|| {
        for &uid in shared.links.keys() {
            let left = deadline.checked_duration_since(Instant::now()).ok_or(())?;
            shared.ack(
                uid,
                Request::Freeze {
                    target: target.clone(),
                },
                left,
            )?;
        }
        for &uid in shared.links.keys() {
            let left = deadline.checked_duration_since(Instant::now()).ok_or(())?;
            shared.ack(
                uid,
                Request::ApplyBinding {
                    binding: binding.clone(),
                    now_ms: current_unix_millis(),
                },
                left,
            )?;
        }
        for &uid in shared.links.keys() {
            let left = deadline.checked_duration_since(Instant::now()).ok_or(())?;
            shared.ack(
                uid,
                Request::Unfreeze {
                    target: target.clone(),
                },
                left,
            )?;
        }
        Ok(())
    })();
    if result.is_err() {
        shared.fail();
        return Err(());
    }
    let mut state = shared.state.lock().map_err(|_| {
        shared.fail();
    })?;
    state.frozen.remove(&target);
    shared.changed.notify_all();
    Ok(())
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
            let Some(entry) = state.tickets.get_mut(&ticket) else {
                shared.fail();
                return;
            };
            let Some(update) = entry.updates.pop_front() else {
                entry.processing = false;
                return;
            };
            (entry.source, update)
        };
        if matches!(update, TicketUpdate::Closed) {
            let Ok(mut state) = shared.state.lock() else {
                shared.fail();
                return;
            };
            let Some(entry) = state.tickets.get(&ticket) else {
                shared.fail();
                return;
            };
            if entry.initial
                || !entry.callback_open
                || entry.hook.is_some()
                || !entry.updates.is_empty()
            {
                shared.fail();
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
                        None => {
                            shared.fail();
                            return;
                        }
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
                        None => {
                            shared.fail();
                            return;
                        }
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
        if shared.ack(source, request, RPC_TIMEOUT).is_err() {
            return;
        }
        if callback_open {
            let Ok(mut state) = shared.state.lock() else {
                shared.fail();
                return;
            };
            let Some(entry) = state.tickets.get_mut(&ticket) else {
                shared.fail();
                return;
            };
            entry.callback_open = true;
        }
        if terminal {
            let Ok(mut state) = shared.state.lock() else {
                shared.fail();
                return;
            };
            let Some(entry) = state.tickets.remove(&ticket) else {
                shared.fail();
                return;
            };
            if !entry.updates.is_empty() {
                shared.fail();
            }
            if let Some((address, _)) = entry.hook
                && !state.tickets.values().any(|other| {
                    other
                        .hook
                        .as_ref()
                        .is_some_and(|(pending, _)| *pending == address)
                })
            {
                state.busy.remove(&address);
            }
            shared.changed.notify_all();
            return;
        }
    }
}

/// Authenticates a callback using the fixed peer, source and every fence field.
fn observe_ticket(
    shared: &Arc<Coordinator>,
    peer: u32,
    source: u32,
    ticket: u64,
    fence: AttemptFence,
    update: TicketUpdate,
) {
    let run = {
        let Ok(mut state) = shared.state.lock() else {
            shared.fail();
            return;
        };
        let Some(entry) = state.tickets.get_mut(&ticket) else {
            shared.fail();
            return;
        };
        if entry.target != peer
            || entry.source != source
            || entry.fence != fence
            || entry.updates.len() >= 16
        {
            shared.fail();
            return;
        }
        entry.updates.push_back(update);
        if entry.initial || entry.processing {
            false
        } else {
            entry.processing = true;
            true
        }
    };
    if run && !shared.spawn(move |shared| process_ticket(&shared, ticket)) {
        shared.fail();
    }
}

/// Places the immediate native outcome before callbacks that raced its response.
fn initial_outcome(shared: &Coordinator, ticket: u64, outcome: WireOutcome) {
    let run = {
        let Ok(mut state) = shared.state.lock() else {
            shared.fail();
            return;
        };
        let Some(entry) = state.tickets.get_mut(&ticket) else {
            shared.fail();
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

/// Selects the first source with frames, stopping on a superseded binding.
/// Registers each selected frame before handing it out.
///
/// Every source receives the same `reserved_wire_bytes`, so it reserves only
/// frames that fit beside them. A reservation above the hook reply bound
/// from the fixed peer is a protocol failure, like invalid binding facts.
fn drain_hook(
    shared: &Coordinator,
    peer: u32,
    binding: BindingFacts,
    tool_boundary: bool,
    reserved_wire_bytes: usize,
) -> Result<Response, ()> {
    if !shared.valid_binding(peer, &binding)
        || reserved_wire_bytes > bridge_core::dispatch::MAX_HOOK_RESERVED_WIRE_BYTES
    {
        shared.fail();
        return Err(());
    }
    let target = binding.address.clone();
    let idle = || Response::HookFrames {
        source_uid: 0,
        frames: Vec::new(),
    };
    let sources = {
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
        let mut sources: Vec<_> = shared.links.keys().copied().collect();
        let pivot = sources.iter().position(|uid| *uid > previous).unwrap_or(0);
        sources.rotate_left(pivot);
        sources
    };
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
        match shared.call(
            source,
            Request::DrainInject {
                binding: binding.clone(),
                tool_boundary,
                now_ms: current_unix_millis(),
                lease_ms: timing.lease_ms,
                handoff_ms: timing.handoff_ms,
                reserved_wire_bytes,
            },
            left,
        )? {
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
                    shared.fail();
                    return Err(());
                }
                let frames = match shared.hook_tickets(source, peer, &target, records) {
                    Ok(frames) => frames,
                    Err(records) => {
                        for record in records {
                            shared.ack(
                                source,
                                Request::RecordOutcome {
                                    fence: record.fence,
                                    outcome: WireOutcome::DeferredKnownUnsent {
                                        evidence: "hook delivery unavailable before handoff".into(),
                                    },
                                    now_ms: current_unix_millis(),
                                },
                                RPC_TIMEOUT,
                            )?;
                        }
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
            _ => {
                shared.fail();
                return Err(());
            }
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
        let first = match shared.call(
            target_uid,
            Request::AttestMessage {
                target: target.clone(),
            },
            RPC_TIMEOUT,
        )? {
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
                shared.fail();
                return Err(());
            }
        };
        if first.address != target || !shared.valid_binding(target_uid, &first) {
            shared.fail();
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
                shared.fail();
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
            shared.fail();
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
                    shared.fail();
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
                shared.fail();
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
            shared.fail();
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
            shared.fail();
            return Err(());
        };
        let active_input = invoking.active_input();
        let delivered = match shared.call(
            target_uid,
            Request::SendMessage {
                source_uid: source,
                ticket,
                binding: fresh,
                attempt: invoking,
                delivery_scope,
            },
            SEND_TIMEOUT,
        )? {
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
                shared.fail();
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
                shared.fail();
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

/// Processes bounded inbound callbacks while startup and normal calls remain reentrant.
fn dispatch_incoming(shared: Arc<Coordinator>, incoming: mpsc::Receiver<Incoming>) {
    loop {
        if shared.stopping.load(Ordering::SeqCst) && shared.starting.load(Ordering::SeqCst) {
            for link in shared.links.values() {
                link.close();
            }
            break;
        }
        if shared.fatal.load(Ordering::SeqCst) {
            break;
        }
        let input = match incoming.recv_timeout(Duration::from_millis(100)) {
            Ok(input) => input,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(_) => {
                shared.fail();
                break;
            }
        };
        match input {
            Incoming::Closed { peer_uid } => {
                if !shared.links.contains_key(&peer_uid) || !shared.stopping.load(Ordering::SeqCst)
                {
                    shared.fail();
                }
                break;
            }
            Incoming::Request {
                peer_uid,
                request_id,
                request,
            } => {
                if !shared.spawn(move |shared| {
                    let response = match request {
                        Request::ApplyBinding { binding, .. } => {
                            apply_binding(&shared, peer_uid, binding).map(|()| Response::Ok {})
                        }
                        Request::HookDrain {
                            binding,
                            tool_boundary,
                            reserved_wire_bytes,
                        } => drain_hook(
                            &shared,
                            peer_uid,
                            binding,
                            tool_boundary,
                            reserved_wire_bytes,
                        ),
                        _ => {
                            shared.fail();
                            Err(())
                        }
                    };
                    if let Some(link) = shared.links.get(&peer_uid) {
                        if link
                            .respond(request_id, response.unwrap_or(Response::Failed {}))
                            .is_err()
                        {
                            shared.fail();
                        }
                    } else {
                        shared.fail();
                    }
                }) {
                    shared.fail();
                    break;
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
                } => observe_ticket(
                    &shared,
                    peer_uid,
                    source_uid,
                    ticket,
                    fence,
                    TicketUpdate::Outcome(outcome),
                ),
                Event::LateEvidence {
                    source_uid,
                    ticket,
                    publisher,
                    event_id,
                    fence,
                    tier,
                    detail,
                } => observe_ticket(
                    &shared,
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
                Event::CallbackClosed {
                    source_uid,
                    ticket,
                    fence,
                } => observe_ticket(
                    &shared,
                    peer_uid,
                    source_uid,
                    ticket,
                    fence,
                    TicketUpdate::Closed,
                ),
                _ => shared.fail(),
            },
        }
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
        _ => shared.fail(),
    }
    shared.wake_scheduler();
}

/// Schedules independent maintenance and fair source windows without waiting for carriers.
fn schedule(shared: &Arc<Coordinator>) {
    let thread = std::thread::current();
    let _ = shared.scheduler.set(thread.clone());
    for link in shared.links.values() {
        link.set_scheduler(thread.clone());
    }
    let mut maintenance_due = Instant::now();
    let mut poll_due = Instant::now();
    while !shared.fatal.load(Ordering::SeqCst) && !shared.stopping.load(Ordering::SeqCst) {
        if shared.links.values().any(Link::is_closed) {
            shared.fail();
            break;
        }
        let now = Instant::now();
        if now >= maintenance_due {
            maintenance_due = now + Duration::from_secs(1);
            for &uid in shared.links.keys() {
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
        for (&uid, link) in &shared.links {
            let cursor = match shared.state.lock() {
                Ok(mut state) => {
                    if link.take_work_hint() {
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
            if state.tickets.values().any(|ticket| {
                ticket
                    .hook
                    .as_ref()
                    .is_some_and(|(_, deadline)| *deadline <= current_unix_millis())
            }) {
                // The hook may still be flushing; only stopping its worker makes another handoff safe.
                shared.fail();
                break;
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

/// Runs one generation, stops the whole unit on any worker failure, and reaps every child.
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
    let (sender, receiver) = mpsc::sync_channel(64);
    let mut children = Children(Vec::new());
    let mut links = BTreeMap::new();
    let launched = (|| -> Result<(), String> {
        for account in &config.accounts {
            if stopped.load(Ordering::SeqCst) {
                return Err("startup interrupted".into());
            }
            let (child, stream) = start_child(account, &executable, generation)?;
            if let Ok(mut status) = status.lock() {
                if let Some(entry) = status.accounts.get_mut(&account.name) {
                    entry.worker_pid = child.id();
                }
            } else {
                return Err("status state unavailable".into());
            }
            children.0.push(child);
            links.insert(
                account.uid,
                Link::new(stream, generation, account.uid, sender.clone())
                    .map_err(str::to_owned)?,
            );
        }
        Ok(())
    })();
    if let Err(error) = launched {
        if let Ok(mut status) = status.lock() {
            status.state = "failed";
            for account in status.accounts.values_mut() {
                account.state = "failed";
            }
        }
        let _ = write_status(&status);
        return Err(error);
    }
    drop(sender);
    let shared = Arc::new(Coordinator::new(scopes, links, Arc::clone(&stopped)));
    let dispatcher = {
        let shared = Arc::clone(&shared);
        std::thread::spawn(move || dispatch_incoming(shared, receiver))
    };
    let status_done = Arc::new(AtomicBool::new(false));
    let status_thread = {
        let shared = Arc::clone(&shared);
        let status = Arc::clone(&status);
        let done = Arc::clone(&status_done);
        std::thread::spawn(move || {
            while !done.load(Ordering::SeqCst) {
                if write_status(&status).is_err() {
                    shared.fail();
                    break;
                }
                for _ in 0..20 {
                    if done.load(Ordering::SeqCst) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        })
    };
    let run = (|| -> Result<(), String> {
        let prepared = phase(
            &shared,
            |_| Request::Prepare { epoch: generation },
            Duration::from_secs(60),
        )?;
        let mut max_epoch = 0;
        for (uid, response) in prepared {
            let Some(account) = config.accounts.iter().find(|account| account.uid == uid) else {
                return Err("unknown prepared worker".into());
            };
            let Response::Prepared {
                uid: actual,
                max_epoch: epoch,
                scopes: actual_scopes,
            } = response
            else {
                return Err("worker preparation refused".into());
            };
            let expected: HashSet<_> = account
                .scopes
                .iter()
                .map(|scope| {
                    (
                        scope.host.clone(),
                        scope.harness.clone(),
                        scope.namespace.clone(),
                    )
                })
                .collect();
            let actual_set: HashSet<_> = actual_scopes.iter().cloned().collect();
            if actual != uid || actual_set != expected || actual_set.len() != actual_scopes.len() {
                return Err("worker scopes differ from configured scopes".into());
            }
            max_epoch = max_epoch.max(epoch);
        }
        for (account, child) in config.accounts.iter().zip(&mut children.0) {
            verify_child(account, child)?;
        }
        let ready = phase(
            &shared,
            |_| Request::SetEpochFloor { epoch: max_epoch },
            Duration::from_secs(60),
        )?;
        {
            let mut status = status.lock().map_err(|_| "status state unavailable")?;
            for (uid, response) in ready {
                let Response::Ready { relay_pid } = response else {
                    return Err("worker initialization refused".into());
                };
                if relay_pid == 0 {
                    return Err("worker relay is unavailable".into());
                }
                let account = config
                    .accounts
                    .iter()
                    .find(|account| account.uid == uid)
                    .ok_or("unknown ready worker")?;
                let entry = status
                    .accounts
                    .get_mut(&account.name)
                    .ok_or("missing account status")?;
                entry.relay_pid = relay_pid;
            }
        }
        for (_, response) in phase(&shared, |_| Request::Activate {}, Duration::from_secs(60))? {
            if !matches!(response, Response::Ok {}) {
                return Err("worker activation refused".into());
            }
        }
        if shared.fatal.load(Ordering::SeqCst) || stopped.load(Ordering::SeqCst) {
            return Err("startup interrupted".into());
        }
        {
            let mut status = status.lock().map_err(|_| "status state unavailable")?;
            status.state = "ready";
            for account in status.accounts.values_mut() {
                account.state = "ready";
            }
        }
        write_status(&status)?;
        shared.active.store(true, Ordering::SeqCst);
        shared.starting.store(false, Ordering::SeqCst);
        schedule(&shared);
        if shared.fatal.load(Ordering::SeqCst) {
            return Err("worker or coordinator failed".into());
        }
        shared.active.store(false, Ordering::SeqCst);
        // The workers fence new ingress before the bounded drain of admitted jobs.
        for (_, response) in phase(&shared, |_| Request::Quiesce {}, RPC_TIMEOUT)? {
            if !matches!(response, Response::Ok {}) {
                return Err("worker quiesce refused".into());
            }
        }
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline && !shared.fatal.load(Ordering::SeqCst) {
            let hooks = match shared.state.lock() {
                Ok(state) => state.tickets.values().any(|ticket| ticket.hook.is_some()),
                Err(_) => {
                    shared.fail();
                    break;
                }
            };
            if shared.jobs.load(Ordering::SeqCst) == 0 && !hooks {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if shared.fatal.load(Ordering::SeqCst) {
            return Err("worker failed during shutdown".into());
        }
        for (_, response) in phase(&shared, |_| Request::Stop {}, RPC_TIMEOUT)? {
            if !matches!(response, Response::Ok {}) {
                return Err("worker stop refused".into());
            }
        }
        children.wait(Duration::from_secs(5))?;
        Ok(())
    })();
    shared.active.store(false, Ordering::SeqCst);
    for link in shared.links.values() {
        link.close();
    }
    shared.fatal.store(true, Ordering::SeqCst);
    let _ = dispatcher.join();
    status_done.store(true, Ordering::SeqCst);
    let _ = status_thread.join();
    if let Ok(mut status) = status.lock() {
        status.state = if run.is_ok() { "stopped" } else { "failed" };
        let final_state = status.state;
        for account in status.accounts.values_mut() {
            account.state = final_state;
        }
    }
    let final_status = write_status(&status);
    drop(children);
    run.and(final_status)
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
    fn binding() -> BindingFacts {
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
        let coordinator = Coordinator::new(scopes, links, Arc::new(AtomicBool::new(false)));
        coordinator.active.store(true, Ordering::SeqCst);
        coordinator.starting.store(false, Ordering::SeqCst);
        Arc::new(coordinator)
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
            assert!(drain.join().unwrap().is_err());
        });
        assert!(shared.fatal.load(Ordering::SeqCst));
        assert!(source.storage.attempt(1).unwrap().is_none());

        let shared = coordinator(BTreeMap::new());
        assert!(drain_hook(&shared, 1000, binding(), true, 0).is_err());
        assert!(shared.fatal.load(Ordering::SeqCst));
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
        assert!(shared.fatal.load(Ordering::SeqCst));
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
        let shared = coordinator(BTreeMap::new());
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
        assert!(shared.fatal.load(Ordering::SeqCst));
        assert!(shared.state.lock().unwrap().tickets.contains_key(&ticket));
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
                std::thread::spawn(move || dispatch_incoming(dispatcher_shared, incoming_rx));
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
        let dispatcher =
            std::thread::spawn(move || dispatch_incoming(dispatcher_shared, incoming_rx));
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
            std::thread::spawn(move || dispatch_incoming(shared, incoming_rx))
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
        assert!(
            done_rx
                .recv_timeout(Duration::from_secs(2))
                .unwrap()
                .is_ok()
        );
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

    /// An overdue hook fences the service rather than releasing its recipient.
    #[test]
    fn expired_hook_stops_service_without_releasing_permit() {
        let shared = coordinator(BTreeMap::new());
        let binding = binding();
        let mut record = attempt(&binding, AttemptState::Invoking);
        record.deadline_ms = 1;
        {
            let mut state = shared.state.lock().unwrap();
            state.busy.insert(binding.address.clone(), false);
        }
        let ticket = shared.ticket(1000, 2000, &record, false, true).unwrap();
        schedule(&shared);
        assert!(shared.fatal.load(Ordering::SeqCst));
        let state = shared.state.lock().unwrap();
        assert!(state.busy.contains_key(&binding.address));
        assert!(state.tickets.contains_key(&ticket));
    }
}
