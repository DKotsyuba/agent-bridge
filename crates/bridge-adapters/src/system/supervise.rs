//! One supervisor thread per account: it starts the account's worker, passes it
//! through every startup phase, and replaces it after a loss.
//!
//! A worker is replaced only after its whole process group is dead, so a hook or
//! carrier of the old one can no longer hand anything over. Replacement never
//! gives up, because nothing else would restart the account, but its rate is
//! bounded by a doubling delay.

use super::*;

/// Delay before the first replacement; each further failure doubles it.
const FIRST_DELAY: Duration = Duration::from_millis(500);
/// Longest delay between two replacements of one account's worker.
const LONGEST_DELAY: Duration = Duration::from_secs(60);
/// A worker that served this long clears the account's failure count.
const STABLE: Duration = Duration::from_secs(60);
/// Bound of one startup phase of one worker.
const PHASE_TIMEOUT: Duration = Duration::from_secs(60);
/// Bound of the phase that restores the account's sessions. It takes synced
/// commits of every account for each session, so it grows with both; every step
/// inside has its own bound, and a dead worker ends the phase at once.
const RESTORE_TIMEOUT: Duration = Duration::from_secs(1800);
/// Time a disconnected worker gets to stop its own relay before it is killed.
const EXIT_TIMEOUT: Duration = Duration::from_secs(10);
/// Fixed system tool that signals a whole process group.
const KILL_TOOL: &str = "/bin/kill";

/// How one account's worker process is started and identified.
pub(super) trait Launcher: Send {
    /// Starts the worker as leader of its own process group.
    fn launch(&mut self) -> Result<(Child, UnixStream), String>;
    /// The UID the worker process must report.
    fn process_uid(&self) -> u32;
    /// Checks the kernel credentials of the prepared worker.
    fn verify(&self, child: &mut Child) -> Result<(), String>;
}

/// The product launcher: the configured account behind `setpriv`.
pub(super) struct AccountLauncher {
    /// The configured account.
    pub(super) account: Account,
    /// This service's own protected executable.
    pub(super) executable: PathBuf,
    /// Service generation.
    pub(super) generation: u64,
}

impl Launcher for AccountLauncher {
    /// Starts the configured account's worker without privileges.
    fn launch(&mut self) -> Result<(Child, UnixStream), String> {
        start_child(&self.account, &self.executable, self.generation)
    }

    /// The configured UID.
    fn process_uid(&self) -> u32 {
        self.account.uid
    }

    /// Requires the configured identity without any capability.
    fn verify(&self, child: &mut Child) -> Result<(), String> {
        verify_child(&self.account, child)
    }
}

/// A worker process whose group is always killed and whose leader is reaped.
struct Process(Child);

impl Process {
    /// Whether the leader has exited. It stays unreaped, so its process group
    /// number cannot be reused before the group is killed.
    fn exited(&self) -> bool {
        fs::read_to_string(format!("/proc/{}/stat", self.0.id())).map_or(true, |stat| {
            stat.rsplit_once(") ")
                .is_none_or(|(_, rest)| rest.starts_with(['Z', 'X']))
        })
    }

    /// Lets the disconnected worker stop its relay; returns whether it did.
    fn wait_exit(&self, shared: &Coordinator) -> bool {
        let deadline = Instant::now() + EXIT_TIMEOUT;
        while !self.exited() {
            if Instant::now() >= deadline || shared.fatal.load(Ordering::SeqCst) {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        true
    }
}

impl Drop for Process {
    /// Kills what is left of the group, such as the relay of a killed worker.
    fn drop(&mut self) {
        let _ = Command::new(KILL_TOOL)
            .args(["-s", "KILL", "--", &format!("-{}", self.0.id())])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Keeps one account served until the service stops or fails.
///
/// Returns whether the last worker left by itself.
pub(super) fn supervise(
    shared: &Arc<Coordinator>,
    uid: u32,
    generation: u64,
    launcher: &mut dyn Launcher,
) -> bool {
    let mut failures = 0;
    let mut clean = true;
    while !shared.ending() {
        let served = match run_worker_once(shared, uid, generation, launcher) {
            Ok((served, exited)) => {
                clean = exited;
                served
            }
            Err(error) => {
                shared.links[&uid].note(error);
                Duration::ZERO
            }
        };
        shared.retire(uid);
        shared.passed_first_round(uid);
        if shared.ending() {
            break;
        }
        clean = true;
        if served >= STABLE {
            failures = 0;
        }
        let delay = FIRST_DELAY
            .saturating_mul(1 << failures.min(10))
            .min(LONGEST_DELAY);
        failures += 1;
        bridge_core::service::log_event(
            "error",
            "system_account_lost",
            &[
                ("uid", &uid.to_string()),
                ("detail", &shared.links[&uid].take_fault()),
                ("restart_ms", &delay.as_millis().to_string()),
            ],
        );
        let restart = Instant::now() + delay;
        while Instant::now() < restart && !shared.ending() {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    clean
}

/// Runs one worker from its start to the end of its connection. Returns how
/// long it served and whether it then exited by itself.
fn run_worker_once(
    shared: &Arc<Coordinator>,
    uid: u32,
    generation: u64,
    launcher: &mut dyn Launcher,
) -> Result<(Duration, bool), String> {
    let (child, stream) = launcher.launch()?;
    let mut process = Process(child);
    let (sender, incoming) = mpsc::sync_channel(64);
    let link = Link::new(stream, generation, uid, sender)?;
    shared.install(uid, link.clone(), process.0.id())?;
    let dispatcher = {
        let (shared, link) = (Arc::clone(shared), link.clone());
        std::thread::Builder::new()
            .name("bridge-system-dispatch".into())
            .spawn(move || dispatch_incoming(&shared, uid, &link, &incoming))
            .map_err(|_| "worker dispatcher unavailable")?
    };
    let mut served = Duration::ZERO;
    match bring_up(shared, uid, generation, &link, launcher, &mut process.0) {
        Ok(()) => {
            let since = Instant::now();
            while !link.is_closed() {
                std::thread::sleep(Duration::from_millis(20));
            }
            served = since.elapsed();
        }
        Err(error) => shared.links[&uid].note(error),
    }
    link.close();
    // The dispatcher first finishes the callbacks this worker already sent.
    if dispatcher.join().is_err() {
        shared.fail();
    }
    Ok((served, process.wait_exit(shared)))
}

/// Passes one new worker through every startup phase before it serves.
fn bring_up(
    shared: &Coordinator,
    uid: u32,
    generation: u64,
    link: &Link,
    launcher: &dyn Launcher,
    child: &mut Child,
) -> Result<(), String> {
    let Response::Prepared {
        uid: actual,
        max_epoch,
        scopes,
    } = link.call(Request::Prepare { epoch: generation }, PHASE_TIMEOUT)?
    else {
        return Err("worker preparation refused".into());
    };
    let expected: HashSet<_> = shared
        .scopes
        .iter()
        .filter(|(_, owner)| **owner == uid)
        .map(|(scope, _)| {
            (
                scope.host.clone(),
                scope.harness.clone(),
                scope.namespace.clone(),
            )
        })
        .collect();
    let unique: HashSet<_> = scopes.iter().cloned().collect();
    if actual != launcher.process_uid() || unique != expected || unique.len() != scopes.len() {
        return Err("worker scopes differ from configured scopes".into());
    }
    launcher.verify(child)?;
    shared.epoch.fetch_max(max_epoch, Ordering::SeqCst);
    // Bindings of other accounts that changed while this one was away.
    while let Some(binding) = shared.owed_binding(uid)? {
        let request = Request::ApplyBinding {
            binding: binding.clone(),
            now_ms: current_unix_millis(),
        };
        // A refusal means that the store already knows a newer endpoint.
        link.call(request, RPC_TIMEOUT)?;
        shared.settle_binding(uid, &binding);
    }
    shared.passed_first_round(uid);
    // The first epoch floor covers every account that could be prepared.
    while !shared.first_round_over() {
        if link.is_closed() || shared.ending() {
            return Err("startup interrupted".into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let epoch = shared.epoch.load(Ordering::SeqCst);
    let relay_pid = match link.call(Request::SetEpochFloor { epoch }, RESTORE_TIMEOUT)? {
        Response::Ready { relay_pid } if relay_pid != 0 => relay_pid,
        _ => return Err("worker initialization refused".into()),
    };
    if !matches!(
        link.call(Request::Activate {}, PHASE_TIMEOUT)?,
        Response::Ok {}
    ) {
        return Err("worker activation refused".into());
    }
    shared.serve(uid, relay_pid)
}
