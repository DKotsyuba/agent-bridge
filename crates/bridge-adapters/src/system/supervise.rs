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
    /// Checks the kernel credentials of the prepared worker process, unreaped.
    fn verify(&self, pid: u32) -> Result<(), String>;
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
    fn verify(&self, pid: u32) -> Result<(), String> {
        verify_child(&self.account, pid)
    }
}

/// Whether a child has exited. It stays unreaped, so its process group number
/// cannot be reused before the group is killed.
pub(super) fn exited(pid: u32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/stat")).map_or(true, |stat| {
        stat.rsplit_once(") ")
            .is_none_or(|(_, rest)| rest.starts_with(['Z', 'X']))
    })
}

/// A worker process whose group is always killed and whose leader is reaped.
struct Process(Child);

impl Process {
    /// Lets the disconnected worker stop its relay; returns whether it did.
    fn wait_exit(&self, shared: &Coordinator) -> bool {
        let deadline = Instant::now() + EXIT_TIMEOUT;
        while !exited(self.0.id()) {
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
    let process = Process(child);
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
    match bring_up(shared, uid, generation, &link, launcher, process.0.id()) {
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
    pid: u32,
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
    launcher.verify(pid)?;
    if !plausible_epoch(max_epoch) {
        return Err("account epoch lies in the future".into());
    }
    shared.epoch.fetch_max(max_epoch, Ordering::SeqCst);
    // Bindings of other accounts that changed while this one was away. Each goes
    // out narrowed to this account and is settled as it was recorded.
    while let Some(binding) = shared.owed_binding(uid)? {
        let request = Request::ApplyBinding {
            binding: binding.clone(),
            now_ms: current_unix_millis(),
        }
        .within(uid);
        if !shared.binding_answered(uid, &link.call(request, RPC_TIMEOUT)?) {
            return Err("worker refused an operation".into());
        }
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

#[cfg(test)]
mod tests {
    //! Startup of one synthetic worker over a socketpair.
    use super::*;

    /// Names the account; it never starts a process.
    struct NoLaunch;

    impl Launcher for NoLaunch {
        /// Unused: the tests connect their worker themselves.
        fn launch(&mut self) -> Result<(Child, UnixStream), String> {
            Err("no process".into())
        }

        /// The one account's UID.
        fn process_uid(&self) -> u32 {
            2000
        }

        /// There is no process to check.
        fn verify(&self, _pid: u32) -> Result<(), String> {
            Ok(())
        }
    }

    /// Brings up a worker whose store reports `max_epoch` and refuses every
    /// binding; returns the result and the service's highest epoch.
    fn start(max_epoch: u64) -> (Result<(), String>, u64) {
        let (result, epoch, _) = start_owing(max_epoch, None);
        (result, epoch)
    }

    /// Like [`start`] with a binding the store still lacks; also returns the
    /// bindings that its worker got.
    fn start_owing(
        max_epoch: u64,
        owed: Option<BindingFacts>,
    ) -> (Result<(), String>, u64, Vec<BindingFacts>) {
        let scope = Scope {
            host: "host".into(),
            harness: "claude-code".into(),
            namespace: "store".into(),
        };
        let scopes = BTreeMap::from([(scope, 2000)]);
        let shared = Coordinator::new(scopes, &[2000], Arc::new(AtomicBool::new(false)));
        if let Some(binding) = owed {
            let mut state = shared.state.lock().unwrap();
            let worker = state.workers.get_mut(&2000).unwrap();
            worker.owed.insert(binding.address.clone(), binding);
        }
        let (parent, child) = UnixStream::pair().unwrap();
        let (tx, _rx) = mpsc::sync_channel(8);
        let link = Link::new(parent, 7, 2000, tx).unwrap();
        let (tx, requests) = mpsc::sync_channel(8);
        let worker = Link::new(child, 7, 0, tx).unwrap();
        shared.install(2000, link.clone(), 1).unwrap();
        let (applied, bindings) = mpsc::channel();
        std::thread::spawn(move || {
            while let Ok(Incoming::Request {
                request_id,
                request,
                ..
            }) = requests.recv()
            {
                let reply = match request {
                    Request::Prepare { .. } => Response::Prepared {
                        uid: 2000,
                        max_epoch,
                        scopes: vec![("host".into(), "claude-code".into(), "store".into())],
                    },
                    Request::ApplyBinding { binding, .. } => {
                        applied.send(binding).unwrap();
                        Response::Failed {}
                    }
                    Request::SetEpochFloor { .. } => Response::Ready { relay_pid: 1 },
                    _ => Response::Ok {},
                };
                let _ = worker.respond(request_id, reply);
            }
        });
        let result = bring_up(&shared, 2000, 7, &link, &NoLaunch, 1);
        let state = shared.state.lock().unwrap();
        assert!(state.workers[&2000].owed.is_empty(), "not settled");
        let epoch = shared.epoch.load(Ordering::SeqCst);
        (result, epoch, bindings.try_iter().collect())
    }

    /// A binding that changed while this account was away names producers of the
    /// recipient's owner. This account's publisher of the same name is another one,
    /// so its store gets an empty list; the named account's store gets the names.
    #[test]
    fn an_owed_binding_names_no_producer_of_another_account() {
        use bridge_core::dispatch::AcceptedProducers;

        for (account, names) in [(1000, Vec::new()), (2000, vec!["agent-run"])] {
            let owed = BindingFacts {
                producers: Some(AcceptedProducers {
                    account,
                    names: vec![bridge_core::PublisherId::new("agent-run").unwrap()],
                }),
                ..super::super::tests::binding()
            };
            let (result, _, applied) = start_owing(1, Some(owed));
            assert_eq!(result, Ok(()));
            let [applied] = applied.as_slice() else {
                panic!("{} bindings", applied.len());
            };
            let producers = applied.producers.as_ref().unwrap();
            assert_eq!(producers.account, account);
            let known: Vec<_> = producers.names.iter().map(|name| name.as_str()).collect();
            assert_eq!(known, names);
        }
    }

    /// A database with an epoch far ahead of the clock stops its own account
    /// only; the common epoch stays as it was.
    #[test]
    fn a_far_future_store_stays_with_its_account() {
        let hour = 60 * 60 * 1000;
        let (result, epoch) = start(current_unix_millis() + 48 * hour);
        assert!(result.is_err());
        assert_eq!(epoch, 0);
        let near = current_unix_millis() + hour;
        assert_eq!(start(near), (Ok(()), near));
    }

    /// A process that ended is found without reaping it, so its number stays
    /// reserved until its group is killed.
    #[test]
    fn an_exited_worker_stays_unreaped() {
        let mut child = Command::new("/bin/true").spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !exited(child.id()) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(exited(child.id()));
        assert!(Path::new(&format!("/proc/{}", child.id())).exists());
        assert!(child.wait().unwrap().success());
        assert!(exited(child.id()));
    }
}
