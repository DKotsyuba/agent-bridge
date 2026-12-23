//! The real coordinator and account worker without their root-only launch.
//!
//! `coordinate` needs systemd, root and one UID per account, so an ordinary
//! test cannot start it. This fixture replaces exactly that part: the caller
//! starts each worker process itself, under its own UID, and names accounts by
//! synthetic UIDs. The protocol, startup phases, routing, custody, native
//! channel, Pull and hook drain are the product code. It proves nothing about
//! account separation by the kernel, which only the root lab
//! (`scripts/test-system-shadow.py`) exercises.

use super::*;

/// Starts one worker process, as leader of its own process group, and returns
/// it with the coordinator's end of its private connection.
pub type FixtureLaunch = Box<dyn FnMut() -> (Child, UnixStream) + Send>;

/// One account as the coordinator knows it.
pub struct FixtureAccount {
    /// Synthetic UID that names the account in this coordinator only.
    pub uid: u32,
    /// Host component of the account's one scope.
    pub host: String,
    /// Canonical harness name of that scope.
    pub harness: String,
    /// Native store namespace of that scope.
    pub namespace: String,
    /// Starts the account's worker, once and after every loss.
    pub launch: FixtureLaunch,
}

/// Starts workers that all run under the caller's own UID.
struct FixtureLauncher(FixtureLaunch);

impl supervise::Launcher for FixtureLauncher {
    /// Runs the test's own launch.
    fn launch(&mut self) -> Result<(Child, UnixStream), String> {
        Ok((self.0)())
    }

    /// The caller's UID, which every fixture worker shares.
    fn process_uid(&self) -> u32 {
        crate::os::process_facts(std::process::id())
            .and_then(|facts| facts.uid)
            .unwrap_or(0)
    }

    /// The caller has no separate account whose credentials could be checked.
    fn verify(&self, _child: &mut Child) -> Result<(), String> {
        Ok(())
    }
}

/// A running coordinator generation over supervised workers.
pub struct FixtureCoordinator {
    /// The product coordinator.
    shared: Arc<Coordinator>,
    /// Its scheduler thread.
    scheduler: Option<std::thread::JoinHandle<()>>,
    /// One product supervisor per account.
    supervisors: Vec<std::thread::JoinHandle<bool>>,
}

impl FixtureCoordinator {
    /// Starts routing and the product supervisor of every account. Workers go
    /// through the product startup phases; see [`FixtureCoordinator::ready`].
    pub fn start(generation: u64, accounts: Vec<FixtureAccount>) -> Self {
        let scope = |account: &FixtureAccount| Scope {
            host: account.host.clone(),
            harness: account.harness.clone(),
            namespace: account.namespace.clone(),
        };
        let scopes = accounts.iter().map(|row| (scope(row), row.uid)).collect();
        let uids: Vec<_> = accounts.iter().map(|account| account.uid).collect();
        let stopping = Arc::new(AtomicBool::new(false));
        let shared = Arc::new(Coordinator::new(scopes, &uids, stopping));
        shared.active.store(true, Ordering::SeqCst);
        let supervisors = accounts
            .into_iter()
            .map(|account| {
                let shared = Arc::clone(&shared);
                std::thread::spawn(move || {
                    let mut launcher = FixtureLauncher(account.launch);
                    supervise::supervise(&shared, account.uid, generation, &mut launcher)
                })
            })
            .collect();
        let scheduler = {
            let shared = Arc::clone(&shared);
            Some(std::thread::spawn(move || schedule(&shared)))
        };
        Self {
            shared,
            scheduler,
            supervisors,
        }
    }

    /// Whether every account serves.
    pub fn ready(&self) -> bool {
        self.shared.accounts_at(true).len() == self.shared.links.len()
    }

    /// Whether account `uid` serves.
    pub fn serving(&self, uid: u32) -> bool {
        self.shared.serving(uid)
    }

    /// The current or last worker process of account `uid`.
    pub fn pid(&self, uid: u32) -> u32 {
        self.shared.state.lock().unwrap().workers[&uid].pid
    }

    /// Closes the private connection of account `uid` only, as a broken link.
    pub fn disconnect(&self, uid: u32) {
        self.shared.lose(uid, "test disconnect");
    }

    /// Runs the product quiesce phase, which fences every worker's ingress and
    /// new plans while its connection stays up. Returns whether all did.
    pub fn quiesce(&self) -> bool {
        phase(&self.shared, || Request::Quiesce {}, STOP_TIMEOUT)
    }

    /// Runs the product's orderly stop. A worker that is being replaced has
    /// nothing to stop.
    ///
    /// # Errors
    ///
    /// A serving worker that refused, was lost or had to be killed.
    pub fn stop(mut self) -> Result<(), String> {
        self.shared.stopping.store(true, Ordering::SeqCst);
        self.shared.wake_scheduler();
        if let Some(scheduler) = self.scheduler.take() {
            let _ = scheduler.join();
        }
        finish(&self.shared, std::mem::take(&mut self.supervisors))
    }

    /// Whether the whole service has failed.
    pub fn failed(&self) -> bool {
        self.shared.fatal.load(Ordering::SeqCst)
    }
}

impl Drop for FixtureCoordinator {
    /// Ends the generation abruptly: every worker's process group is killed.
    fn drop(&mut self) {
        self.shared.fail();
        self.shared.wake_scheduler();
        for supervisor in self.supervisors.drain(..) {
            let _ = supervisor.join();
        }
        if let Some(scheduler) = self.scheduler.take() {
            let _ = scheduler.join();
        }
    }
}

/// Runs the product account worker over `stream` in this process, under its
/// own UID, `HOME` and existing or explicitly new database.
///
/// # Errors
///
/// As the worker process: a refused configuration or a lost coordinator.
pub fn run_worker(
    daemon_config: &Path,
    interfaces_config: &Path,
    generation: u64,
    stream: UnixStream,
    new_database: Option<&Path>,
) -> Result<(), String> {
    crate::system_worker::run(
        daemon_config,
        interfaces_config,
        generation,
        stream,
        new_database,
    )
}
