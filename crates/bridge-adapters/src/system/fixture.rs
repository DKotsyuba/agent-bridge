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
    /// The coordinator's end of the worker's private connection.
    pub stream: UnixStream,
}

/// A running coordinator generation over externally started workers.
pub struct FixtureCoordinator {
    /// The product coordinator.
    shared: Arc<Coordinator>,
    /// Its dispatcher and scheduler threads.
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl FixtureCoordinator {
    /// Runs the product startup phases over `accounts` and starts routing.
    ///
    /// # Errors
    ///
    /// A worker that refuses a phase or loses its connection.
    pub fn start(generation: u64, accounts: Vec<FixtureAccount>) -> Result<Self, String> {
        let (sender, receiver) = mpsc::sync_channel(64);
        let (mut scopes, mut links) = (BTreeMap::new(), BTreeMap::new());
        for account in accounts {
            let scope = Scope {
                host: account.host,
                harness: account.harness,
                namespace: account.namespace,
            };
            scopes.insert(scope, account.uid);
            let link = Link::new(account.stream, generation, account.uid, sender.clone())?;
            links.insert(account.uid, link);
        }
        drop(sender);
        let stopping = Arc::new(AtomicBool::new(false));
        let shared = Arc::new(Coordinator::new(scopes, links, stopping));
        let dispatcher = {
            let shared = Arc::clone(&shared);
            std::thread::spawn(move || dispatch_incoming(shared, receiver))
        };
        let mut running = Self {
            shared: Arc::clone(&shared),
            threads: vec![dispatcher],
        };
        let timeout = Duration::from_secs(60);
        let mut floor = 0;
        for (_, response) in phase(&shared, |_| Request::Prepare { epoch: generation }, timeout)? {
            let Response::Prepared { max_epoch, .. } = response else {
                return Err("worker preparation refused".into());
            };
            floor = floor.max(max_epoch);
        }
        for (_, response) in phase(
            &shared,
            |_| Request::SetEpochFloor { epoch: floor },
            timeout,
        )? {
            if !matches!(response, Response::Ready { .. }) {
                return Err("worker initialization refused".into());
            }
        }
        for (_, response) in phase(&shared, |_| Request::Activate {}, timeout)? {
            if !matches!(response, Response::Ok {}) {
                return Err("worker activation refused".into());
            }
        }
        shared.active.store(true, Ordering::SeqCst);
        shared.starting.store(false, Ordering::SeqCst);
        // As in `coordinate`, one lost worker ends the generation for all.
        running.threads.push(std::thread::spawn(move || {
            schedule(&shared);
            for link in shared.links.values() {
                link.close();
            }
        }));
        Ok(running)
    }

    /// Closes the private connection of account `uid` only, as a broken link.
    pub fn disconnect(&self, uid: u32) {
        self.shared.links[&uid].close();
    }

    /// Runs the product quiesce phase, which fences every worker's ingress and
    /// new plans while its connection stays up.
    ///
    /// # Errors
    ///
    /// A worker that refuses the phase or loses its connection.
    pub fn quiesce(&self) -> Result<(), String> {
        phase(&self.shared, |_| Request::Quiesce {}, RPC_TIMEOUT).map(drop)
    }

    /// Whether this generation has failed.
    pub fn failed(&self) -> bool {
        self.shared.fatal.load(Ordering::SeqCst)
    }
}

impl Drop for FixtureCoordinator {
    /// Ends the generation abruptly and joins its threads.
    fn drop(&mut self) {
        self.shared.fail();
        self.shared.wake_scheduler();
        for link in self.shared.links.values() {
            link.close();
        }
        for thread in self.threads.drain(..) {
            let _ = thread.join();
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
