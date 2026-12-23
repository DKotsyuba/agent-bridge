//! Pull `deliver` through the real system coordinator and real worker processes.
//!
//! Two accounts run the product worker, each as its own process with its own
//! home, database, channel and native store, behind the product coordinator.
//! Only the root launch is replaced (`bridge_adapters::system::fixture`): every
//! process has the test's UID, so separation of accounts by the kernel belongs to
//! the root lab `scripts/test-system-shadow.py`. A link or worker is cut
//! at a phase the raw hook peer holds open, never after a guessed delay.

#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread::JoinHandle;
use std::time::Duration;

use bridge_adapters::registry::file_sha256;
use bridge_adapters::system::fixture::{FixtureAccount, FixtureCoordinator, run_worker};
use bridge_core::{Harness, NativeAddress, Storage};
use serde_json::{Value, json};

use crate::common::{ChildGuard, HOST, Harnessed, TempDir, eventually, fixture_exe, hook_exe};

/// The one native session of every account; the namespaces tell them apart.
pub(crate) const SESSION: &str = "ses-system";

/// Module-qualified exact name of a test in this integration binary.
fn exact_test(name: &str) -> String {
    match module_path!().split_once("::") {
        Some((_, module)) => format!("{module}::{name}"),
        None => name.to_owned(),
    }
}

/// Writes one owned file with `mode`.
pub(crate) fn write(path: &Path, text: &str, mode: u32) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Creates one private directory.
pub(crate) fn private(path: &Path) {
    bridge_adapters::server::private_directory(path).unwrap();
}

/// A shell script that runs one inert test of this binary as a helper process.
fn helper_script(test: &str, environment: &str) -> String {
    format!(
        "#!/bin/sh\n{environment} exec '{}' --exact {} --nocapture\n",
        std::env::current_exe().unwrap().display(),
        exact_test(test),
    )
}

/// Inert in ordinary runs; re-executed, it is one account's system worker, with
/// its coordinator connection as stdin.
#[test]
fn system_deliver_worker_process() {
    use std::os::fd::AsFd;

    let Ok(arguments) = std::env::var("BRIDGE_SYSTEM_TEST_WORKER") else {
        return;
    };
    let arguments: Value = serde_json::from_str(&arguments).unwrap();
    let path = |name: &str| PathBuf::from(arguments[name].as_str().unwrap());
    let stream = UnixStream::from(std::io::stdin().as_fd().try_clone_to_owned().unwrap());
    let result = run_worker(
        &path("daemon"),
        &path("interfaces"),
        arguments["generation"].as_u64().unwrap(),
        stream,
        Some(&path("database")),
    );
    if let Err(error) = result {
        eprintln!("worker ended: {error}");
    }
}

/// Inert in ordinary runs; re-executed, it stands in for the account's root
/// relay: it listens until the worker that started it is gone.
#[test]
fn system_deliver_relay_process() {
    let Some(socket) = std::env::var_os("BRIDGE_SYSTEM_TEST_RELAY") else {
        return;
    };
    let parent = std::os::unix::process::parent_id();
    let _ = std::fs::remove_file(&socket);
    // A one-time delay past the worker's readiness bound, when a test asks for it.
    if std::fs::remove_file(Path::new(&socket).with_extension("slow")).is_ok() {
        std::thread::sleep(Duration::from_secs(6));
    }
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    while std::os::unix::process::parent_id() == parent {
        let _ = listener.accept();
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Inert in ordinary runs; re-executed under a marked harness, it plays one raw
/// hook exchange from its scenario file: hook, plan, completion, confirmation.
/// At `hold` = `plan` or `reply` it writes the line it received to the `held` file
/// and goes on only once the test writes `go`. It records both replies, `null` for a closed channel.
#[test]
fn system_deliver_raw_peer() {
    let Some(socket) = std::env::var_os("BRIDGE_SYSTEM_TEST_PEER") else {
        return;
    };
    let socket = PathBuf::from(socket);
    let scenario: Value =
        serde_json::from_slice(&std::fs::read(socket.with_extension("scenario")).unwrap()).unwrap();
    let hold = |phase: &str, received: &Value| {
        if scenario["hold"] == phase {
            let held = socket.with_extension("held");
            std::fs::write(held.with_extension("part"), received.to_string()).unwrap();
            std::fs::rename(held.with_extension("part"), held).unwrap();
            assert!(eventually(30_000, || socket.with_extension("go").exists()));
        }
    };
    let mut stream = UnixStream::connect(&socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut read = || {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(size) if size > 0 => serde_json::from_str(&line).unwrap(),
            _ => Value::Null,
        }
    };
    let request = json!({
        "op": "hook",
        "harness": Harness::CLAUDE_CODE,
        "payload": scenario["payload"],
        "pull": {"v": 1, "gen": scenario["generation"]},
    });
    writeln!(stream, "{request}").unwrap();
    let first: Value = read();
    let mut second = Value::Null;
    if first["result"] == "pull_plan" {
        hold("plan", &first);
        let results: Vec<Value> = first["pulls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|pull| {
                json!({"producer": pull["producer"], "ms": 1, "reply": {
                    "protocol": "bridge.pull.v1",
                    "request_id": pull["request"]["request_id"],
                    "status": "ok",
                    "items": [{"kind": "memory.brief", "text": scenario["item"]}],
                    "cookie": scenario["cookie"],
                    "diag": {"code": "ok", "ms": 1},
                }})
            })
            .collect();
        let complete = json!({
            "op": "pull_complete", "event_key": first["event_key"], "results": results,
        });
        // A lost worker already closed the channel.
        let _ = writeln!(stream, "{complete}");
        second = read();
        hold("reply", &second);
        if second["result"] == "inject" {
            if scenario["repeat"] == true {
                let _ = writeln!(stream, "{complete}");
            }
            let flushed = json!({"op": "flushed", "digest": second["digest"]});
            let _ = writeln!(stream, "{flushed}");
            read();
        }
    }
    let result = json!({"first": first, "second": second});
    std::fs::write(socket.with_extension("result"), result.to_string()).unwrap();
}

/// One account's files.
pub(crate) struct Account {
    /// Synthetic UID known to the coordinator.
    pub(crate) uid: u32,
    /// Native store namespace, also the account's name.
    pub(crate) name: &'static str,
    /// The account's one harness.
    pub(crate) harness: Harness,
    /// The account's home.
    pub(crate) home: PathBuf,
}

impl Account {
    /// Creates the private home and its configuration. `pull` is the text of
    /// the account's Pull file; an account without one also has the message route.
    fn create(
        root: &Path,
        uid: u32,
        name: &'static str,
        harness: Harness,
        pull: Option<&str>,
    ) -> Account {
        let home = root.join(name);
        let account = Account {
            uid,
            name,
            harness,
            home,
        };
        let state = account.state();
        for path in [&account.home, &state, &state.join("ch"), &account.store()] {
            private(path);
        }
        std::fs::create_dir_all(state.join("current/bin")).unwrap();
        let relay = state.join("current/bin/bridge-root-relay");
        let socket = state.join("relay.sock");
        let environment = format!("BRIDGE_SYSTEM_TEST_RELAY='{}'", socket.display());
        write(
            &relay,
            &helper_script("system_deliver_relay_process", &environment),
            0o700,
        );
        write(&state.join("token"), &account.token(), 0o600);
        let pull_section = pull.map_or(String::new(), |pull| {
            write(&state.join("pull.toml"), pull, 0o600);
            format!("[pull]\nconfig = \"{}/pull.toml\"", state.display())
        });
        write(
            &state.join("interfaces.toml"),
            &format!("[root]\nsocket = \"{}\"\n", socket.display()),
            0o600,
        );
        write(
            &state.join("daemon.toml"),
            &format!(
                r#"database = "{state}/db"
socket = "{state}/core.sock"
[limits]
max_admitted_events = 100
[[grant]]
token = "{token}"
publisher = "{name}"
recipients = ["*"]
kinds = ["bridge.probe"]
modes = ["inject", "message"]
policies = ["keep_all"]
producer_v1 = {{ direct_address = true, delivery_scopes = true }}
[[grant]]
token = "operator-{token}"
publisher = "operator-{name}"
recipients = []
kinds = []
modes = []
policies = []
admin = true
{pull_section}
[adapters]
channel = "{state}/ch/c.sock"
host_id = "{HOST}"
sandbox = "{state}/no-confinement"
[[adapters.harnesses]]
harness = {harness}
namespace = "{name}"
inject = true
message = {message}
executable_markers = ["bridge-fixture"]
[[adapters.relays]]
path = "{relay}"
sha256 = "{digest}"
"#,
                state = state.display(),
                harness = json!(harness),
                message = pull.is_none(),
                token = account.token(),
                relay = relay.display(),
                digest = file_sha256(&relay).unwrap(),
            ),
            0o600,
        );
        write(
            &account.home.join("peer"),
            &helper_script("system_deliver_raw_peer", "BRIDGE_SYSTEM_TEST_PEER=\"$1\""),
            0o700,
        );
        account
    }

    /// The account's private Bridge directory.
    pub(crate) fn state(&self) -> PathBuf {
        self.home.join(".agent-bridge")
    }

    /// The account's native store.
    pub(crate) fn store(&self) -> PathBuf {
        self.home.join("store")
    }

    /// The account's native channel socket.
    pub(crate) fn channel(&self) -> PathBuf {
        self.state().join("ch/c.sock")
    }

    /// The synthetic publisher token.
    pub(crate) fn token(&self) -> String {
        format!("synthetic-token-{}-0123456789", self.name)
    }

    /// The canonical address of the account's session.
    pub(crate) fn address(&self) -> String {
        NativeAddress::new(HOST, self.harness, self.name, SESSION)
            .unwrap()
            .to_canonical_string()
    }

    /// Reads the account's own database.
    pub(crate) fn storage(&self) -> Storage {
        Storage::open(self.state().join("db"), bridge_core::Limits::new(100)).unwrap()
    }

    /// The cookies this account's database holds for the session of `owner`.
    fn cookies(&self, owner: &Account) -> Vec<(String, Option<String>)> {
        self.storage()
            .pull_cookies(&owner.address(), SESSION)
            .unwrap()
            .into_iter()
            .map(|row| (row.producer, row.cookie))
            .collect()
    }

    /// Whether the account stores exactly `cookie` for its own session.
    fn holds(&self, cookie: &str) -> bool {
        self.cookies(self) == [("memory".to_owned(), Some(cookie.to_owned()))]
    }

    /// The newest attempt state and attempt count of an event this account sent.
    pub(crate) fn push_state(&self, event: &str) -> (String, u32) {
        let evidence = self.storage().delivery_evidence(self.name, event).unwrap();
        evidence.map_or(("none".into(), 0), |evidence| {
            (evidence.attempt_state, evidence.attempts_made)
        })
    }

    /// Publishes one Inject event from this account to the session of `to`.
    pub(crate) fn publish(&self, event: &str, to: &Account, text: &str) {
        let state = self.state();
        let output = Command::new(fixture_exe())
            .arg("publish")
            .args([state.join("core.sock"), state.join("token")])
            .args([to.address().as_str(), "inject", event, text])
            .output()
            .unwrap();
        let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(reply.get("Published").is_some(), "{reply}");
    }

    /// The Pull state the worker reports to `bridge doctor --pull`.
    fn reported_pull(&self) -> Value {
        let mut stream = UnixStream::connect(self.state().join("core.sock")).unwrap();
        let request = json!({"op": "counts", "token": format!("operator-{}", self.token())});
        writeln!(stream, "{request}").unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert!(reply["Counts"].is_object(), "{reply}");
        let daemon = &reply["Counts"]["daemon"];
        assert_eq!(daemon["system"], true, "{reply}");
        daemon["pull"].clone()
    }

    /// Runs one real `bridge-hook --pull-gen` prompt and returns its context.
    fn prompt(&self, harness: &mut Harnessed, generation: u64) -> String {
        let script = self.home.join(format!("hook-{generation}"));
        write(
            &script,
            &format!(
                "#!/bin/sh\nexport HOME='{home}' XDG_STATE_HOME='{home}/xdg'\nexec '{}' \"$1\" \"$2\" --pull-gen {generation}\n",
                hook_exe().display(),
                home = self.home.display(),
            ),
            0o700,
        );
        let reply = harness.cmd(json!({
            "cmd": "hook",
            "bin": script,
            "socket": self.channel(),
            "harness": Harness::CLAUDE_CODE.as_str(),
            "payload": {"hook_event_name": "UserPromptSubmit", "session_id": SESSION},
        }));
        assert_eq!(reply["status"], 0, "{reply}");
        assert_eq!(reply["stderr"], "", "{reply}");
        let stdout = reply["stdout"].as_str().unwrap();
        if stdout.is_empty() {
            return String::new();
        }
        let output: Value = serde_json::from_str(stdout).unwrap();
        output["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    /// Plays one raw deliver prompt whose producer answers `item` with the
    /// cookie of the same text; `extra` overrides scenario fields.
    fn exchange(&self, mut harness: Harnessed, item: &str, extra: Value) -> Exchange {
        let mut scenario = json!({
            "payload": {"hook_event_name": "UserPromptSubmit", "session_id": SESSION},
            "generation": 12,
            "item": item,
            "cookie": item,
        });
        for (key, value) in extra.as_object().unwrap() {
            scenario[key] = value.clone();
        }
        let channel = self.channel();
        for name in ["held", "go", "result"] {
            let _ = std::fs::remove_file(channel.with_extension(name));
        }
        std::fs::write(channel.with_extension("scenario"), scenario.to_string()).unwrap();
        let peer = self.home.join("peer");
        let socket = channel.clone();
        let thread = std::thread::spawn(move || {
            let reply = harness.cmd(json!({
                "cmd": "hook", "bin": peer, "socket": socket,
                "harness": Harness::CLAUDE_CODE, "payload": {},
            }));
            assert_eq!(reply["status"], 0, "{reply}");
            let result = std::fs::read(socket.with_extension("result")).unwrap();
            (harness, serde_json::from_slice(&result).unwrap())
        });
        Exchange { channel, thread }
    }
}

/// One raw exchange running in the background.
struct Exchange {
    /// The channel socket, next to which its marker files live.
    channel: PathBuf,
    /// Yields the harness back with the recorded replies.
    thread: JoinHandle<(Harnessed, Value)>,
}

impl Exchange {
    /// Waits until the peer holds at its phase and returns the line it received.
    fn held(&self) -> Value {
        let held = self.channel.with_extension("held");
        assert!(eventually(20_000, || held.exists()), "the peer never held");
        serde_json::from_slice(&std::fs::read(held).unwrap()).unwrap()
    }

    /// Lets a held peer continue and returns its harness and replies.
    fn finish(self) -> (Harnessed, Value) {
        std::fs::write(self.channel.with_extension("go"), "").unwrap();
        self.thread.join().unwrap()
    }
}

/// Hooks a queued Push may need: the coordinator hands a hook no frame while its
/// scheduler is looking at the same recipient, and the Push waits for the next.
const PUSH_HOOKS: usize = 20;

/// The context of a raw `inject` reply; empty for any other reply.
fn context(reply: &Value) -> String {
    let Some(stdout) = reply["stdout"].as_str() else {
        return String::new();
    };
    let stdout: Value = serde_json::from_str(stdout).unwrap();
    stdout["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// A Pull file with one `memory` producer for `UserPromptSubmit`.
fn pull_file(generations: &str, producer: &Path) -> String {
    format!(
        r#"version = 1
{generations}
[harness.claude-code]
events = ["UserPromptSubmit"]
host_timeout_ms = {{ UserPromptSubmit = 9000 }}
[[producer]]
name = "memory"
order = 10
events = ["UserPromptSubmit"]
fields = ["session_id"]
deadline_ms = 2500
max_bytes = 4096
argv.claude-code = ["{}"]
"#,
        producer.display()
    )
}

/// Both modes, as during a staged rollout.
const BOTH: &str = "deliver_generations = [12]\nshadow_generations = [11]";

/// A running unit: the coordinator and one worker process per account.
pub(crate) struct Unit {
    /// Root of every account's files (removed last).
    root: TempDir,
    /// The accounts.
    pub(crate) accounts: [Account; 2],
    /// The coordinator; `None` while the unit is down.
    coordinator: Option<FixtureCoordinator>,
    /// Current service generation.
    generation: u64,
}

impl Unit {
    /// Starts Claude Code accounts `a` and `b` with their Pull files.
    fn start(pull: impl Fn(&Path) -> [String; 2]) -> Unit {
        let root = TempDir::new("system");
        std::fs::set_permissions(&root.0, std::fs::Permissions::from_mode(0o700)).unwrap();
        let [first, second] = pull(&root.0);
        let harness = Harness::CLAUDE_CODE;
        let accounts = [
            Account::create(&root.0, 2001, "a", harness, Some(&first)),
            Account::create(&root.0, 2002, "b", harness, Some(&second)),
        ];
        Self::over(root, accounts)
    }

    /// Starts accounts `a` and `b` of these harnesses with the message route
    /// and without Pull.
    pub(crate) fn start_messaging([first, second]: [Harness; 2]) -> Unit {
        let root = TempDir::new("system");
        std::fs::set_permissions(&root.0, std::fs::Permissions::from_mode(0o700)).unwrap();
        let accounts = [
            Account::create(&root.0, 2001, "a", first, None),
            Account::create(&root.0, 2002, "b", second, None),
        ];
        Self::over(root, accounts)
    }

    /// Runs the first generation over prepared accounts.
    fn over(root: TempDir, accounts: [Account; 2]) -> Unit {
        let mut unit = Unit {
            root,
            accounts,
            coordinator: None,
            generation: 0,
        };
        unit.up();
        unit
    }

    /// Starts one new generation over the same files, or waits for the accounts
    /// a running one is replacing.
    pub(crate) fn up(&mut self) {
        self.up_while(|_| {});
    }

    /// Like [`Unit::up`]; `during` runs beside a new start with the PIDs of its
    /// first workers.
    pub(crate) fn up_while(&mut self, during: impl FnOnce(&[u32])) {
        if self.coordinator.is_none() {
            self.start_generation();
            let unit = self.coordinator.as_ref().unwrap();
            let pids = || {
                self.accounts
                    .each_ref()
                    .map(|account| unit.pid(account.uid))
            };
            assert!(eventually(10_000, || pids().iter().all(|&pid| pid != 0)));
            during(&pids());
        }
        assert!(eventually(60_000, || self.ready()), "{}", self.log());
    }

    /// Starts the coordinator, whose supervisors start one worker per account.
    fn start_generation(&mut self) {
        self.generation += 1;
        let generation = self.generation;
        let log = std::fs::File::options()
            .create(true)
            .append(true)
            .open(self.root.0.join("unit.log"))
            .unwrap();
        let accounts = self.accounts.iter().map(|account| {
            let state = account.state();
            let home = account.home.clone();
            let log = log.try_clone().unwrap();
            let arguments = json!({
                "daemon": state.join("daemon.toml"),
                "interfaces": state.join("interfaces.toml"),
                "database": state.join("db"),
                "generation": generation,
            });
            let launch = move || {
                let (coordinator, worker) = UnixStream::pair().unwrap();
                let mut command = ChildGuard::command(std::env::current_exe().unwrap());
                command
                    .args(["--exact", &exact_test("system_deliver_worker_process")])
                    .arg("--nocapture")
                    .env("HOME", &home)
                    .env("BRIDGE_SYSTEM_TEST_WORKER", arguments.to_string())
                    .stdin(Stdio::from(OwnedFd::from(worker)))
                    .stdout(Stdio::null())
                    .stderr(log.try_clone().unwrap())
                    .process_group(0);
                (command.spawn().unwrap(), coordinator)
            };
            FixtureAccount {
                uid: account.uid,
                host: HOST.into(),
                harness: account.harness.as_str().into(),
                namespace: account.name.into(),
                launch: Box::new(launch),
            }
        });
        let accounts = accounts.collect();
        self.coordinator = Some(FixtureCoordinator::start(generation, accounts));
    }

    /// SIGKILLs every worker with its relay and ends the coordinator, as a dying
    /// unit does.
    pub(crate) fn kill(&mut self) {
        self.coordinator = None;
        for account in &self.accounts {
            let relay = account.state().join("relay.sock");
            assert!(eventually(10_000, || UnixStream::connect(&relay).is_err()));
        }
    }

    /// Closes the link of account `a`; see [`Unit::cut_link_of`].
    fn cut_link(&mut self) {
        self.cut_link_of(0);
    }

    /// Closes the link of one account and waits until its worker is gone. The
    /// service and the other account's worker stay.
    pub(crate) fn cut_link_of(&mut self, index: usize) {
        let before = [0, 1].map(|index| self.pid(index));
        let coordinator = self.coordinator.as_ref().unwrap();
        coordinator.disconnect(self.accounts[index].uid);
        assert!(eventually(10_000, || self.pid(index) != before[index]));
        assert_eq!(self.pid(1 - index), before[1 - index], "{}", self.log());
        assert!(!self.failed());
    }

    /// Stops the unit in order, as systemd does.
    pub(crate) fn stop(&mut self) -> Result<(), String> {
        self.coordinator.take().unwrap().stop()
    }

    /// Whether the whole service has failed.
    pub(crate) fn failed(&self) -> bool {
        self.coordinator.as_ref().unwrap().failed()
    }

    /// Whether every account serves.
    pub(crate) fn ready(&self) -> bool {
        self.coordinator.as_ref().unwrap().ready()
    }

    /// Whether one account serves.
    pub(crate) fn serving(&self, index: usize) -> bool {
        let coordinator = self.coordinator.as_ref().unwrap();
        coordinator.serving(self.accounts[index].uid)
    }

    /// The current or last worker process of one account.
    pub(crate) fn pid(&self, index: usize) -> u32 {
        let coordinator = self.coordinator.as_ref().unwrap();
        coordinator.pid(self.accounts[index].uid)
    }

    /// Sends `signal` to the worker process of one account.
    pub(crate) fn signal(&self, index: usize, signal: &str) {
        let pid = self.pid(index).to_string();
        let status = Command::new("/bin/kill").args([signal, &pid]).status();
        assert!(status.unwrap().success());
    }

    /// Everything the workers logged.
    pub(crate) fn log(&self) -> String {
        std::fs::read_to_string(self.root.0.join("unit.log")).unwrap_or_default()
    }
}

/// Writes a producer that logs each request and answers its account's `item`
/// with the cookie `item`, or `empty` in the same context.
fn producer(root: &Path, item: &str) -> PathBuf {
    let path = root.join(format!("producer-{item}"));
    let log = root.join(format!("requests-{item}"));
    let script = r#"#!/bin/sh
IFS= read -r line || exit 1
printf '%s\n' "$line" >> '@LOG@'
rest=${line#*'"request_id":"'}
id=${rest%%'"'*}
case "$line" in
  *'"same_context":true'*) body='"status":"empty"' ;;
  *) body='"status":"ok","items":[{"kind":"memory.brief","text":"@ITEM@"}],"cookie":"@ITEM@"' ;;
esac
printf '{"protocol":"bridge.pull.v1","request_id":"%s",%s,"diag":{"code":"ok","ms":1}}\n' "$id" "$body"
"#;
    let script = script
        .replace("@LOG@", &log.to_string_lossy())
        .replace("@ITEM@", item);
    write(&path, &script, 0o700);
    path
}

/// The requests a [`producer`] received.
fn requests(root: &Path, item: &str) -> Vec<Value> {
    std::fs::read_to_string(root.join(format!("requests-{item}")))
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// Through the real hook, every account gets its own item ahead of a Push that
/// another account published, then nothing while its context stays the same;
/// cookies live only in the owning account's database. A shadow generation on
/// the same channel asks separately and delivers only Push. After a unit
/// restart the stored cookie is offered as another context and the item is
/// delivered again, while the confirmed Push is not.
#[test]
fn accounts_deliver_their_own_items_and_push_beside_shadow() {
    let mut unit =
        Unit::start(|root| ["ITEM_A", "ITEM_B"].map(|item| pull_file(BOTH, &producer(root, item))));
    let mut harnesses = [0, 1]
        .map(|index: usize| Harnessed::start(Harness::CLAUDE_CODE, &unit.accounts[index].store()));
    let root = unit.root.0.clone();
    for (index, item) in ["ITEM_A", "ITEM_B"].into_iter().enumerate() {
        let (own, other) = (&unit.accounts[index], &unit.accounts[1 - index]);
        let harness = &mut harnesses[index];
        assert_eq!(own.reported_pull(), "deliver");
        let push = format!("PUSH_FOR_{}", own.name);
        other.publish("push", own, &push);

        // Shadow first: the plan leaves the reply to Push alone.
        let shadow = (0..PUSH_HOOKS)
            .map(|_| own.prompt(harness, 11))
            .find(|context| !context.is_empty())
            .unwrap_or_else(|| panic!("no Push: {}", unit.log()));
        assert!(shadow.contains(&push), "{shadow}");
        assert!(!shadow.contains("ITEM_"), "{shadow}");
        assert!(eventually(10_000, || {
            other.push_state("push") == ("hook_submitted".to_owned(), 1)
        }));
        assert!(own.cookies(own).is_empty());

        other.publish("second", own, "SECOND");
        let mut delivered = own.prompt(harness, 12);
        assert!(delivered.starts_with(item), "{delivered}");
        assert!(eventually(10_000, || own.holds(item)));
        for _ in 0..PUSH_HOOKS {
            if delivered.contains("SECOND") {
                break;
            }
            delivered += &own.prompt(harness, 12);
        }
        assert_eq!(delivered.matches("SECOND").count(), 1, "{delivered}");
        assert_eq!(delivered.matches("ITEM_").count(), 1, "{delivered}");
        assert!(other.cookies(own).is_empty());
        assert_eq!(own.prompt(harness, 12), "");

        let seen = requests(&root, item);
        assert_eq!(seen[0]["mode"], "shadow");
        let first = seen.iter().find(|request| request["mode"] == "deliver");
        assert!(first.unwrap().get("last_delivered").is_none(), "{seen:?}");
        let last = seen.last().unwrap();
        assert_eq!(last["last_delivered"]["cookie"], item);
        assert_eq!(last["last_delivered"]["same_context"], true);
        assert_eq!(last["actor"]["address"], own.address());
    }

    unit.kill();
    unit.up();
    for (index, item) in ["ITEM_A", "ITEM_B"].into_iter().enumerate() {
        let own = &unit.accounts[index];
        assert_eq!(own.prompt(&mut harnesses[index], 12), item);
        let request = requests(&root, item).pop().unwrap();
        assert_eq!(request["last_delivered"]["cookie"], item);
        assert_eq!(request["last_delivered"]["same_context"], false);
    }
}

/// Ends the unit while the hook of account `a` is at one phase of its exchange.
type Cut = fn(&mut Unit);

/// A link lost or a worker killed while the hook runs its producers delivers
/// nothing and reserves nothing: the cookie stays and Push waits for the next
/// unit, which delivers both exactly once. Cut after the reply was written but
/// before `flushed`, the cookie also stays, so the item comes again, while the
/// Push it carried becomes `outcome_unknown` and is never sent twice.
#[test]
fn a_cut_at_each_phase_never_loses_or_repeats() {
    let mut unit = Unit::start(|_| {
        let file = pull_file(BOTH, Path::new("/usr/bin/env"));
        [file.clone(), file]
    });
    let cuts: [(&str, Cut); 2] = [("link", Unit::cut_link), ("kill", Unit::kill)];
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &unit.accounts[0].store());
    let (back, first) = unit.accounts[0]
        .exchange(harness, "base", json!({"repeat": true}))
        .finish();
    harness = back;
    assert_eq!(context(&first["second"]), "base", "{first}\n{}", unit.log());
    assert!(eventually(10_000, || unit.accounts[0].holds("base")));
    let mut kept = "base".to_owned();
    for (name, cut) in cuts {
        for phase in ["plan", "reply"] {
            let case = format!("{name}-{phase}");
            let push = format!("push-{case}");
            unit.accounts[1].publish(&push, &unit.accounts[0], &push);
            let mut running = unit.accounts[0].exchange(harness, &case, json!({"hold": phase}));
            for _ in 0..PUSH_HOOKS {
                let received = running.held();
                if phase == "plan" || context(&received).contains(&push) {
                    break;
                }
                let (back, _) = running.finish();
                assert!(eventually(10_000, || unit.accounts[0].holds(&case)));
                kept = case.clone();
                running = unit.accounts[0].exchange(back, &case, json!({"hold": phase}));
            }
            running.held();
            cut(&mut unit);
            let (back, result) = running.finish();
            harness = back;
            let handed = context(&result["second"]);
            if phase == "plan" {
                assert_eq!(handed, "", "{case}: {result}");
            } else {
                assert!(handed.starts_with(&case), "{case}: {result}");
                assert!(handed.contains(&push), "{case}: {result}");
            }
            assert!(unit.accounts[0].holds(&kept), "{case}");

            unit.up();
            let after = format!("after-{case}");
            let (back, result) = unit.accounts[0]
                .exchange(harness, &after, json!({}))
                .finish();
            harness = back;
            let request = &result["first"]["pulls"][0]["request"];
            assert_eq!(request["last_delivered"]["cookie"], kept, "{case}");
            assert_eq!(request["last_delivered"]["same_context"], false, "{case}");
            let mut handed = context(&result["second"]);
            assert!(handed.starts_with(&after), "{case}: {result}");
            for _ in 0..PUSH_HOOKS {
                if phase == "reply" || handed.contains(&push) {
                    break;
                }
                let next = unit.accounts[0].exchange(harness, &after, json!({}));
                let (back, result) = next.finish();
                harness = back;
                handed = context(&result["second"]);
            }
            assert_eq!(
                handed.contains(&push),
                phase == "plan",
                "{case}: {handed}\n{}",
                unit.log()
            );
            let expected = if phase == "plan" {
                "hook_submitted"
            } else {
                // Uncertain until its hand-off deadline; never handed again.
                "invoking"
            };
            assert!(
                eventually(10_000, || {
                    unit.accounts[1].push_state(&push) == (expected.to_owned(), 1)
                }),
                "{case}: {:?}",
                unit.accounts[1].push_state(&push)
            );
            assert!(
                eventually(10_000, || unit.accounts[0].holds(&after)),
                "{case}"
            );
            kept = after;
        }
    }
    // The product maintenance past that deadline retains the uncertainty.
    unit.kill();
    let later = bridge_core::service::current_unix_millis() + 120_000;
    let sender = &unit.accounts[1];
    sender.storage().run_maintenance(later).unwrap();
    for (name, _) in cuts {
        let state = sender.push_state(&format!("push-{name}-reply"));
        assert_eq!(state, ("outcome_unknown".to_owned(), 1), "{name}");
    }
}

/// A unit fenced for shutdown between plan and completion delivers no item,
/// writes no cookie and reserves no Push, while its links are still up.
#[test]
fn a_fence_before_completion_delivers_nothing() {
    let mut unit = Unit::start(|_| {
        let file = pull_file(BOTH, Path::new("/usr/bin/env"));
        [file.clone(), file]
    });
    let harness = Harnessed::start(Harness::CLAUDE_CODE, &unit.accounts[0].store());
    unit.accounts[1].publish("push", &unit.accounts[0], "PUSH");
    let running = unit.accounts[0].exchange(harness, "fenced", json!({"hold": "plan"}));
    running.held();
    assert!(unit.coordinator.as_ref().unwrap().quiesce());
    let (mut harness, result) = running.finish();
    assert_eq!(result["second"]["result"], "ok", "{result}");
    assert!(unit.accounts[0].cookies(&unit.accounts[0]).is_empty());
    assert_eq!(unit.accounts[1].push_state("push").1, 0);
    unit.kill();
    unit.up();
    let next = unit.accounts[0].exchange(harness, "next", json!({}));
    (harness, _) = next.finish();
    assert!(eventually(10_000, || unit.accounts[0].holds("next")));
    drop(harness);
}

/// An unusable Pull file turns Pull off for its account alone: that account
/// still delivers Push and says so, and the other account delivers its items.
#[test]
fn a_bad_pull_file_disables_pull_for_its_account_only() {
    let unit = Unit::start(|root| {
        [
            pull_file(BOTH, &producer(root, "ITEM_A")),
            pull_file(BOTH, &root.join("missing-producer")),
        ]
    });
    let [good, bad] = &unit.accounts;
    assert!(unit.log().contains("pull_config_invalid"), "{}", unit.log());
    assert_eq!(good.reported_pull(), "deliver");
    assert_eq!(bad.reported_pull(), "off");
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &good.store());
    assert_eq!(good.prompt(&mut harness, 12), "ITEM_A");
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &bad.store());
    good.publish("push", bad, "PUSH_ONLY");
    let context = (0..PUSH_HOOKS)
        .map(|_| bad.prompt(&mut harness, 12))
        .find(|context| !context.is_empty())
        .unwrap_or_else(|| panic!("no Push: {}", unit.log()));
    assert!(context.contains("PUSH_ONLY"), "{context}");
    assert!(!context.contains("ITEM_"), "{context}");
}
