//! Context delivery into OpenCode: Bridge's real plugin in a stand-in host
//! process, the real `bridge-hook` and the real daemon, with a synthetic Pull
//! producer. The joint test at the end uses the real Agent LSP instead; it is
//! ignored by default (see `docs/qualification.md`).

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use crate::common;

use bridge_core::dispatch::AttemptState;
use bridge_core::{Limits, Storage};
use common::*;
use serde_json::{Value, json};

/// Pull generation offered by the plugin.
const GENERATION: u64 = 5;
/// Host timeout of both context points, in milliseconds.
const HOST_TIMEOUT_MS: u64 = 15_000;
/// Publisher credential of the synthetic push source.
const TOKEN: &str = "synthetic-opencode-publisher-token";

/// The Node.js executable of the test environment.
fn node() -> PathBuf {
    PathBuf::from(std::env::var_os("BRIDGE_TEST_NODE").expect("BRIDGE_TEST_NODE required"))
        .canonicalize()
        .unwrap()
}

/// A file of `tests/fixtures`.
fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// Bridge's own OpenCode plugin.
fn bridge_plugin() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("plugins/opencode/index.js")
}

/// Creates or replaces a private file.
fn write(path: &Path, text: &str) {
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(text.as_bytes())
        .unwrap();
}

/// Installs a synthetic Pull producer in `dir` and returns its path. Bridge runs
/// producers only from directories nobody else can change, which the directory
/// of the test's Node.js may not be, as with Homebrew.
fn producer(dir: &Path) -> String {
    let path = dir.join("producer");
    let script = format!(
        "#!/bin/sh\nexec '{}' '{}' \"$@\"\n",
        node().display(),
        fixture("pull_producer.mjs").display()
    );
    write(&path, &script);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    path.to_str().unwrap().to_owned()
}

/// A Bridge installation for OpenCode sessions under one private directory.
struct Bridge {
    /// Everything of the test; removed at the end.
    dir: TempDir,
    /// The running daemon.
    daemon: ChildGuard,
}

impl Bridge {
    /// Starts a daemon in `dir` whose only producer runs `argv` after every tool
    /// and prompt event in `events`, with `deadline_ms`.
    fn start(dir: TempDir, argv: &[&str], events: &[&str], deadline_ms: u64) -> Bridge {
        let root = dir.0.display();
        let channel = dir.0.join("ch/c.sock");
        bridge_adapters::server::private_directory(&dir.0.join("ch")).unwrap();
        bridge_adapters::server::private_directory(&dir.0.join("os")).unwrap();
        // One producer per event kind: only tool events take a tool list.
        let producers: String = events
            .iter()
            .map(|event| {
                let tools = match *event {
                    "PostToolUse" => "tools.opencode = [\"*\"]\n",
                    _ => "",
                };
                format!(
                    "[[producer]]\nname = \"probe-{}\"\norder = 1\nevents = [\"{event}\"]\n\
                     roles = [\"root\", \"child\"]\n{tools}\
                     fields = [\"session_id\", \"tool_name\", \"tool_use_id\"]\n\
                     deadline_ms = {deadline_ms}\nmax_bytes = 8192\nargv.opencode = {}\n",
                    event.to_lowercase(),
                    json!(argv),
                )
            })
            .collect();
        write(
            &dir.0.join("pull.toml"),
            &format!(
                "version = 1\ndeliver_generations = [{GENERATION}]\nshadow_generations = []\n\
                 budget_bytes = 16384\n[harness.opencode]\n\
                 events = [\"UserPromptSubmit\", \"PostToolUse\"]\n\
                 host_timeout_ms = {{ UserPromptSubmit = {HOST_TIMEOUT_MS}, PostToolUse = {HOST_TIMEOUT_MS} }}\n{producers}"
            ),
        );
        write(
            &dir.0.join("bridge.toml"),
            &format!(
                r#"database = "{root}/b.db"
socket = "{root}/core.sock"
[limits]
max_admitted_events = 100
[[grant]]
token = "{TOKEN}"
publisher = "{PUBLISHER}"
recipients = ["{HOST}/opencode/opencode-lab/root", "{HOST}/opencode/opencode-lab/child"]
kinds = ["bridge.probe"]
modes = ["inject"]
policies = ["keep_all"]
[pull]
config = "{root}/pull.toml"
[adapters]
channel = "{channel}"
host_id = "{HOST}"
[[adapters.harnesses]]
harness = "OpenCode"
namespace = "opencode-lab"
inject = true
message = true
executable_markers = ["{node}"]
"#,
                channel = channel.display(),
                node = node().display(),
            ),
        );
        write(&dir.0.join("publisher.token"), TOKEN);
        // The sessions' working directory, a repository of its own.
        std::fs::create_dir_all(dir.0.join("repo/.git")).unwrap();
        let daemon = Bridge::daemon(&dir.0);
        Bridge { dir, daemon }
    }

    /// Runs the daemon configured in `dir` and waits until it accepts hooks.
    fn daemon(dir: &Path) -> ChildGuard {
        let log = std::fs::File::create(dir.join("daemon.log")).unwrap();
        let daemon = spawn_native_daemon(&dir.join("bridge.toml"), Stdio::from(log));
        let log = || std::fs::read_to_string(dir.join("daemon.log")).unwrap_or_default();
        assert!(
            eventually(10_000, || log().contains("native_daemon_started")
                && dir.join("ch/c.sock").exists()),
            "{}",
            log()
        );
        daemon
    }

    /// Everything the daemon logged.
    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.0.join("daemon.log")).unwrap_or_default()
    }

    /// The options of Bridge's plugin with context delivery enabled.
    fn plugin(&self) -> Value {
        json!({"path": bridge_plugin(), "options": {
            "channel": self.dir.0.join("ch/c.sock"),
            "hookCommand": hook_exe(),
            "inject": {"timeoutMs": HOST_TIMEOUT_MS, "pullGeneration": GENERATION},
        }})
    }

    /// Queues one inject event for `session`.
    fn publish(&self, session: &str, event_id: &str, payload: &str) {
        let output = Command::new(fixture_exe())
            .arg("publish")
            .arg(self.dir.0.join("core.sock"))
            .arg(self.dir.0.join("publisher.token"))
            .arg(format!("{HOST}/opencode/opencode-lab/{session}"))
            .args(["inject", event_id, payload])
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("Published"),
            "publish failed: {output:?}"
        );
    }

    /// Stops the daemon and returns the final state of `event_id`'s attempt.
    fn stop_and_read(&mut self, event_id: &str) -> AttemptState {
        self.daemon.kill_and_wait();
        let limits: Limits = serde_json::from_value(json!({"max_admitted_events": 100})).unwrap();
        Storage::open(self.dir.0.join("b.db"), limits)
            .unwrap()
            .latest_attempt(PUBLISHER, event_id)
            .unwrap()
            .unwrap()
            .state
    }
}

/// The stand-in OpenCode process; requests may overlap.
struct Host {
    /// The process; killed when the test ends.
    _child: ChildGuard,
    /// Request lines.
    stdin: ChildStdin,
    /// Reply lines.
    stdout: BufReader<ChildStdout>,
    /// Requests sent so far.
    sent: u64,
}

impl Host {
    /// Starts OpenCode `version` for `dir/repo`, whose child session `child`
    /// belongs to `root`, with `plugins` in registration order and extra `env`.
    fn start(dir: &Path, version: &str, plugins: &[Value], env: &[(&str, &Path)]) -> Host {
        let config = json!({
            "version": version, "directory": dir.join("repo"),
            "children": {"child": "root"}, "plugins": plugins,
        });
        let mut command = ChildGuard::command(node());
        command
            .arg(fixture("opencode_host.mjs"))
            .arg(config.to_string())
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("OPENCODE_DB", dir.join("os/opencode.db"))
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        let mut child = ChildGuard::spawn(command);
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Host {
            _child: child,
            stdin,
            stdout,
            sent: 0,
        }
    }

    /// Sends `requests` together and returns their replies in request order.
    fn run(&mut self, requests: &[Value]) -> Vec<Value> {
        let first = self.sent;
        for request in requests {
            let mut request = request.clone();
            request["n"] = json!(self.sent);
            self.sent += 1;
            writeln!(self.stdin, "{request}").unwrap();
        }
        let mut replies = vec![Value::Null; requests.len()];
        for _ in requests {
            let mut line = String::new();
            self.stdout.read_line(&mut line).unwrap();
            let reply: Value = serde_json::from_str(&line).expect(&line);
            assert!(reply.get("error").is_none(), "{reply}");
            let at = usize::try_from(reply["n"].as_u64().unwrap() - first).unwrap();
            replies[at] = reply;
        }
        replies
    }

    /// The text the model reads from the result of each of `calls`.
    fn results(&mut self, calls: &[Value]) -> Vec<String> {
        self.run(calls)
            .iter()
            .map(|reply| {
                let content = reply["result"]["content"].as_array().unwrap();
                assert_eq!(content.len(), 1, "{reply}");
                content[0]["text"].as_str().unwrap().to_owned()
            })
            .collect()
    }
}

/// One tool call of `session`.
fn call(session: &str, id: &str) -> Value {
    json!({"op": "tool", "session": session, "id": id, "tool": "bash"})
}

/// Pull and Push context reach the model's own tool result or prompt exactly
/// once, for overlapping calls, root and child, and Bridge records the
/// confirmed hand-off. Calls nested in code mode stay untouched.
#[test]
fn opencode_receives_context_at_both_points() {
    for version in ["2.3.0", "2.6.6"] {
        let dir = TempDir::new("oc-ctx");
        let producer = producer(&dir.0);
        let events = ["UserPromptSubmit", "PostToolUse"];
        let mut bridge = Bridge::start(dir, &[&producer], &events, 10_000);
        let mut host = Host::start(&bridge.dir.0, version, &[bridge.plugin()], &[]);

        let prompt = json!({"op": "prompt", "session": "root", "id": "m1", "text": "user text"});
        let prompt = host.run(&[prompt]).remove(0)["prompt"].take();
        assert_eq!(prompt["text"], "user text");
        let uri = prompt["files"][0]["uri"].as_str().unwrap();
        // base64 of `PULL[root prompt root]`
        assert_eq!(
            uri,
            "data:text/plain;base64,UFVMTFtyb290IHByb21wdCByb290XQ=="
        );

        let calls = [call("root", "a"), call("root", "b"), call("child", "c")];
        assert_eq!(
            host.results(&calls),
            [
                "NATIVE\n\nPULL[root a root]",
                "NATIVE\n\nPULL[root b root]",
                "NATIVE\n\nPULL[child c child]",
            ]
        );

        bridge.publish("root", "push-1", "PUSHED");
        let pushed = host.results(&[call("root", "d")]).remove(0);
        assert!(
            pushed.starts_with("NATIVE\n\nPULL[root d root]\n\n"),
            "{pushed}"
        );
        assert_eq!(pushed.matches("PUSHED").count(), 1, "{pushed}");
        assert_eq!(
            host.results(&[call("root", "e")]),
            ["NATIVE\n\nPULL[root e root]"]
        );

        let mut nested = call("root", "f");
        nested["codemode"] = json!(true);
        assert_eq!(host.results(&[nested]), ["NATIVE"]);

        assert_eq!(bridge.stop_and_read("push-1"), AttemptState::HookSubmitted);
        assert!(
            !bridge.log().contains("pull_unconfirmed"),
            "{}",
            bridge.log()
        );
        // Bridge down: the call completes unchanged.
        assert_eq!(host.results(&[call("root", "g")]), ["NATIVE"]);
    }
}

/// A producer that never answers costs only its own call its context, no later
/// than the producer deadline allows; an overlapping call is not delayed.
#[test]
fn opencode_call_survives_a_producer_timeout() {
    let dir = TempDir::new("oc-slow");
    let producer = producer(&dir.0);
    let bridge = Bridge::start(dir, &[&producer], &["PostToolUse"], 5_000);
    let mut host = Host::start(&bridge.dir.0, "2.6.6", &[bridge.plugin()], &[]);
    let started = Instant::now();
    assert_eq!(
        host.results(&[call("root", "slow"), call("root", "fast")]),
        ["NATIVE", "NATIVE\n\nPULL[root fast root]"]
    );
    let took = started.elapsed();
    assert!(
        took >= Duration::from_secs(5) && took < Duration::from_millis(HOST_TIMEOUT_MS),
        "{took:?}"
    );
}

/// Agent LSP's own daemon and command with its scripted language server.
struct Lsp {
    /// Checkout, for its plugin.
    root: PathBuf,
    /// Home directory of the sessions; the product home is below it.
    home: PathBuf,
    /// The daemon.
    daemon: ChildGuard,
}

impl Lsp {
    /// The copy of `program` below `home`. Bridge runs producers only from
    /// directories nobody else can change, which a build directory may not be.
    fn program(home: &Path, program: &str) -> PathBuf {
        home.join("bin").join(program)
    }

    /// Copies the debug build of the checkout `root` below `home`.
    fn install(root: &Path, home: &Path) {
        bridge_adapters::server::private_directory(&home.join("bin")).unwrap();
        for name in ["agent-lsp", "agent-lsp-fake-server"] {
            let copy = Lsp::program(home, name);
            std::fs::copy(root.join("target/debug").join(name), &copy).unwrap();
            std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    /// Starts the daemon under `home` with the delivery `mode` and a language
    /// server that answers after `delay_ms`.
    fn start(root: &Path, home: &Path, mode: &str, delay_ms: u64) -> Lsp {
        let product = home.join(".agent-lsp");
        std::fs::create_dir_all(&product).unwrap();
        let server = Lsp::program(home, "agent-lsp-fake-server");
        write(
            &product.join("config.toml"),
            &format!(
                "budgets = {{ warm = \"4s\", cold = \"8s\" }}\n[delivery]\nmode = \"{mode}\"\n\
                 [servers.rust]\nenabled = false\n[servers.python]\n\
                 command = [{server:?}, \"--mode\", \"pull\", \"--delay-ms\", \"{delay_ms}\"]\n"
            ),
        );
        let mut command = ChildGuard::command(Lsp::program(home, "agent-lsp"));
        command
            .arg("daemon")
            .env_clear()
            .env("HOME", home)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let daemon = ChildGuard::spawn(command);
        let lsp = Lsp {
            root: root.to_owned(),
            home: home.to_owned(),
            daemon,
        };
        assert!(eventually(10_000, || lsp.status().is_some()), "agent-lsp");
        lsp
    }

    /// The daemon's own status, once it serves.
    fn status(&self) -> Option<Value> {
        let output = Command::new(Lsp::program(&self.home, "agent-lsp"))
            .args(["status", "--json"])
            .env_clear()
            .env("HOME", &self.home)
            .output()
            .unwrap();
        output
            .status
            .success()
            .then(|| serde_json::from_slice(&output.stdout).unwrap())
    }

    /// Results waiting for delivery in all sessions.
    fn queued(&self) -> u64 {
        let status = self.status().unwrap();
        let sessions = status["sessions"].as_array().unwrap();
        sessions
            .iter()
            .map(|session| session["pending"].as_u64().unwrap())
            .sum()
    }

    /// The options of Agent LSP's plugin, which has no delivery setting.
    fn plugin(&self) -> Value {
        json!({"path": self.root.join("plugins/opencode/index.js"), "options": {}})
    }

    /// Sends `signal` to the daemon.
    fn signal(&self, signal: &str) {
        let sent = Command::new("kill")
            .args([signal, &self.daemon.id().to_string()])
            .status()
            .unwrap();
        assert!(sent.success());
    }
}

/// An edit of `file` below the repository that introduces the error `code`.
fn edit(dir: &Path, session: &str, id: &str, file: &str, code: &str) -> Value {
    json!({
        "op": "tool", "session": session, "id": id, "tool": "write", "input": {"path": file},
        "write": {"path": dir.join("repo").join(file), "content": format!("x = 1  # ERR({code})\n")},
    })
}

/// Asserts that `result` carries one diagnostic block with exactly `codes`.
#[track_caller]
fn assert_block(result: &str, codes: &[&str]) {
    assert!(result.starts_with("NATIVE\n\n"), "{result}");
    assert_eq!(result.matches("<agent-lsp new=").count(), 1, "{result}");
    assert_eq!(result.matches(" error[").count(), codes.len(), "{result}");
    for code in codes {
        assert!(result.contains(&format!(" error[{code}] ")), "{result}");
    }
}

/// Real Agent LSP diagnostics reach the result of the edit that caused them
/// exactly once, and only through Bridge: for either plugin order, parallel
/// edits and a child session, a producer that misses its deadline, a stopped
/// Bridge, and both settings of Agent LSP's delivery switch.
#[test]
#[ignore = "needs a debug build of the Agent LSP checkout: BRIDGE_JOINT_LSP_ROOT"]
fn opencode_joint_with_agent_lsp() {
    let Some(root) = std::env::var_os("BRIDGE_JOINT_LSP_ROOT").map(PathBuf::from) else {
        eprintln!("SKIPPED: set BRIDGE_JOINT_LSP_ROOT to an Agent LSP checkout");
        return;
    };
    for (version, lsp_first) in [("2.3.0", false), ("2.6.6", true)] {
        let lab = TempDir::new("oc-lsp");
        let dir = lab.0.clone();
        Lsp::install(&root, &dir);
        let command = Lsp::program(&dir, "agent-lsp");
        let argv = [command.to_str().unwrap(), "hook", "bridge-pull"];
        let mut bridge = Bridge::start(lab, &argv, &["PostToolUse"], 3_000);
        let read = |id: &str| call("root", id);

        // Migration: Bridge asks already, Agent LSP still leaves it to its plugin.
        let mut lsp = Lsp::start(&root, &dir, "plugin", 0);
        let mut plugins = [bridge.plugin(), lsp.plugin()];
        if lsp_first {
            plugins.reverse();
        }
        let mut host = Host::start(&dir, version, &plugins, &[]);
        let result = host.results(&[edit(&dir, "root", "p1", "p.py", "old")]);
        assert_block(&result[0], &["old"]);
        assert_eq!(host.results(&[read("p2")]), ["NATIVE"]);
        drop(host);
        lsp.daemon.kill_and_wait();

        // After the switch only Bridge delivers.
        let mut lsp = Lsp::start(&root, &dir, "bridge", 0);
        let mut host = Host::start(&dir, version, &plugins, &[]);
        let result = host.results(&[edit(&dir, "root", "e1", "a.py", "one")]);
        assert_block(&result[0], &["one"]);
        assert_eq!(host.results(&[read("r1")]), ["NATIVE"]);
        let results = host.results(&[
            edit(&dir, "root", "e2", "b.py", "two"),
            edit(&dir, "root", "e3", "c.py", "three"),
            edit(&dir, "child", "e4", "d.py", "four"),
        ]);
        for (result, code) in results.iter().zip(["two", "three", "four"]) {
            assert_block(result, &[code]);
        }
        assert_eq!(host.results(&[read("r2")]), ["NATIVE"]);

        // Bridge down: nobody else writes the result; it waits for Bridge.
        bridge.daemon.kill_and_wait();
        let result = host.results(&[edit(&dir, "root", "e5", "e.py", "five")]);
        assert_eq!(result, ["NATIVE"]);
        if lsp_first {
            assert!(eventually(5_000, || lsp.queued() == 1));
        }
        bridge.daemon = Bridge::daemon(&dir);
        std::thread::sleep(Duration::from_millis(2_100));
        let result = host.results(&[read("r3")]);
        assert_block(&result[0], &["five"]);
        assert_eq!(host.results(&[read("r4")]), ["NATIVE"]);
        drop(host);
        lsp.daemon.kill_and_wait();

        // The producer misses its deadline: the call goes on, the result waits.
        let lsp = Lsp::start(&root, &dir, "bridge", 1_500);
        let mut host = Host::start(&dir, version, &plugins, &[]);
        assert_eq!(host.results(&[read("r0")]), ["NATIVE"]);
        let result = std::thread::scope(|scope| {
            scope.spawn(|| {
                assert!(eventually(10_000, || dir.join("repo/f.py").exists()));
                std::thread::sleep(Duration::from_millis(700));
                lsp.signal("-STOP");
            });
            host.results(&[edit(&dir, "root", "e6", "f.py", "six")])
        });
        lsp.signal("-CONT");
        assert_eq!(result, ["NATIVE"]);
        assert!(eventually(10_000, || lsp.queued() == 1));
        let result = host.results(&[read("r5")]);
        assert_block(&result[0], &["six"]);
        assert_eq!(host.results(&[read("r6")]), ["NATIVE"]);
        assert!(
            !bridge.log().contains("pull_unconfirmed"),
            "{}",
            bridge.log()
        );
    }
}
