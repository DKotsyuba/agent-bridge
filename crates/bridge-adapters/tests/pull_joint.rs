//! Joint qualification of Pull with the real Memory, Run and Quota programs.
//!
//! Ignored by default and skipped unless `BRIDGE_JOINT_MEMORY`,
//! `BRIDGE_JOINT_RUN` and `BRIDGE_JOINT_QUOTA` name the three executables, so
//! ordinary test runs never depend on another repository. Everything runs on
//! synthetic state under one private directory: copies of the executables, a
//! notes workspace with its resident, a Run home with its broker and agents
//! whose native harness only sleeps, a Quota service with a synthetic
//! collector, and a Bridge daemon. No model or network is used.
//!
//! Every expectation is what the Pull documents promise or what an agent needs.
//! An expectation that a real program does not meet is marked as a known
//! failure with [`Joint::known`]: the run reports it and stays green, and fails
//! once it starts to hold, so the marker cannot outlive the mismatch.
//!
//! See `docs/qualification.md` for how to run it.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::common;

use bridge_core::{Harness, Limits, NativeAddress, Storage};
use common::*;
use serde_json::{Value, json};

const VARIABLES: [&str; 3] = [
    "BRIDGE_JOINT_MEMORY",
    "BRIDGE_JOINT_RUN",
    "BRIDGE_JOINT_QUOTA",
];
const HARNESSES: [Harness; 2] = [Harness::CLAUDE_CODE, Harness::CODEX];
const DELIVER: u64 = 12;
const SHADOW: u64 = 11;
const BUDGET: usize = 24 * 1024;
const TIMING_RUNS: usize = 20;
const TOKEN: &str = "synthetic-joint-publisher-token-01";

/// Session names; each exists once per harness.
const SESSIONS: [&str; 8] = [
    "flow", "restart", "lost", "tool", "child", "fault", "budget", "time",
];

/// Text that identifies each producer's items and the push frame in a context.
const MARKS: [(&str, &str); 7] = [
    ("brief", "Project memory brief"),
    ("counts", "Memory · atlas: tasks"),
    ("nudge", "agent-memory indexes"),
    ("run", "Active agents"),
    ("bind", "is bound"),
    ("quota", "Quota update"),
    ("push", "PUSH-"),
];

#[test]
#[ignore = "needs real producers: BRIDGE_JOINT_MEMORY, BRIDGE_JOINT_RUN, BRIDGE_JOINT_QUOTA"]
fn pull_joint_with_real_producers() {
    let producers: Vec<PathBuf> = VARIABLES
        .iter()
        .filter_map(|name| std::env::var_os(name).map(PathBuf::from))
        .collect();
    if producers.len() != VARIABLES.len() {
        eprintln!(
            "SKIPPED: set {} to the producer executables",
            VARIABLES.join(", ")
        );
        return;
    }
    let mut lab = Joint::start(&producers);
    for harness in HARNESSES {
        lab.context_flow(harness);
    }
    for harness in HARNESSES {
        lab.restart(harness);
        lab.unconfirmed(harness);
        lab.tools(harness);
        lab.child(harness);
    }
    lab.faults();
    lab.budget();
    lab.timings();
    lab.shadow();
    lab.finish();
}

/// One finished hook run.
struct Run {
    /// Injected context, empty when the hook printed none.
    context: String,
    /// Exact hook stdout.
    stdout: String,
    /// Daemon result code of each planned producer.
    codes: BTreeMap<String, String>,
    /// From just before `bridge-hook` starts until its output is collected.
    ms: f64,
}

impl Run {
    /// Names of the marks present, in the order they appear.
    fn items(&self) -> Vec<&'static str> {
        let mut found: Vec<(usize, &str)> = MARKS
            .iter()
            .filter_map(|(name, mark)| self.context.find(mark).map(|at| (at, *name)))
            .collect();
        found.sort_unstable();
        found.into_iter().map(|(_, name)| name).collect()
    }

    fn summary(&self) -> String {
        let other = if self.context.is_empty() {
            self.stdout.trim()
        } else {
            ""
        };
        format!("items={:?} codes={:?} {other}", self.items(), self.codes)
    }
}

#[derive(Clone)]
struct Session {
    harness: Harness,
    id: String,
}

impl Session {
    fn new(harness: Harness, name: &str) -> Session {
        Session {
            harness,
            id: format!("joint-{name}-{}", harness.as_str()),
        }
    }

    fn address(&self) -> String {
        let namespace = if self.harness == Harness::CODEX {
            "codex-lab"
        } else {
            "claude-lab"
        };
        NativeAddress::new(HOST, self.harness, namespace, &self.id)
            .unwrap()
            .to_canonical_string()
    }

    fn transport(&self) -> &'static str {
        transport(self.harness)
    }
}

fn transport(harness: Harness) -> &'static str {
    if harness == Harness::CODEX {
        "codex_queue"
    } else {
        "claude_uds"
    }
}

fn quote(path: &Path) -> String {
    format!("'{}'", path.display())
}

fn private(path: &Path) -> PathBuf {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .unwrap();
    path.to_path_buf()
}

fn write(path: &Path, text: &str, mode: u32) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Regular files under `root`, by path, with their bytes.
fn files(root: &Path, found: &mut BTreeMap<PathBuf, Vec<u8>>) {
    for entry in std::fs::read_dir(root).into_iter().flatten().flatten() {
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            files(&entry.path(), found);
        } else if kind.is_file() {
            found.insert(entry.path(), std::fs::read(entry.path()).unwrap());
        }
    }
}

/// Kills every process that still names `root` or works under it.
fn kill_processes_under(root: &Path) {
    let needle = root.to_string_lossy().into_owned();
    for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|p| p.parse::<u32>().ok())
        else {
            continue;
        };
        let under = std::fs::read_link(entry.path().join("cwd"))
            .is_ok_and(|cwd| cwd.starts_with(root))
            || std::fs::read(entry.path().join("cmdline"))
                .is_ok_and(|line| String::from_utf8_lossy(&line).contains(&needle));
        if under && pid != std::process::id() {
            let _ = Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .status();
        }
    }
}

/// How one daemon generation is configured.
#[derive(Clone)]
struct Setup {
    /// Run home the Run producer reads.
    run_home: PathBuf,
    /// Item byte ceilings of memory, run and quota.
    max_bytes: [usize; 3],
    budget: usize,
}

struct Joint {
    dir: TempDir,
    notes: Vec<String>,
    broken: Vec<String>,
    known: Vec<String>,
    services: Vec<(&'static str, ChildGuard)>,
    daemon: Option<ChildGuard>,
    harness: [Harnessed; 2],
    calls: u32,
}

impl Drop for Joint {
    fn drop(&mut self) {
        self.daemon = None;
        self.services.clear();
        kill_processes_under(&self.dir.0);
    }
}

impl Joint {
    fn path(&self, name: &str) -> PathBuf {
        self.dir.0.join(name)
    }

    /// A command with only private state in its environment.
    fn command(&self, program: &Path) -> Command {
        let mut command = ChildGuard::command("/usr/bin/env");
        command.arg("-i").args(self.environment()).arg(program);
        command.current_dir(self.path("work")).stdin(Stdio::null());
        command
    }

    fn environment(&self) -> Vec<String> {
        [
            ("HOME", "home"),
            ("XDG_STATE_HOME", "home/state"),
            ("XDG_CONFIG_HOME", "home/config"),
            ("XDG_DATA_HOME", "home/data"),
            ("XDG_CACHE_HOME", "home/cache"),
            ("XDG_RUNTIME_DIR", "home/runtime"),
            ("TMPDIR", "tmp"),
        ]
        .iter()
        .map(|(key, name)| format!("{key}={}", self.path(name).display()))
        // Memory then never opens its fixed conversation-archive path.
        .chain([
            "PATH=/usr/bin:/bin".into(),
            "AGENT_MEMORY_HERMETIC=1".into(),
            "GIT_CONFIG_NOSYSTEM=1".into(),
            "GIT_ATTR_NOSYSTEM=1".into(),
        ])
        .collect()
    }

    fn run_ok(&self, command: &mut Command) -> String {
        let output = command.output().expect("producer program starts");
        assert!(
            output.status.success(),
            "{command:?}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn service(&mut self, name: &'static str, mut command: Command, socket: &Path) {
        let log = std::fs::File::create(self.path(&format!("{name}.log"))).unwrap();
        command.stdout(Stdio::null()).stderr(Stdio::from(log));
        self.services.push((name, ChildGuard::spawn(command)));
        assert!(
            eventually(20_000, || socket.exists()),
            "{name} did not start: {}",
            std::fs::read_to_string(self.path(&format!("{name}.log"))).unwrap()
        );
    }

    fn stop_service(&mut self, name: &str) {
        let at = self
            .services
            .iter()
            .position(|(other, _)| *other == name)
            .unwrap();
        let (_, mut child) = self.services.remove(at);
        terminate(&mut child);
    }

    // ----- synthetic state ------------------------------------------------

    fn start(producers: &[PathBuf]) -> Joint {
        let dir = TempDir::new("joint");
        std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o700)).unwrap();
        for name in [
            "bin",
            "home",
            "tmp",
            "work",
            "project",
            "stores/claude",
            "stores/codex",
        ] {
            private(&dir.0.join(name));
        }
        for (source, name) in producers.iter().zip(["memory", "run", "quota"]) {
            let copy = dir.0.join("bin").join(name);
            std::fs::copy(source, &copy).unwrap_or_else(|error| panic!("{source:?}: {error}"));
            std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let harness = HARNESSES.map(|harness| {
            let store = if harness == Harness::CODEX {
                "stores/codex"
            } else {
                "stores/claude"
            };
            Harnessed::start(harness, &dir.0.join(store))
        });
        let mut lab = Joint {
            dir,
            notes: Vec::new(),
            broken: Vec::new(),
            known: Vec::new(),
            services: Vec::new(),
            daemon: None,
            harness,
            calls: 0,
        };
        lab.start_memory();
        lab.start_run();
        lab.start_quota();
        lab.write_wrappers();
        lab.start_daemon(&lab.setup());
        lab
    }

    fn memory(&self) -> Command {
        let mut command = self.command(&self.path("bin/memory"));
        command
            .current_dir(self.path("project"))
            .arg("--service-config")
            .arg(self.path("memory.toml"));
        command
    }

    fn start_memory(&mut self) {
        let project = self.path("project");
        write(&project.join("lib.rs"), "fn synthetic_alpha() {}\n", 0o600);
        for args in [
            &["init", "-q", "-b", "main"][..],
            &["add", "lib.rs"],
            &[
                "-c",
                "user.name=q",
                "-c",
                "user.email=q@invalid",
                "commit",
                "-qm",
                "synthetic",
            ],
        ] {
            self.run_ok(
                self.command(Path::new("/usr/bin/git"))
                    .current_dir(&project)
                    .args(args),
            );
        }
        let socket = self.path("m.sock");
        write(
            &self.path("memory.toml"),
            &format!("[service]\nsocket = \"{}\"\n", socket.display()),
            0o600,
        );
        self.run_ok(self.memory().args(["--workspace", "atlas", "init"]));
        // `init` records the Run paths of whoever built the program.
        let config = project.join(".agent-memory/config.toml");
        let text = std::fs::read_to_string(&config).unwrap();
        let head = text.split("\n[run]").next().unwrap();
        write(
            &config,
            &format!(
                "{head}\n[run]\nhome = \"{0}/no-run\"\nbinary = \"{0}/no-run/bin\"\nenabled = false\nworkdirs = []\n",
                self.dir.0.display()
            ),
            0o600,
        );
        let mut serve = self.memory();
        serve.args(["serve", "--workspace-root"]).arg(&project);
        self.service("memory", serve, &socket);
        self.run_ok(self.memory().arg("build"));
        self.add_note("convention", "Synthetic rule", json!({"strength": "must"}));
        self.add_note(
            "task",
            "Synthetic open task",
            json!({"status": "open", "priority": "p0"}),
        );
    }

    /// Adds one note through the program's own MCP tool.
    fn add_note(&mut self, category: &str, title: &str, fields: Value) {
        let mut command = self.memory();
        command
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = ChildGuard::spawn(command);
        let mut input = child.stdin.take().unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap());
        let call = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "memory_note_add", "arguments": {
                "category": category, "title": title, "body": "Why: synthetic.", "fields": fields}}});
        for message in [
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "joint", "version": "0"}}}),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            call,
        ] {
            writeln!(input, "{message}").unwrap();
        }
        let mut line = String::new();
        loop {
            line.clear();
            assert!(
                output.read_line(&mut line).unwrap() > 0,
                "memory mcp closed"
            );
            let reply: Value = serde_json::from_str(&line).unwrap();
            if reply["id"] == 2 {
                assert_eq!(reply["result"]["isError"], false, "{reply}");
                break;
            }
        }
    }

    fn run_cli(&self, home: &Path) -> Command {
        let mut command = self.command(&self.path("bin/run"));
        command.arg("--home").arg(home);
        command
    }

    fn start_run(&mut self) {
        let home = self.path("run");
        self.run_ok(self.run_cli(&home).arg("init"));
        write(
            &self.path("native-harness"),
            "#!/bin/sh\nexec sleep 900\n",
            0o700,
        );
        write(
            &home.join("config.toml"),
            &format!(
                r#"schema_version = 2
[core]
max_active_agents = 64
[memory_brief]
enabled = false
[harnesses.claude-code]
binary = "{harness}"
home = "{runtimes}"
[providers.syn]
harness = "claude-code"
connection = {{ kind = "native" }}
auth_family = "anthropic"
limits_source = "none"
[[providers.syn.models]]
id = "fixture"
[[providers.syn.bindings]]
label = "main"
account = "acct-syn"
"#,
                harness = self.path("native-harness").display(),
                runtimes = home.join("runtimes/claude").display(),
            ),
            0o600,
        );
        write(
            &home.join("profiles/review.md"),
            "+++\nrevision = \"1\"\nwrite = false\nnetwork = false\n\
             allow_external_read_roots = false\nskills = []\nmcp = []\n\
             required_constraints = []\n+++\nSynthetic role.\n",
            0o600,
        );
        self.run_ok(self.run_cli(&home).args([
            "accounts",
            "register",
            "--id",
            "acct-syn",
            "--auth-family",
            "anthropic",
            "--reference",
            "native:claude-code",
        ]));
        let mut serve = self.run_cli(&home);
        serve.args(["api", "serve"]);
        self.service("run", serve, &home.join("api.sock"));
    }

    /// Admits one synthetic agent, bound to `session` when given.
    fn agent(&self, session: Option<&Session>, task: &str) -> String {
        let mut command = self.run_cli(&self.path("run"));
        command.args([
            "start",
            "--provider",
            "syn",
            "--model",
            "fixture",
            "--profile",
            "review",
            "--task",
            task,
            "--workdir",
        ]);
        command.arg(self.path("work"));
        if let Some(session) = session {
            command.args(["--session-transport", session.transport()]);
            command.args(["--session-id", &session.id]);
        }
        let reply: Value = serde_json::from_str(&self.run_ok(&mut command)).unwrap();
        let id = reply["agent_id"].as_str().unwrap().to_owned();
        // A prompt during startup would see the state change under it.
        let running = || {
            let listed = self.run_ok(self.run_cli(&self.path("run")).arg("agents"));
            let listed: Value = serde_json::from_str(&listed).unwrap();
            listed["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["agent_id"] == id.as_str() && item["phase"] == "running")
        };
        assert!(eventually(20_000, running), "{id} did not reach running");
        id
    }

    fn start_quota(&mut self) {
        let root = private(&self.path("quota"));
        write(&root.join("token"), "synthetic\n", 0o600);
        write(
            &root.join("collect.sh"),
            "#!/bin/sh\ncat >/dev/null\nprintf '{\"version\":1,\"windows\":[{\"pool\":\"primary\",\
             \"window\":\"hour\",\"models\":[\"model-a\"],\"remaining_percent\":73,\
             \"observed_at\":%s,\"valid_until\":4000000000,\"reset_at\":4000000000}]}' \"$(date +%s)\"\n",
            0o700,
        );
        let uid = bridge_adapters::os::process_facts(std::process::id())
            .and_then(|facts| facts.uid)
            .unwrap();
        write(
            &root.join("config.toml"),
            &format!(
                r#"interval_seconds = 3600
[priority]
writer_uids = [{uid}]
[[sources]]
account = "fixture"
provider = "codex"
auth_family = "openai"
credential = "file:{token}"
models = [{{ id = "model-a" }}]
[sources.harness]
id = "codex"
binary = "/bin/true"
[sources.collector]
command = "/bin/sh"
args = ["{script}"]
source = "fixture-source"
"#,
                token = root.join("token").display(),
                script = root.join("collect.sh").display(),
            ),
            0o600,
        );
        let socket = root.join("q.sock");
        let mut serve = self.command(&self.path("bin/quota"));
        serve.current_dir(&root);
        serve.args(["serve", "--home"]).arg(root.join("home"));
        serve.arg("--config").arg(root.join("config.toml"));
        serve.arg("--socket").arg(&socket);
        self.service("quota", serve, &socket);
        assert!(
            eventually(20_000, || {
                self.run_ok(
                    self.command(&self.path("bin/quota"))
                        .args(["capacity", "--socket"])
                        .arg(&socket),
                )
                .contains("\"fresh\"")
            }),
            "quota never collected"
        );
    }

    // ----- bridge ---------------------------------------------------------

    fn setup(&self) -> Setup {
        Setup {
            run_home: self.path("run"),
            max_bytes: [8192, 8192, 4096],
            budget: BUDGET,
        }
    }

    /// The Pull file of a real installation of the three producers.
    fn pull_toml(&self, setup: &Setup) -> String {
        let memory = self.path("bin/memory");
        let memory_config = self.path("memory.toml");
        let run = self.path("bin/run");
        let quota = self.path("bin/quota");
        let quota_socket = self.path("quota/q.sock");
        let command = |parts: &[&str]| {
            let parts: Vec<String> = parts.iter().map(|part| format!("\"{part}\"")).collect();
            format!("[{}]", parts.join(", "))
        };
        let memory_argv = |host| {
            command(&[
                memory.to_str().unwrap(),
                "--service-config",
                memory_config.to_str().unwrap(),
                "hook",
                "bridge-pull",
                "--host",
                host,
            ])
        };
        let run_argv = |transport| {
            command(&[
                run.to_str().unwrap(),
                "--home",
                setup.run_home.to_str().unwrap(),
                "hook",
                "bridge-pull",
                "--transport",
                transport,
            ])
        };
        let quota_argv = |host| {
            command(&[
                quota.to_str().unwrap(),
                "hook",
                "bridge-pull",
                "--host",
                host,
                "--socket",
                quota_socket.to_str().unwrap(),
            ])
        };
        let both = |claude: String, codex: String| {
            format!("argv.claude-code = {claude}\nargv.codex = {codex}")
        };
        let selectors = r#"fields = ["session_id", "hook_event_name", "source", "cwd", "transcript_path", "turn_id", "agent_id", "agent_transcript_path"]"#;
        let run_tools =
            r#"["mcp__agent-run__start", "mcp__agent-run__resume", "mcp__agent-run__start_batch"]"#;
        let events = r#"events = ["SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse"]
host_timeout_ms = { SessionStart = 10000, UserPromptSubmit = 10000, PreToolUse = 5000, PostToolUse = 30000 }"#;
        let [memory_max, run_max, quota_max] = setup.max_bytes;
        let budget = setup.budget;
        let tool_max = budget.min(4096);
        let memory_both = both(memory_argv("claude"), memory_argv("codex"));
        let run_both = both(run_argv("claude_uds"), run_argv("codex_queue"));
        let quota_both = both(quota_argv("claude"), quota_argv("codex"));
        format!(
            r#"version = 1
deliver_generations = [{DELIVER}]
shadow_generations = [{SHADOW}]
budget_bytes = {budget}
[harness.claude-code]
{events}
[harness.codex]
{events}

[[producer]]
name = "memory"
order = 10
events = ["SessionStart", "UserPromptSubmit"]
roles = ["root", "child"]
{selectors}
deadline_ms = 2500
max_bytes = {memory_max}
{memory_both}

[[producer]]
name = "memory-search"
order = 10
events = ["PreToolUse"]
roles = ["root", "child"]
tool_projection = "search_v1"
tools.claude-code = ["Bash", "Grep"]
tools.codex = ["Bash"]
fields = ["session_id", "hook_event_name", "cwd", "tool_name", "agent_id", "agent_transcript_path"]
deadline_ms = 2000
max_bytes = {tool_max}
{memory_both}

[[producer]]
name = "run"
order = 20
events = ["UserPromptSubmit"]
roles = ["root", "child"]
fields = ["session_id", "hook_event_name", "turn_id"]
deadline_ms = 2500
max_bytes = {run_max}
{run_both}

[[producer]]
name = "run-bind"
order = 20
events = ["PostToolUse"]
tool_projection = "run_bind_v1"
tools.claude-code = {run_tools}
tools.codex = {run_tools}
fields = ["session_id", "hook_event_name", "tool_name", "tool_use_id", "turn_id"]
deadline_ms = 5000
max_bytes = {tool_max}
{run_both}

[[producer]]
name = "quota"
order = 30
events = ["UserPromptSubmit"]
roles = ["root", "child"]
fields = ["session_id", "hook_event_name"]
deadline_ms = 2500
max_bytes = {quota_max}
{quota_both}
"#
        )
    }

    fn start_daemon(&mut self, setup: &Setup) {
        self.daemon = None;
        write(&self.path("pull.toml"), &self.pull_toml(setup), 0o600);
        write(&self.path("publisher.token"), TOKEN, 0o600);
        let channel = self.path("ch/c.sock");
        bridge_adapters::server::private_directory(channel.parent().unwrap()).unwrap();
        let recipients: Vec<String> = HARNESSES
            .iter()
            .flat_map(|harness| SESSIONS.map(|name| Session::new(*harness, name).address()))
            .map(|address| format!("\"{address}\""))
            .collect();
        let harnesses: String = [("ClaudeCode", "claude-lab"), ("Codex", "codex-lab")]
            .iter()
            .map(|(harness, namespace)| {
                format!(
                    "[[adapters.harnesses]]\nharness = \"{harness}\"\nnamespace = \"{namespace}\"\n\
                     inject = true\nmessage = true\nexecutable_markers = [\"bridge-fixture\"]\n"
                )
            })
            .collect();
        write(
            &self.path("bridge.toml"),
            &format!(
                r#"database = "{root}/b.db"
socket = "{root}/core.sock"
[limits]
max_admitted_events = 1000
[[grant]]
token = "{TOKEN}"
publisher = "synthetic-joint"
recipients = [{recipients}]
kinds = ["bridge.probe"]
modes = ["inject"]
policies = ["keep_all"]
[pull]
config = "{root}/pull.toml"
[adapters]
channel = "{channel}"
host_id = "{HOST}"
{harnesses}"#,
                root = self.dir.0.display(),
                channel = channel.display(),
                recipients = recipients.join(", "),
            ),
            0o600,
        );
        let _ = std::fs::remove_file(&channel);
        let _ = std::fs::remove_file(self.path("core.sock"));
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.path("daemon.log"))
            .unwrap();
        let before = self.log().matches("native_daemon_started").count();
        self.daemon = Some(spawn_native_daemon(
            &self.path("bridge.toml"),
            Stdio::from(log),
        ));
        assert!(
            eventually(10_000, || {
                self.log().matches("native_daemon_started").count() > before
                    && channel.exists()
                    && self.path("core.sock").exists()
            }),
            "{}",
            self.log()
        );
    }

    fn stop_daemon(&mut self) {
        let mut daemon = self.daemon.take().unwrap();
        terminate(&mut daemon);
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.path("daemon.log")).unwrap_or_default()
    }

    fn publish(&mut self, session: &Session, payload: &str) {
        self.calls += 1;
        let output = Command::new(fixture_exe())
            .arg("publish")
            .arg(self.path("core.sock"))
            .arg(self.path("publisher.token"))
            .arg(session.address())
            .args(["inject", &format!("joint-push-{}", self.calls), payload])
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("Published"),
            "publish failed: {output:?}"
        );
    }

    // ----- hooks ----------------------------------------------------------

    /// `hook-<generation>` notes its pid and start time, then becomes
    /// `bridge-hook` with that generation in a cleared environment. It must
    /// `exec` all the way: the daemon admits the harness's own hook process.
    fn write_wrappers(&self) {
        let env = self.environment();
        let env: Vec<String> = env.iter().map(|pair| format!("'{pair}'")).collect();
        for generation in [DELIVER, SHADOW] {
            write(
                &self.path(&format!("hook-{generation}")),
                &format!(
                    "#!/bin/sh\necho $$ > {pid}\ndate +%s%N > {start}\n\
                     exec /usr/bin/env -i {env} \
                     ${{CLAUDE_CONFIG_DIR:+\"CLAUDE_CONFIG_DIR=$CLAUDE_CONFIG_DIR\"}} \
                     ${{CODEX_HOME:+\"CODEX_HOME=$CODEX_HOME\"}} {hook} \"$1\" \"$2\" --pull-gen {generation}\n",
                    env = env.join(" "),
                    pid = quote(&self.path("hook.pid")),
                    start = quote(&self.path("hook.start")),
                    hook = quote(&hook_exe()),
                ),
                0o700,
            );
        }
    }

    fn payload(&mut self, session: &Session, event: &str, extra: Value) -> Value {
        self.calls += 1;
        let codex = session.harness == Harness::CODEX;
        let store = self.path(if codex {
            "stores/codex"
        } else {
            "stores/claude"
        });
        let transcript = if codex {
            store.join(format!("sessions/rollout-{}.jsonl", session.id))
        } else {
            store.join(format!("projects/p/{}.jsonl", session.id))
        };
        let mut payload = json!({
            "session_id": session.id, "hook_event_name": event,
            "transcript_path": transcript, "cwd": self.path("project"),
        });
        if codex {
            payload["model"] = json!("synthetic-model");
            payload["turn_id"] = json!(format!("turn-{}", self.calls));
        } else {
            payload["permission_mode"] = json!("default");
        }
        if event == "UserPromptSubmit" {
            payload["prompt"] = json!("synthetic prompt that must never be projected");
        }
        for (key, value) in extra.as_object().unwrap() {
            payload[key] = value.clone();
        }
        payload
    }

    fn command_hook(
        &mut self,
        session: &Session,
        generation: u64,
        payload: &Value,
        lost: bool,
    ) -> Value {
        let at = usize::from(session.harness == Harness::CODEX);
        let request = json!({
            "cmd": "hook", "bin": self.path(&format!("hook-{generation}")),
            "socket": self.path("ch/c.sock"), "harness": session.harness.as_str(),
            "payload": payload, "close_stdout": lost,
        });
        self.harness[at].cmd(request)
    }

    fn hook_with(&mut self, session: &Session, generation: u64, event: &str, extra: Value) -> Run {
        let payload = self.payload(session, event, extra);
        let logged = self.log().len();
        let reply = self.command_hook(session, generation, &payload, false);
        let done = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        assert_eq!(reply["status"], 0, "{reply}");
        let stdout = reply["stdout"].as_str().unwrap_or_default().to_owned();
        let mut context = String::new();
        if !stdout.trim().is_empty() {
            assert_eq!(
                stdout.trim_end().lines().count(),
                1,
                "one JSON line: {stdout}"
            );
            let value: Value = serde_json::from_str(stdout.trim()).expect("host JSON");
            if value.get("hookSpecificOutput").is_some() {
                assert_eq!(value.as_object().unwrap().len(), 1, "{value}");
                assert_eq!(
                    value["hookSpecificOutput"]["hookEventName"], event,
                    "{value}"
                );
                context = value["hookSpecificOutput"]["additionalContext"]
                    .as_str()
                    .expect("context text")
                    .to_owned();
            }
        }
        let codes = self.log()[logged..]
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|line| line["event"] != "pull_skipped" && line.get("producer").is_some())
            .map(|line| {
                (
                    line["producer"].as_str().unwrap().to_owned(),
                    line["code"].as_str().unwrap_or_default().to_owned(),
                )
            })
            .collect();
        // The daemon commits cookies after the hook's `flushed`, which the
        // hook does not wait for.
        std::thread::sleep(Duration::from_millis(100));
        let start = std::fs::read_to_string(self.path("hook.start")).unwrap();
        let start = Duration::from_nanos(start.trim().parse().unwrap());
        Run {
            context,
            stdout,
            codes,
            ms: done.saturating_sub(start).as_secs_f64() * 1e3,
        }
    }

    fn hook(&mut self, session: &Session, event: &str, extra: Value) -> Run {
        self.hook_with(session, DELIVER, event, extra)
    }

    fn start_session(&mut self, session: &Session, source: &str) -> Run {
        self.hook(session, "SessionStart", json!({"source": source}))
    }

    fn prompt(&mut self, session: &Session) -> Run {
        self.hook(session, "UserPromptSubmit", json!({}))
    }

    // ----- report ---------------------------------------------------------

    fn note(&mut self, scenario: &str, harness: Harness, text: impl AsRef<str>) {
        let line = format!("{scenario} [{}] {}", harness.as_str(), text.as_ref());
        println!("{line}");
        self.notes.push(line);
    }

    /// An expectation that must hold.
    fn expect(&mut self, holds: bool, harness: Harness, what: &str, seen: &str) {
        if !holds {
            self.broken
                .push(format!("[{}] {what}: {seen}", harness.as_str()));
        }
    }

    /// An expectation a real program does not meet today. It is reported, and
    /// the run fails once it holds.
    fn known(&mut self, holds: bool, harness: Harness, what: &str, seen: &str) {
        if holds {
            self.broken.push(format!(
                "[{}] no longer fails, remove the known-failure marker: {what}",
                harness.as_str()
            ));
        } else {
            self.known
                .push(format!("[{}] {what}: {seen}", harness.as_str()));
        }
    }

    fn items(&mut self, scenario: &str, harness: Harness, run: &Run, wanted: &[&str]) {
        self.note(scenario, harness, run.summary());
        self.expect(
            run.items() == wanted,
            harness,
            &format!("{scenario} delivers {wanted:?}"),
            &run.summary(),
        );
    }

    fn finish(self) {
        println!("\n=== joint pull report ===");
        for line in &self.notes {
            println!("{line}");
        }
        println!("--- known failures ({}) ---", self.known.len());
        for line in &self.known {
            println!("{line}");
        }
        println!("--- unexpected failures ({}) ---", self.broken.len());
        for line in &self.broken {
            println!("{line}");
        }
        assert!(self.broken.is_empty(), "{:#?}", self.broken);
    }

    // ----- scenarios ------------------------------------------------------

    /// Session start, first prompt with push, quiet prompt, one change at a
    /// time and compaction.
    fn context_flow(&mut self, harness: Harness) {
        let session = Session::new(harness, "flow");
        let agent = self.agent(Some(&session), "flow task");

        let start = self.start_session(&session, "startup");
        self.items("1 SessionStart", harness, &start, &["brief"]);
        let once = start.context.matches("Project memory brief").count() == 1
            && start.context.matches("Synthetic rule").count() == 1;
        self.expect(once, harness, "1 the brief is printed once", &start.context);

        let push = format!("PUSH-first-{}", harness.as_str());
        self.publish(&session, &push);
        let first = self.prompt(&session);
        self.items(
            "2 first prompt",
            harness,
            &first,
            &["counts", "run", "quota", "push"],
        );
        self.expect(
            first.context.contains(&agent),
            harness,
            "2 Run names the agent",
            &first.context,
        );
        self.note(
            "2 first prompt context",
            harness,
            format!("{:?}", first.context),
        );

        let quiet = self.prompt(&session);
        self.note("3 unchanged prompt", harness, quiet.summary());
        self.expect(
            quiet.stdout.is_empty(),
            harness,
            "3 unchanged prompt is silent",
            &quiet.stdout,
        );

        self.add_note(
            "task",
            &format!("Change for {}", harness.as_str()),
            json!({"status": "open"}),
        );
        let changed = self.prompt(&session);
        self.items("4 notes changed", harness, &changed, &["counts"]);

        let second = self.agent(Some(&session), "second task");
        let changed = self.prompt(&session);
        self.items("4 agents changed", harness, &changed, &["run"]);
        self.expect(
            changed.context.contains(&second),
            harness,
            "4 Run names the new agent",
            &changed.context,
        );

        let socket = self.path("quota/q.sock");
        let mut priority = self.command(&self.path("bin/quota"));
        priority.args([
            "priority",
            "set",
            "--provider",
            "codex",
            "--expiry",
            "forever",
        ]);
        let factor = if harness == Harness::CODEX {
            "1.5"
        } else {
            "2.0"
        };
        priority
            .args(["--multiplier", factor, "--socket"])
            .arg(&socket);
        self.run_ok(&mut priority);
        let changed = self.prompt(&session);
        self.items("4 quota changed", harness, &changed, &["quota"]);
        let settled = self.prompt(&session);
        self.expect(
            settled.stdout.is_empty(),
            harness,
            "4 quiet after the changes",
            &settled.summary(),
        );

        let compact = self.start_session(&session, "compact");
        self.items("6 compaction start", harness, &compact, &["brief"]);
        let after = self.prompt(&session);
        self.items(
            "6 first prompt after compaction",
            harness,
            &after,
            &["counts", "run", "quota"],
        );
        let quiet = self.prompt(&session);
        self.note("6 second prompt after compaction", harness, quiet.summary());
        self.expect(
            quiet.stdout.is_empty(),
            harness,
            "6 content returns once",
            &quiet.summary(),
        );
    }

    fn generation(&self, session: &Session, producer: &str) -> u64 {
        let storage = Storage::open(self.path("b.db"), Limits::new(1000)).unwrap();
        storage
            .pull_cookies(&session.address(), &session.id)
            .unwrap()
            .into_iter()
            .find(|row| row.producer == producer)
            .map_or(0, |row| row.generation)
    }

    fn restart(&mut self, harness: Harness) {
        let session = Session::new(harness, "restart");
        self.agent(Some(&session), "restart task");
        self.start_session(&session, "startup");
        let first = self.prompt(&session);
        self.items(
            "5 before restart",
            harness,
            &first,
            &["counts", "run", "quota"],
        );
        let old = self.generation(&session, "run");
        self.stop_daemon();
        let setup = self.setup();
        self.start_daemon(&setup);
        // The daemon forgot the binding with the restart: the session's next
        // hook is the prompt itself, as in a session that stayed open.
        let after = self.prompt(&session);
        self.items(
            "5 first prompt after restart",
            harness,
            &after,
            &["counts", "run", "quota"],
        );
        let new = self.generation(&session, "run");
        self.note(
            "5 context generations",
            harness,
            format!("run cookie: {old} then {new}"),
        );
        self.expect(
            new > u64::from(u32::MAX) && new > old,
            harness,
            "5 generation above 2^32",
            &new.to_string(),
        );
        let quiet = self.prompt(&session);
        self.note("5 second prompt after restart", harness, quiet.summary());
        self.expect(
            quiet.stdout.is_empty(),
            harness,
            "5 quiet again",
            &quiet.summary(),
        );
    }

    /// Lost stdout (before the flush) and a hook killed while its producers
    /// run (after the plan).
    fn unconfirmed(&mut self, harness: Harness) {
        let session = Session::new(harness, "lost");
        self.agent(Some(&session), "lost task");
        self.start_session(&session, "startup");

        let push = format!("PUSH-lost-{}", harness.as_str());
        self.publish(&session, &push);
        let payload = self.payload(&session, "UserPromptSubmit", json!({}));
        let warnings = |lab: &Joint| lab.log().matches(r#""level":"warn""#).count();
        let before = warnings(self);
        let reply = self.command_hook(&session, DELIVER, &payload, true);
        self.note(
            "7 stdout lost",
            harness,
            format!("hook exit {}", reply["status"]),
        );
        let warned = eventually(10_000, || warnings(self) > before);
        self.expect(
            warned,
            harness,
            "7 daemon warns about the unconfirmed reply",
            "no warning",
        );
        self.expect(
            self.log().contains("pull_unconfirmed"),
            harness,
            "7 the daemon log names the unconfirmed reply `pull_unconfirmed`",
            self.log()
                .lines()
                .rfind(|line| line.contains(r#""level":"warn""#))
                .unwrap_or(""),
        );
        // Push has its own contract: a reply that may have reached the host is
        // never sent again.
        let again = self.prompt(&session);
        self.items(
            "7 prompt after lost stdout",
            harness,
            &again,
            &["counts", "run", "quota"],
        );

        // Holding the Memory producer at its config keeps the plan open long
        // enough to kill the hook before it reports anything.
        self.start_session(&session, "compact");
        let push = format!("PUSH-killed-{}", harness.as_str());
        self.publish(&session, &push);
        let config = self.path("memory.toml");
        let saved = std::fs::read_to_string(&config).unwrap();
        std::fs::remove_file(&config).unwrap();
        self.run_ok(Command::new("/usr/bin/mkfifo").arg(&config));
        let payload = self.payload(&session, "UserPromptSubmit", json!({}));
        let pid = self.path("hook.pid");
        std::fs::remove_file(&pid).unwrap();
        let killer = std::thread::spawn(move || {
            assert!(eventually(5_000, || std::fs::read_to_string(&pid)
                .is_ok_and(|text| text.ends_with('\n'))));
            std::thread::sleep(Duration::from_millis(500));
            let pid = std::fs::read_to_string(&pid).unwrap();
            let status = Command::new("kill").args(["-KILL", pid.trim()]).status();
            status.unwrap().success()
        });
        let reply = self.command_hook(&session, DELIVER, &payload, false);
        let killed = killer.join().unwrap();
        self.expect(
            killed,
            harness,
            "7 the hook was still running when killed",
            &reply.to_string(),
        );
        std::fs::remove_file(&config).unwrap();
        write(&config, &saved, 0o600);
        self.note(
            "7 hook killed after plan",
            harness,
            format!("hook exit {} stdout {}", reply["status"], reply["stdout"]),
        );
        self.expect(
            reply["stdout"] == "",
            harness,
            "7 killed hook prints nothing",
            &reply.to_string(),
        );
        // The held producer ends at its own deadline; the daemon then drops
        // the abandoned plan.
        std::thread::sleep(Duration::from_secs(3));
        let again = self.prompt(&session);
        self.items(
            "7 prompt after killed hook",
            harness,
            &again,
            &["counts", "run", "quota", "push"],
        );
    }

    /// Grep nudge once per session and Run bind feedback.
    fn tools(&mut self, harness: Harness) {
        let session = Session::new(harness, "tool");
        self.start_session(&session, "startup");
        let grep = |call: &str| {
            json!({"tool_name": "Grep", "tool_use_id": call,
                   "tool_input": {"pattern": "synthetic_alpha"}})
        };
        let bash = |call: &str| {
            json!({"tool_name": "Bash", "tool_use_id": call,
                   "tool_input": {"command": "rg synthetic_alpha"}})
        };
        // Codex searches through its shell only.
        let search = |call: &str| {
            if harness == Harness::CODEX {
                bash(call)
            } else {
                grep(call)
            }
        };
        let first = self.hook(&session, "PreToolUse", bash("call-1"));
        self.items("8 first grep (Bash)", harness, &first, &["nudge"]);
        let second = self.hook(&session, "PreToolUse", search("call-2"));
        self.note("8 second grep", harness, second.summary());
        self.expect(
            second.stdout.is_empty(),
            harness,
            "8 nudge once per session",
            &second.summary(),
        );
        self.start_session(&session, "compact");
        let third = self.hook(&session, "PreToolUse", search("call-3"));
        self.note("8 grep after compaction", harness, third.summary());
        self.expect(
            third.stdout.is_empty(),
            harness,
            "8 compaction does not repeat the nudge",
            &third.summary(),
        );

        let agent = self.agent(None, "unbound task");
        let receipt = json!({"agent_id": agent, "sequence": 1});
        let call = json!({
            "tool_name": "mcp__agent-run__start", "tool_use_id": "call-bind",
            "tool_input": {"task": "synthetic"},
            "tool_response": {"content": [{"type": "text", "text": receipt.to_string()}],
                              "structuredContent": receipt},
        });
        let bound = self.hook(&session, "PostToolUse", call);
        self.items("8 Run bind", harness, &bound, &["bind"]);
        self.note(
            "8 Run bind context",
            harness,
            format!("{:?}", bound.context),
        );
        let listed = self.prompt(&session);
        self.note("8 prompt after bind", harness, listed.summary());
        self.expect(
            listed.context.contains(&agent),
            harness,
            "8 the bound agent is listed",
            &listed.context,
        );
    }

    /// A child actor: who answers, and whether the root's state moves.
    fn child(&mut self, harness: Harness) {
        let session = Session::new(harness, "child");
        self.agent(Some(&session), "child scenario task");
        self.start_session(&session, "startup");
        self.prompt(&session);
        let cookies = |lab: &Joint| {
            Storage::open(lab.path("b.db"), Limits::new(1000))
                .unwrap()
                .pull_cookies(&session.address(), &session.id)
                .unwrap()
        };
        let root = cookies(self);
        let mut child = json!({"agent_id": "joint-child-1", "agent_type": "general-purpose"});
        if harness == Harness::CODEX {
            child["agent_transcript_path"] = json!(self.path("stores/codex/sessions/child.jsonl"));
        }
        for event in ["SessionStart", "UserPromptSubmit"] {
            let mut extra = child.clone();
            if event == "SessionStart" {
                extra["source"] = json!("startup");
            }
            let run = self.hook(&session, event, extra);
            self.note(&format!("9 child {event}"), harness, run.summary());
            let foreign = run
                .items()
                .iter()
                .any(|item| *item == "run" || *item == "quota");
            self.expect(
                !foreign,
                harness,
                "9 Run and Quota give a child nothing",
                &run.summary(),
            );
        }
        let grep = |mut extra: Value, call: &str| {
            extra["tool_name"] = json!(if harness == Harness::CODEX {
                "Bash"
            } else {
                "Grep"
            });
            extra["tool_use_id"] = json!(call);
            extra["tool_input"] =
                json!({"pattern": "synthetic_alpha", "command": "rg synthetic_alpha"});
            extra
        };
        let mut second = child.clone();
        second["agent_id"] = json!("joint-child-2");
        for (name, actor) in [("first", &child), ("second", &second)] {
            let run = self.hook(
                &session,
                "PreToolUse",
                grep(actor.clone(), &format!("{name}-1")),
            );
            self.items(&format!("9 {name} child's grep"), harness, &run, &["nudge"]);
            let again = self.hook(
                &session,
                "PreToolUse",
                grep(actor.clone(), &format!("{name}-2")),
            );
            self.note(
                &format!("9 {name} child's next grep"),
                harness,
                again.summary(),
            );
            self.expect(
                again.stdout.is_empty(),
                harness,
                "9 one nudge per child",
                &again.summary(),
            );
        }
        let same = cookies(self) == root;
        self.expect(
            same,
            harness,
            "9 root cookies untouched",
            "cookie rows changed",
        );
        let quiet = self.prompt(&session);
        self.note("9 root prompt after child", harness, quiet.summary());
        self.expect(
            quiet.stdout.is_empty(),
            harness,
            "9 root stays quiet",
            &quiet.summary(),
        );
        let own = self.hook(&session, "PreToolUse", grep(json!({}), "root-1"));
        self.items(
            "9 root's own grep after its children",
            harness,
            &own,
            &["nudge"],
        );
    }

    /// One producer missing, one failing, one hanging; push always arrives.
    fn faults(&mut self) {
        let harness = Harness::CLAUDE_CODE;
        let session = Session::new(harness, "fault");
        self.agent(Some(&session), "fault task");
        let healthy = self.setup();
        let broken_home = private(&self.path("broken-run"));
        write(
            &broken_home.join("config.toml"),
            "schema_version = 2\n",
            0o600,
        );
        write(&broken_home.join("state.db"), "not a database", 0o600);

        let case = |lab: &mut Joint, name: &str, wanted: &[&str], code: (&str, &str)| {
            lab.start_session(&session, "compact");
            lab.publish(&session, &format!("PUSH-{name}"));
            let run = lab.prompt(&session);
            lab.items(&format!("10 {name}"), harness, &run, wanted);
            lab.note(
                &format!("10 {name}"),
                harness,
                format!("bridge-hook {:.0} ms", run.ms),
            );
            lab.expect(
                run.codes.get(code.0).map(String::as_str) == Some(code.1),
                harness,
                &format!("10 {name} is reported as {}", code.1),
                &run.summary(),
            );
            lab.expect(
                run.ms < 8500.0,
                harness,
                "10 inside the host timeout",
                &run.ms.to_string(),
            );
        };

        let quota = self.path("bin/quota");
        std::fs::rename(&quota, self.path("bin/quota.away")).unwrap();
        case(
            self,
            "quota missing",
            &["counts", "run", "push"],
            ("quota", "untrusted"),
        );
        std::fs::rename(self.path("bin/quota.away"), &quota).unwrap();

        let mut failing = healthy.clone();
        failing.run_home = broken_home;
        self.start_daemon(&failing);
        case(
            self,
            "run failing",
            &["counts", "quota", "push"],
            ("run", "exit_nonzero"),
        );
        self.start_daemon(&healthy);

        // Stop the real Memory producer itself, so that not even its own
        // deadline watchdog can run and Bridge has to kill it.
        let config = self.path("memory.toml");
        let saved = std::fs::read_to_string(&config).unwrap();
        self.start_session(&session, "compact");
        let memory = self.path("bin/memory");
        let stopper = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(8);
            while Instant::now() < deadline {
                if let Some(pid) = producer_pid(&memory) {
                    let _ = Command::new("kill")
                        .args(["-STOP", &pid.to_string()])
                        .status();
                    return Some(pid);
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            None
        });
        std::fs::remove_file(&config).unwrap();
        self.run_ok(Command::new("/usr/bin/mkfifo").arg(&config));
        self.publish(&session, "PUSH-hang");
        let run = self.prompt(&session);
        std::fs::remove_file(&config).unwrap();
        write(&config, &saved, 0o600);
        let pid = stopper
            .join()
            .unwrap()
            .expect("the Memory producer was seen");
        self.items(
            "10 memory hanging",
            harness,
            &run,
            &["run", "quota", "push"],
        );
        self.note(
            "10 memory hanging",
            harness,
            format!("bridge-hook {:.0} ms", run.ms),
        );
        self.expect(
            run.codes.get("memory").map(String::as_str) == Some("timeout"),
            harness,
            "10 hanging producer is reported as timeout",
            &run.summary(),
        );
        self.expect(
            run.ms < 8500.0,
            harness,
            "10 inside the host timeout",
            &run.ms.to_string(),
        );
        let gone = eventually(2_000, || !Path::new(&format!("/proc/{pid}")).exists());
        self.expect(
            gone,
            harness,
            "10 the hung producer is killed",
            "still present",
        );
    }

    /// Ceilings set to the exact item sizes, then one byte short.
    fn budget(&mut self) {
        for harness in HARNESSES {
            let session = Session::new(harness, "budget");
            for number in 0..6 {
                self.agent(
                    Some(&session),
                    &format!("budget task {number} {}", "x".repeat(120)),
                );
            }
            self.start_session(&session, "startup");
            let free = self.prompt(&session);
            self.items(
                "12 unconstrained",
                harness,
                &free,
                &["counts", "run", "quota"],
            );
            let start = |mark: &str| free.context.find(mark).unwrap_or(0);
            let sizes = [
                start("Active agents").saturating_sub(2),
                start("Quota update").saturating_sub(start("Active agents") + 2),
                free.context.len() - start("Quota update"),
            ];
            let text = format!("{sizes:?}");
            self.note("12 item bytes (memory, run, quota)", harness, text);

            let mut exact = self.setup();
            exact.max_bytes = sizes;
            exact.budget = sizes.iter().sum();
            self.start_daemon(&exact);
            let push = format!("PUSH-{}", "p".repeat(40_000));
            self.publish(&session, &push);
            let full = self.prompt(&session);
            self.items(
                "12 budget exactly full",
                harness,
                &full,
                &["counts", "run", "quota", "push"],
            );
            self.expect(
                full.context.contains(&push),
                harness,
                "12 push is whole",
                "push cut",
            );

            let mut short = exact.clone();
            short.max_bytes = [sizes[0], sizes[1] - 1, sizes[2] - 1];
            short.budget = short.max_bytes.iter().sum();
            self.start_daemon(&short);
            self.publish(&session, &push);
            let cut = self.prompt(&session);
            self.items(
                "12 run and quota one byte short",
                harness,
                &cut,
                &["counts", "push"],
            );
            self.expect(
                cut.context.contains(&push),
                harness,
                "12 push is whole",
                "push cut",
            );
            let again = self.prompt(&session);
            self.note("12 next prompt, same ceilings", harness, again.summary());
            self.expect(
                again.stdout.is_empty(),
                harness,
                "12 an oversize item stays out",
                &again.summary(),
            );
            let setup = self.setup();
            self.start_daemon(&setup);
        }
    }

    /// Wall time of `bridge-hook` per event with every producer configured.
    fn timings(&mut self) {
        let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
        for harness in HARNESSES {
            let session = Session::new(harness, "time");
            self.agent(Some(&session), "timing task");
            let mut times: BTreeMap<&str, Vec<f64>> = BTreeMap::new();
            for number in 0..TIMING_RUNS {
                let start = self.start_session(&session, "compact");
                times.entry("SessionStart").or_default().push(start.ms);
                let full = self.prompt(&session);
                times
                    .entry("UserPromptSubmit full")
                    .or_default()
                    .push(full.ms);
                let quiet = self.prompt(&session);
                times
                    .entry("UserPromptSubmit quiet")
                    .or_default()
                    .push(quiet.ms);
                let call = format!("time-grep-{number}");
                let tool = self.hook(
                    &session,
                    "PreToolUse",
                    json!({"tool_name": "Bash", "tool_use_id": call,
                           "tool_input": {"command": "rg synthetic_alpha", "pattern": "x"}}),
                );
                times.entry("PreToolUse grep").or_default().push(tool.ms);
                let call = format!("time-bind-{number}");
                let post = self.hook(
                    &session,
                    "PostToolUse",
                    json!({"tool_name": "mcp__agent-run__start", "tool_use_id": call,
                           "tool_response": {"structuredContent":
                               {"agent_id": "ag-20200101-000000-0000000000", "sequence": 1}}}),
                );
                times.entry("PostToolUse run").or_default().push(post.ms);
            }
            for (event, mut values) in times {
                values.sort_by(f64::total_cmp);
                let median =
                    f64::midpoint(values[(values.len() - 1) / 2], values[values.len() / 2]);
                let text = format!(
                    "{event}: n={} median {median:.0} ms, max {:.0} ms",
                    values.len(),
                    values[values.len() - 1]
                );
                self.note("timing", harness, text);
            }
        }
        self.note(
            "timing",
            Harness::CLAUDE_CODE,
            format!("loadavg at start {}", load.trim()),
        );
    }

    /// Shadow plans against closed stores: nothing printed, nothing written.
    fn shadow(&mut self) {
        let sessions = HARNESSES.map(|harness| Session::new(harness, "flow"));
        let unbound = self.agent(None, "shadow unbound task");
        // Stop Run writing: its agents first, then the broker.
        self.stop_service("run");
        kill_processes_under(&self.path("run"));
        kill_processes_under(&self.path("work"));
        // A reader killed earlier can leave SQLite's side files behind. A last
        // write through the resident leaves the notes store closed.
        self.add_note("task", "Before shadow", json!({"status": "open"}));
        self.stop_service("memory");
        std::thread::sleep(Duration::from_secs(1));
        let closed = !self.path("project/.agent-memory/notes.sqlite-shm").exists();
        self.expect(
            closed,
            Harness::CLAUDE_CODE,
            "11 the notes store is closed before shadow",
            "notes.sqlite-shm remains",
        );
        let watched = ["project", "home", "run", "quota", "tmp", "work", "stores"];
        let snapshot = |lab: &Joint| {
            let mut found = BTreeMap::new();
            for name in watched {
                files(&lab.path(name), &mut found);
            }
            found
        };
        let before = snapshot(self);
        for session in &sessions {
            let harness = session.harness;
            let receipt = json!({"agent_id": unbound, "sequence": 1});
            let events = [
                ("SessionStart", json!({"source": "startup"})),
                ("UserPromptSubmit", json!({})),
                (
                    "PreToolUse",
                    json!({"tool_name": "Bash", "tool_use_id": "shadow-grep",
                           "tool_input": {"command": "rg synthetic_alpha"}}),
                ),
                (
                    "PostToolUse",
                    json!({"tool_name": "mcp__agent-run__start", "tool_use_id": "shadow-bind",
                           "tool_response": {"structuredContent": receipt}}),
                ),
            ];
            for (event, extra) in events {
                let run = self.hook_with(session, SHADOW, event, extra);
                self.note(&format!("11 shadow {event}"), harness, run.summary());
                self.expect(
                    run.context.is_empty(),
                    harness,
                    "11 no context in shadow",
                    &run.context,
                );
                self.expect(
                    run.stdout.is_empty(),
                    harness,
                    "11 nothing printed in shadow",
                    &run.stdout,
                );
                self.expect(
                    !run.codes.is_empty(),
                    harness,
                    "11 producers ran in shadow",
                    event,
                );
            }
        }
        let after = snapshot(self);
        let (mut changed, mut run_index) = (Vec::new(), Vec::new());
        for path in before
            .keys()
            .chain(after.keys().filter(|path| !before.contains_key(*path)))
        {
            let (old, new) = (before.get(path), after.get(path));
            let name = path.strip_prefix(&self.dir.0).unwrap();
            let memory_side_file = old.is_none()
                && match name.to_str().unwrap() {
                    "project/.agent-memory/notes.sqlite-wal" => new.is_some_and(Vec::is_empty),
                    "project/.agent-memory/notes.sqlite-shm" => {
                        new.is_some_and(|bytes| bytes.len() == 32 * 1024)
                    }
                    _ => false,
                };
            if old != new && !memory_side_file {
                // SQLite's shared-memory index of Run's store: no durable data.
                let list = if name == Path::new("run/state.db-shm") {
                    &mut run_index
                } else {
                    &mut changed
                };
                list.push(format!(
                    "{} {:?} -> {:?} bytes",
                    name.display(),
                    old.map(Vec::len),
                    new.map(Vec::len)
                ));
            }
        }
        let harness = Harness::CLAUDE_CODE;
        let seen = format!(
            "{} watched, changed: {changed:?} {run_index:?}",
            before.len()
        );
        self.note("11 state files", harness, seen);
        self.known(
            run_index.is_empty(),
            harness,
            "11 shadow leaves every file of Run's home byte-identical",
            &format!("{run_index:?}"),
        );
        self.expect(
            changed.is_empty(),
            harness,
            "11 no producer state written",
            &format!("{changed:?}"),
        );
    }
}

/// Ends a service with `SIGTERM` and reaps it.
fn terminate(child: &mut ChildGuard) {
    let _ = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status();
    if !eventually(10_000, || child.try_wait().ok().flatten().is_some()) {
        child.kill_and_wait();
    }
}

/// A running Pull producer of exactly this executable.
fn producer_pid(program: &Path) -> Option<u32> {
    std::fs::read_dir("/proc")
        .ok()?
        .flatten()
        .find_map(|entry| {
            let pid: u32 = entry.file_name().to_str()?.parse().ok()?;
            let line = std::fs::read(entry.path().join("cmdline")).ok()?;
            let line = String::from_utf8_lossy(&line);
            (line.starts_with(program.to_str()?) && line.contains("bridge-pull")).then_some(pid)
        })
}
