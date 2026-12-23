//! Sessions registered by the owner of a harness without Bridge hooks.
//!
//! A real standalone daemon serves a scripted owner whose harness child has no
//! owner locator in its environment and, unless a test says so, fires no hook.
//! Everything Bridge knows about the session comes from the registration.

use crate::common;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use bridge_core::{Harness, NativeAddress};
use common::*;
use serde_json::{Value, json};

/// The registered session.
const SESSION: &str = "quiet-1";

/// The two publishers of the daemon: the accepted one and a foreign one.
const PUBLISHERS: [&str; 2] = ["own-pub", "foreign-pub"];

/// Harnesses with a native owner route.
const HARNESSES: [Harness; 3] = [Harness::CODEX, Harness::CLAUDE_CODE, Harness::OPENCODE];

/// A daemon with two publishers and one owner whose harness knows no Bridge.
struct Quiet {
    /// The daemon, absent while a test keeps it down.
    daemon: Option<ChildGuard>,
    /// The owner process and its harness child.
    native: Harnessed,
    /// Private directory of everything below.
    dir: TempDir,
    /// Harness kind.
    harness: Harness,
    /// The harness's own store.
    store: PathBuf,
    /// Address of [`SESSION`].
    address: NativeAddress,
}

impl Quiet {
    /// Starts the daemon and an owner that accepts every request.
    fn new(harness: Harness) -> Self {
        let dir = TempDir::new("quiet");
        let store = dir.0.join("xs");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&store)
            .unwrap();
        bridge_adapters::server::private_directory(&dir.0.join("ch")).unwrap();
        let address = NativeAddress::new(HOST, harness, "quiet-lab", SESSION).unwrap();
        let mut config = format!(
            "database = {:?}\nsocket = {:?}\n[limits]\nmax_admitted_events = 100\n",
            dir.0.join("b.db"),
            dir.0.join("core.sock"),
        );
        for publisher in PUBLISHERS {
            let token = format!("synthetic-{publisher}-token-0123456789");
            let file = dir.0.join(publisher);
            std::fs::write(&file, &token).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
            config.push_str(&format!(
                "[[grant]]\ntoken = {token:?}\npublisher = {publisher:?}\nrecipients = [\"*\"]\n\
                 kinds = [\"bridge.probe\"]\nmodes = [\"message\", \"inject\", \"auto\"]\n\
                 policies = [\"keep_all\"]\nurgent = true\n"
            ));
        }
        config.push_str(&format!(
            "[adapters]\nchannel = {:?}\nhost_id = {HOST:?}\nsandbox = {:?}\n\
             [[adapters.harnesses]]\nharness = {}\nnamespace = \"quiet-lab\"\n\
             inject = true\nmessage = true\nexecutable_markers = [\"bridge-fixture\"]\n",
            dir.0.join("ch/c.sock"),
            dir.0.join("absent"),
            json!(harness),
        ));
        std::fs::write(dir.0.join("daemon.toml"), config).unwrap();
        let mut native = Harnessed::start_hidden(harness, &store, &dir.0.join("ow"));
        let receipt = match harness {
            Harness::CODEX => "codex_accept",
            Harness::CLAUDE_CODE => "claude_accept",
            _ => "opencode_accept",
        };
        native.cmd(json!({"cmd": "owner_script", "mode": receipt}));
        let mut quiet = Self {
            daemon: None,
            native,
            dir,
            harness,
            store,
            address,
        };
        quiet.start_daemon();
        quiet
    }

    /// Starts the daemon and waits for both sockets.
    fn start_daemon(&mut self) {
        let log = std::fs::File::create(self.dir.0.join("daemon.log")).unwrap();
        let daemon = spawn_native_daemon(&self.dir.0.join("daemon.toml"), log.into());
        self.daemon = Some(daemon);
        let serving = eventually(10_000, || {
            UnixStream::connect(self.channel()).is_ok()
                && UnixStream::connect(self.dir.0.join("core.sock")).is_ok()
        });
        assert!(serving, "{}", self.log());
    }

    /// What the current daemon logged.
    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.0.join("daemon.log")).unwrap()
    }

    /// The native channel.
    fn channel(&self) -> PathBuf {
        self.dir.0.join("ch/c.sock")
    }

    /// The registration line of the live harness in `turn`.
    fn line(&mut self, turn: &str) -> Value {
        let pid = self.native.cmd(json!({"cmd": "owner_log"}))["harness_pid"].clone();
        let pid = u32::try_from(pid.as_u64().unwrap()).unwrap();
        json!({
            "op": "session_register", "v": 1, "harness": self.harness,
            "session_id": SESSION, "store": self.store, "native_pid": pid,
            "native_start_time": bridge_adapters::os::process_facts(pid).unwrap().start_time,
            "owner_socket": self.dir.0.join("ow/o.sock"), "features": ["active_v1"],
            "producer_uid": own_uid(), "producers": [PUBLISHERS[0]], "turn": turn,
        })
    }

    /// Lets the owner send `line` as a registration; answers the reply.
    fn open(&mut self, line: &Value) -> Value {
        let channel = self.channel();
        self.native
            .cmd(json!({"cmd": "session_open", "channel": channel, "line": line}))
    }

    /// Registers the live session in `turn`.
    fn register(&mut self, turn: &str) {
        let line = self.line(turn);
        assert_eq!(
            self.open(&line),
            json!({"result": "ok"}),
            "{}",
            self.harness
        );
    }

    /// Reports a turn state on the open registration.
    fn turn(&mut self, turn: &str) {
        let line = json!({"op": "session_turn", "turn": turn});
        let sent = self
            .native
            .cmd(json!({"cmd": "session_send", "line": line}));
        assert_eq!(sent["ok"], true);
    }

    /// Publishes `event` as `publisher`; mode `urgent` is an urgent message.
    fn publish(&self, publisher: &str, mode: &str, event: &str) -> Value {
        let output = std::process::Command::new(fixture_exe())
            .arg("publish")
            .arg(self.dir.0.join("core.sock"))
            .arg(self.dir.0.join(publisher))
            .arg(self.address.to_canonical_string())
            .args([mode, event, &format!("TEXT_{event}")])
            .output()
            .unwrap();
        serde_json::from_slice(&output.stdout).unwrap()
    }

    /// Publishes an event the daemon must accept.
    fn accept(&self, publisher: &str, mode: &str, event: &str) {
        let reply = self.publish(publisher, mode, event);
        assert!(reply.get("Published").is_some(), "{event}: {reply}");
    }

    /// Every request the owner received.
    fn frames(&mut self) -> Vec<Value> {
        let log = self.native.cmd(json!({"cmd": "owner_log"}));
        log["frames"].as_array().unwrap().clone()
    }

    /// Waits for request number `count` and checks that it carries `event` alone.
    fn delivered(&mut self, count: usize, event: &str, wake_only: bool) {
        assert!(
            eventually(15_000, || self.frames().len() >= count),
            "{}: {event} was not delivered",
            self.harness
        );
        let frames = self.frames();
        assert_eq!(frames.len(), count, "{frames:?}");
        let frame = &frames[count - 1];
        assert_eq!(frame["source"]["event_id"], event, "{frame}");
        assert_eq!(frame["source"]["producer"], PUBLISHERS[0], "{frame}");
        assert_eq!(frame["wake_only"], wake_only, "{frame}");
    }

    /// Checks that the owner gets nothing beyond `count` requests for a while.
    fn quiet_at(&mut self, count: usize) {
        std::thread::sleep(std::time::Duration::from_millis(2_500));
        assert_eq!(self.frames().len(), count, "{:?}", self.frames());
    }
}

/// Runs one independent case per value at the same time.
fn each<T: Copy + Send + Sync>(cases: &[T], case: impl Fn(T) + Sync) {
    std::thread::scope(|scope| {
        for value in cases {
            scope.spawn(|| case(*value));
        }
    });
}

/// UID of this test process.
fn own_uid() -> u32 {
    bridge_adapters::os::process_facts(std::process::id())
        .and_then(|facts| facts.uid)
        .unwrap()
}

/// Sends one line to `channel` from this process, which is no harness's parent.
fn ask(channel: &Path, line: &Value) -> Value {
    let mut stream = UnixStream::connect(channel).unwrap();
    writeln!(stream, "{line}").unwrap();
    let mut reply = String::new();
    BufReader::new(stream).read_line(&mut reply).unwrap();
    serde_json::from_str(&reply).unwrap()
}

/// Without any hook, a registered session takes an urgent message during a turn
/// and other messages once idle, each once. A foreign producer is refused, and
/// the end of the connection ends delivery.
#[test]
fn a_registered_session_takes_messages_without_hooks() {
    each(&HARNESSES, |harness| {
        let mut quiet = Quiet::new(harness);
        quiet.register("running");
        for mode in ["urgent", "message", "inject", "auto"] {
            let reply = quiet.publish(PUBLISHERS[1], mode, &format!("foreign-{mode}"));
            assert_eq!(reply["Error"]["class"], "forbidden", "{mode}: {reply}");
        }
        quiet.accept(PUBLISHERS[0], "message", "normal-1");
        quiet.accept(PUBLISHERS[0], "urgent", "urgent-1");
        quiet.delivered(1, "urgent-1", false);
        quiet.quiet_at(1);
        quiet.turn("idle");
        quiet.delivered(2, "normal-1", true);
        quiet.accept(PUBLISHERS[0], "urgent", "urgent-2");
        quiet.delivered(3, "urgent-2", true);
        assert_eq!(
            quiet.native.cmd(json!({"cmd": "session_close"}))["ok"],
            true
        );
        std::thread::sleep(std::time::Duration::from_millis(300));
        quiet.accept(PUBLISHERS[0], "urgent", "urgent-3");
        quiet.quiet_at(3);
        quiet.register("running");
        quiet.delivered(4, "urgent-3", false);
    });
}

/// A restarted daemon knows nothing until the owner registers again. An event of
/// a foreign producer accepted in between never reaches the session, and an own
/// one arrives once.
#[test]
fn a_restart_needs_a_new_registration_and_keeps_foreign_events_out() {
    each(&[Harness::CODEX, Harness::CLAUDE_CODE], |harness| {
        let mut quiet = Quiet::new(harness);
        quiet.accept(PUBLISHERS[1], "urgent", "foreign-early");
        quiet.register("running");
        quiet.accept(PUBLISHERS[0], "urgent", "own-1");
        quiet.delivered(1, "own-1", false);
        quiet.daemon = None;
        quiet.start_daemon();
        quiet.accept(PUBLISHERS[1], "urgent", "foreign-late");
        quiet.accept(PUBLISHERS[0], "urgent", "own-2");
        quiet.quiet_at(1);
        quiet.register("running");
        quiet.delivered(2, "own-2", false);
        quiet.turn("idle");
        quiet.quiet_at(2);
        let reply = quiet.publish(PUBLISHERS[1], "urgent", "foreign-after");
        assert_eq!(reply["Error"]["class"], "forbidden", "{reply}");
    });
}

/// A hook of the same harness, such as a `SessionStart` for a memory brief,
/// neither makes a running session look idle nor lifts the producer limit,
/// whether it fires before or after the registration. The session keeps the inject
/// path of its hooks, also after messages were delivered.
#[test]
fn a_hook_of_the_same_harness_does_not_override_the_registration() {
    let cases = [
        (Harness::CODEX, true),
        (Harness::CODEX, false),
        (Harness::CLAUDE_CODE, true),
        (Harness::CLAUDE_CODE, false),
    ];
    each(&cases, |(harness, hook_first)| {
        let mut quiet = Quiet::new(harness);
        let channel = quiet.channel();
        let start = |quiet: &mut Quiet, event: &str| {
            let reply = quiet.native.hook(&channel, harness, hook(event, SESSION));
            assert_eq!(reply["status"], 0, "{reply}");
        };
        if hook_first {
            start(&mut quiet, "SessionStart");
            quiet.accept(PUBLISHERS[1], "auto", "foreign-early");
        }
        quiet.register("running");
        if !hook_first {
            start(&mut quiet, "SessionStart");
        }
        quiet.accept(PUBLISHERS[0], "message", "normal-1");
        quiet.quiet_at(0);
        quiet.accept(PUBLISHERS[0], "urgent", "urgent-1");
        quiet.delivered(1, "urgent-1", false);
        // Core still knows the inject path, before any later hook. A context point
        // drains it, and would hand out foreign work without the limit.
        quiet.accept(PUBLISHERS[0], "inject", "inject-1");
        let prompt = hook("UserPromptSubmit", SESSION);
        let reply = quiet.native.hook(&channel, harness, prompt);
        assert_eq!(reply["status"], 0, "{reply}");
        let context = reply["stdout"].as_str().unwrap();
        assert!(context.contains("TEXT_inject-1"), "{reply}");
        assert!(!context.contains("foreign"), "{reply}");
        let reply = quiet.publish(PUBLISHERS[1], "auto", "foreign-auto");
        assert_eq!(reply["Error"]["class"], "forbidden", "{reply}");
        quiet.turn("idle");
        quiet.delivered(2, "normal-1", true);
        quiet.quiet_at(2);
        quiet.accept(PUBLISHERS[0], "inject", "inject-2");
    });
}

/// Only the exact parent of the named live harness can register it, with a store,
/// producers and account that this daemon serves. A session of another live
/// harness is refused.
#[test]
fn a_false_registration_is_refused() {
    let mut quiet = Quiet::new(Harness::CODEX);
    let line = quiet.line("running");
    let refused = |reply: &Value, class: &str| {
        assert_eq!(reply["result"], "refused", "{reply}");
        assert_eq!(reply["class"], class, "{reply}");
    };
    // A process of the same user that is not the harness's parent.
    refused(&ask(&quiet.channel(), &line), "not_evidence");
    let started = line["native_start_time"].as_u64().unwrap();
    let ten: Vec<String> = (0..10).map(|index| format!("p{index}")).collect();
    for (key, value) in [
        ("v", json!(2)),
        ("harness", json!(Harness::CLAUDE_CODE)),
        ("store", json!(quiet.dir.0)),
        ("native_pid", json!(std::process::id())),
        ("native_start_time", json!(started + 1)),
        ("owner_socket", json!(quiet.dir.0.join("core.sock"))),
        ("producer_uid", json!(own_uid() + 1)),
        ("producers", json!([])),
        ("producers", json!(ten)),
        ("turn", json!("unknown")),
        ("extra", json!(true)),
    ] {
        let mut changed = line.clone();
        changed[key] = value;
        refused(&quiet.open(&changed), "not_evidence");
    }
    assert_eq!(quiet.open(&line), json!({"result": "ok"}));
    // A second harness of the same store cannot take the live session over.
    let directory = quiet.dir.0.join("o2");
    let mut other = Harnessed::start_hidden(Harness::CODEX, &quiet.store, &directory);
    let pid = other.cmd(json!({"cmd": "owner_log"}))["harness_pid"].clone();
    let pid = u32::try_from(pid.as_u64().unwrap()).unwrap();
    let mut second = line.clone();
    second["native_pid"] = json!(pid);
    second["native_start_time"] =
        json!(bridge_adapters::os::process_facts(pid).unwrap().start_time);
    second["owner_socket"] = json!(directory.join("o.sock"));
    let open = json!({"cmd": "session_open", "channel": quiet.channel(), "line": second});
    refused(&other.cmd(open.clone()), "conflicting");
    // Nor can its hook.
    let reply = other.hook(&quiet.channel(), Harness::CODEX, hook("Stop", SESSION));
    let refusal = reply["stderr"].as_str().unwrap();
    assert!(refusal.contains("refused (conflicting)"), "{reply}");
    // Once the first harness ended, the session can move.
    quiet.native.cmd(json!({"cmd": "owner_stop_harness"}));
    assert_eq!(other.cmd(open), json!({"result": "ok"}));
}

/// The offer names what a registration would need, and a daemon refuses it for a
/// harness, version, account or producer list it cannot serve.
#[test]
fn an_offer_answers_before_any_harness_exists() {
    let quiet = Quiet::new(Harness::CLAUDE_CODE);
    let offer = json!({
        "op": "session_offer", "v": 1, "harness": Harness::CLAUDE_CODE,
        "producer_uid": own_uid(), "producers": [PUBLISHERS[0]],
    });
    assert_eq!(ask(&quiet.channel(), &offer), json!({"result": "ok"}));
    for (key, value) in [
        ("v", json!(2)),
        ("harness", json!(Harness::CODEX)),
        ("producer_uid", json!(own_uid() + 1)),
        ("producers", json!([])),
    ] {
        let mut changed = offer.clone();
        changed[key] = value;
        let reply = ask(&quiet.channel(), &changed);
        assert_eq!(reply["result"], "refused", "{key}: {reply}");
    }
}
