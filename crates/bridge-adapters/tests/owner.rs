//! Native-owner wake route boundary tests over real owned processes.
//!
//! A scripted stand-in owner (a fixture process) is the exact direct parent of
//! a stand-in harness; the real adapter channel, hooks, registry, core custody
//! and the real Codex and Claude carriers run unchanged. The tests prove the
//! route's fences and outcome mapping; they do not establish a native turn or
//! context in a real model.

use crate::common;

use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bridge_adapters::claude::{ClaudeLaterCarrier, ClaudeTiming};
use bridge_adapters::codex::CodexQueueCarrier;
use bridge_adapters::server::Custody;
use bridge_core::dispatch::{
    ACTIVE_INPUT_ROUTE, AttemptRecord, AttemptState, DispatchCarrier, DispatchReport,
    DispatchTiming, EffectiveMode, Outcome, Selection, dispatch_message,
};
use bridge_core::{
    Envelope, EventId, Harness, Kind, Metadata, Mode, NativeAddress, Payload, Policy, PublisherId,
};
use common::*;
use serde_json::{Value, json};

/// The session identifier every rig addresses.
const SESSION: &str = "owned-1";

/// The real carrier of `harness` over the stores of `lab`; `opt_in` tells whether
/// it honors active input.
fn carrier(lab: &Lab, harness: Harness, opt_in: bool) -> Box<dyn DispatchCarrier> {
    match harness {
        Harness::CODEX => {
            let carrier = CodexQueueCarrier::new(
                Arc::clone(&lab.registry),
                "/usr/bin/sandbox-exec".into(),
                Duration::from_secs(10),
            );
            Box::new(if opt_in {
                carrier.with_active_input()
            } else {
                carrier
            })
        }
        Harness::CLAUDE_CODE => {
            let carrier = ClaudeLaterCarrier::new(
                Arc::clone(&lab.registry),
                Arc::clone(&lab.storage) as Arc<dyn Custody>,
                ClaudeTiming::default(),
            )
            .unwrap();
            Box::new(if opt_in {
                carrier.with_active_input()
            } else {
                carrier
            })
        }
        _ => {
            let carrier =
                bridge_adapters::owner_only::OwnerOnlyCarrier::new(Arc::clone(&lab.registry));
            Box::new(if opt_in {
                carrier.with_active_input()
            } else {
                carrier
            })
        }
    }
}

/// One scripted owner, its direct-child harness, the carrier under test and
/// the legacy queue/inbox observers that must stay untouched.
struct Rig {
    /// The lab (stores, registry, custody, channel).
    lab: Lab,
    /// The owner process; commands to the harness are forwarded.
    native: Harnessed,
    /// Which native product the harness stands in for.
    harness: Harness,
    /// Recipient address.
    address: NativeAddress,
    /// The real carrier of that harness.
    carrier: Box<dyn DispatchCarrier>,
    /// Owner socket path (`o.sock` in a private directory).
    socket: PathBuf,
}

impl Rig {
    /// Starts an owner and harness, binds the recipient through real hooks and
    /// leaves it positively idle (`Stop`). The registry names no owner path or
    /// digest. Legacy routes are armed: a fake Claude inbox that would accept, a
    /// Codex helper that would queue.
    fn new(tag: &str, harness: Harness) -> Rig {
        Rig::with_owner_exe(tag, harness, None)
    }

    /// Like [`Rig::new`] with the owner process started from `owner_exe` (a copy
    /// of the fixture) while its harness child still runs the shared fixture, so
    /// only the owner executable can be made unsafe or changed.
    fn with_owner_exe(tag: &str, harness: Harness, owner_exe: Option<&Path>) -> Rig {
        Rig::build(tag, harness, owner_exe, None, true)
    }

    /// Like [`Rig::new`] with the owner advertising `features`; `opt_in` tells
    /// whether the carrier honors active input, as the standalone daemon does.
    fn with_features(tag: &str, harness: Harness, features: Option<&str>, opt_in: bool) -> Rig {
        Rig::build(tag, harness, None, features, opt_in)
    }

    /// Builds the rig described by the constructors above.
    fn build(
        tag: &str,
        harness: Harness,
        owner_exe: Option<&Path>,
        features: Option<&str>,
        opt_in: bool,
    ) -> Rig {
        let lab = Lab::new(tag);
        let store = match harness {
            Harness::CODEX => lab.codex_store.clone(),
            Harness::CLAUDE_CODE => lab.claude_store.clone(),
            Harness::OPENCODE => lab.opencode_store.clone(),
            _ => lab.generic_store.clone(),
        };
        let directory = lab.dir.0.join("ow");
        let mut native = match (owner_exe, features) {
            (Some(exe), _) => Harnessed::start_owned_from(exe, harness, &store, &directory),
            (None, Some(features)) => {
                Harnessed::start_owned_with_features(harness, &store, &directory, features)
            }
            (None, None) => Harnessed::start_owned(harness, &store, &directory),
        };
        let address = match harness {
            Harness::CODEX => lab.codex_address(SESSION),
            Harness::CLAUDE_CODE => lab.claude_address(SESSION),
            Harness::OPENCODE => lab.opencode_address(SESSION),
            _ => lab.generic_address(SESSION),
        };
        match harness {
            Harness::CODEX => {
                std::fs::write(lab.codex_store.join("behavior"), "accept").unwrap();
                std::fs::write(lab.codex_store.join("probe_port"), "9").unwrap();
            }
            Harness::CLAUDE_CODE => {
                native.cmd(json!({"cmd": "inbox", "session_id": SESSION, "behavior": "delivered"}));
            }
            _ => {}
        }
        let carrier = carrier(&lab, harness, opt_in);
        let mut rig = Rig {
            socket: directory.join("o.sock"),
            lab,
            native,
            harness,
            address,
            carrier,
        };
        rig.hook("SessionStart");
        rig.hook("Stop");
        rig
    }

    /// Fires one real hook of the recipient session through the harness.
    fn hook(&mut self, event: &str) {
        let reply = self
            .native
            .hook(&self.lab.socket, self.harness, common::hook(event, SESSION));
        assert_eq!(reply["status"], 0, "{reply}");
    }

    /// Chooses the receipt the scripted owner answers next requests with.
    fn script(&mut self, mode: &str) {
        self.native
            .cmd(json!({"cmd": "owner_script", "mode": mode}));
    }

    /// The owner's observation log (`probes`, strict `frames`, `harness_pid`).
    fn log(&mut self) -> Value {
        self.native.cmd(json!({"cmd": "owner_log"}))
    }

    /// Number of request frames the owner received.
    fn frames(&mut self) -> usize {
        self.log()["frames"].as_array().unwrap().len()
    }

    /// Frames received by the armed legacy path: Codex helper queue entries or
    /// Claude inbox frames. Must stay zero whenever the owner route is selected.
    fn legacy(&mut self) -> usize {
        match self.harness {
            Harness::CODEX => std::fs::read_to_string(self.lab.codex_store.join("queue.jsonl"))
                .map(|text| text.lines().count())
                .unwrap_or(0),
            Harness::CLAUDE_CODE => self.native.cmd(json!({"cmd": "frames"}))["frames"]
                .as_array()
                .map_or(0, Vec::len),
            _ => 0,
        }
    }

    /// Publishes `payload` and drives one message-path dispatch.
    fn send(&mut self, event: &str, mode: Mode, payload: &str) -> DispatchReport {
        self.lab.publish(event, &self.address, mode, payload);
        self.dispatch()
    }

    /// Publishes one urgent message and drives one message-path dispatch.
    fn send_urgent(&mut self, event: &str) -> DispatchReport {
        self.lab
            .publish_class(event, &self.address, Mode::Message, "steer marker", true);
        self.dispatch()
    }

    /// Drives one message-path dispatch.
    fn dispatch(&mut self) -> DispatchReport {
        dispatch_message(
            &self.lab.storage,
            self.carrier.as_mut(),
            &self.address,
            &now,
            &DispatchTiming::default(),
        )
        .unwrap()
    }

    /// The durable attempt state of an event, if it was ever attempted.
    fn state(&self, event: &str) -> Option<AttemptState> {
        self.lab.attempt(event).map(|attempt| attempt.state)
    }

    /// The accepting script for this harness.
    fn accept(&self) -> &'static str {
        match self.harness {
            Harness::CODEX => "codex_accept",
            Harness::CLAUDE_CODE => "claude_accept",
            Harness::OPENCODE => "opencode_accept",
            _ => "zlab_accept",
        }
    }
}

/// The real daemon preserves genuine owner delivery when the legacy helper launcher is absent.
/// This is synthetic IPC/process evidence, not a real model wake receipt.
#[test]
fn daemon_without_codex_helper_preserves_verified_owner_delivery() {
    check_daemon_owner_delivery(Harness::CODEX, None);
}

/// The standalone daemon honors an owner of each built-in harness that
/// advertises active input: its request names the event.
#[test]
fn daemon_honors_the_active_input_feature() {
    for harness in [Harness::CODEX, Harness::CLAUDE_CODE, Harness::OPENCODE] {
        check_daemon_owner_delivery(harness, Some("active_v1"));
    }
}

/// Publishes one message through a real daemon to an idle owned recipient of
/// `harness` whose owner advertises `features`, and checks the one request it
/// receives.
fn check_daemon_owner_delivery(harness: Harness, features: Option<&str>) {
    let (name, receipt) = match harness {
        Harness::CODEX => ("Codex", "codex_accept"),
        Harness::CLAUDE_CODE => ("ClaudeCode", "claude_accept"),
        _ => ("OpenCode", "opencode_accept"),
    };
    let dir = TempDir::new("ownh");
    let store = dir.0.join("xs");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&store)
        .unwrap();
    let channel_dir = dir.0.join("ch");
    bridge_adapters::server::private_directory(&channel_dir).unwrap();
    let channel = channel_dir.join("c.sock");
    let core = dir.0.join("core.sock");
    let token_file = dir.0.join("producer.token");
    let token = "synthetic-owner-test-token-0123456789";
    std::fs::write(&token_file, token).unwrap();
    std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let absent = dir.0.join("absent-confinement");
    assert!(!absent.exists());
    let address = NativeAddress::new(HOST, harness, "daemon-lab", SESSION).unwrap();
    let config = format!(
        r#"database = "{db}"
socket = "{core}"
[limits]
max_admitted_events = 100
[[grant]]
token = "{token}"
publisher = "probe-pub"
recipients = ["{address}"]
kinds = ["bridge.probe"]
modes = ["message"]
policies = ["keep_all"]
[adapters]
channel = "{channel}"
host_id = "{HOST}"
sandbox = "{absent}"
[[adapters.harnesses]]
harness = "{name}"
namespace = "daemon-lab"
inject = false
message = true
executable_markers = ["bridge-fixture"]
"#,
        db = dir.0.join("b.db").display(),
        core = core.display(),
        channel = channel.display(),
        absent = absent.display(),
        address = address.to_canonical_string()
    );
    let config_path = dir.0.join("daemon.toml");
    std::fs::write(&config_path, config).unwrap();
    // Reaped on every exit path, including a failed assertion.
    let _daemon = spawn_native_daemon(&config_path, std::process::Stdio::null());
    assert!(eventually(5_000, || channel.exists() && core.exists()));
    let owner = dir.0.join("ow");
    let mut native = match features {
        Some(features) => Harnessed::start_owned_with_features(harness, &store, &owner, features),
        None => Harnessed::start_owned(harness, &store, &owner),
    };
    native.cmd(json!({"cmd":"owner_script","mode":receipt}));
    for event in ["SessionStart", "Stop"] {
        assert_eq!(
            native.hook(&channel, harness, hook(event, SESSION))["status"],
            0
        );
    }
    let output = std::process::Command::new(fixture_exe())
        .arg("publish")
        .arg(&core)
        .arg(&token_file)
        .arg(address.to_canonical_string())
        .args(["message", "without-helper", "owner marker"])
        .output()
        .unwrap();
    let published: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(published.get("Published").is_some(), "{published}");
    assert!(eventually(5_000, || native.cmd(json!({"cmd":"owner_log"}))
        ["frames"]
        .as_array()
        .is_some_and(|frames| frames.len() == 1)));
    let request = native.cmd(json!({"cmd":"owner_log"}))["frames"][0].clone();
    assert_eq!(request["wake_only"], true);
    let source = request.get("source").cloned();
    assert_eq!(
        source,
        features.map(|_| json!({"producer":"probe-pub","event_id":"without-helper","scope":null}))
    );
    assert!(
        !store.join("queue.jsonl").exists(),
        "owner delivery never invokes a helper"
    );
    native.stop();
}

/// Without both an owner and confinement the carrier holds before reserving any native attempt.
#[test]
fn absent_owner_and_codex_helper_are_unavailable_without_effect() {
    let lab = Lab::new("nooh");
    let mut native = Harnessed::start(Harness::CODEX, &lab.codex_store);
    for event in ["SessionStart", "Stop"] {
        native.hook(&lab.socket, Harness::CODEX, hook(event, SESSION));
    }
    let address = lab.codex_address(SESSION);
    assert!(
        lab.registry
            .lock()
            .unwrap()
            .attest_recipient(&address)
            .is_ok(),
        "the native hook really admitted this binding"
    );
    let mut carrier = CodexQueueCarrier::new(
        Arc::clone(&lab.registry),
        lab.dir.0.join("absent-confinement"),
        Duration::from_secs(10),
    );
    assert!(carrier.attest(&address).is_err());
    lab.publish("no-owner", &address, Mode::Message, "must remain held");
    let report = dispatch_message(
        &lab.storage,
        &mut carrier,
        &address,
        &now,
        &DispatchTiming::default(),
    )
    .unwrap();
    assert!(matches!(report, DispatchReport::Held(_)), "{report:?}");
    assert!(lab.attempt("no-owner").is_none());
    assert!(!lab.codex_store.join("queue.jsonl").exists());
    native.stop();
}

/// All supported harnesses: a positively idle recipient gets exactly one closed
/// six-key frame carrying the frozen manifest and exact native identity; the
/// accepted receipt is native acceptance; a second dispatch sends nothing
/// more; Auto and Message both use the owner route; no legacy queue or inbox
/// is used, and Claude needs no inbox descriptor.
#[test]
fn idle_owner_receives_one_exact_frame_for_supported_harnesses() {
    for harness in [
        Harness::CODEX,
        Harness::CLAUDE_CODE,
        Harness::OPENCODE,
        GENERIC,
    ] {
        let mut rig = Rig::new("ow1", harness);
        if harness == Harness::CLAUDE_CODE {
            // No descriptor may be needed: a descriptor-less Claude is held by
            // the legacy route but is woken through its owner.
            let sessions = rig.lab.claude_store.join("sessions");
            let _ = std::fs::remove_dir_all(sessions);
        }
        rig.script(rig.accept());
        let report = rig.send("evt-1", Mode::Message, "wake marker");
        assert!(
            matches!(
                report,
                DispatchReport::Sent {
                    state: AttemptState::NativeAccepted,
                    ..
                }
            ),
            "{harness:?}: {report:?}"
        );
        let log = rig.log();
        let frames = log["frames"].as_array().unwrap();
        assert_eq!(frames.len(), 1, "{harness:?}");
        let frame = frames[0].as_object().unwrap();
        let mut keys: Vec<_> = frame.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "call_id",
                "native_pid",
                "native_start_time",
                "text",
                "thread_id",
                "wake_only"
            ]
        );
        let attempt = rig.lab.attempt("evt-1").unwrap();
        assert_eq!(frame["thread_id"], SESSION);
        assert_eq!(frame["text"], attempt.manifest.as_str());
        assert_eq!(frame["wake_only"], true);
        assert!(
            frame["call_id"]
                .as_str()
                .unwrap()
                .starts_with("agent-bridge-")
        );
        let pid = log["harness_pid"].as_u64().unwrap();
        assert_eq!(frame["native_pid"], pid);
        let facts = bridge_adapters::os::process_facts(pid as u32).unwrap();
        assert_eq!(frame["native_start_time"], facts.start_time);
        assert_eq!(rig.legacy(), 0, "{harness:?}: legacy route must stay idle");

        // Nothing more is sent for the accepted event.
        let again = dispatch_message(
            &rig.lab.storage,
            rig.carrier.as_mut(),
            &rig.address,
            &now,
            &DispatchTiming::default(),
        )
        .unwrap();
        assert!(!matches!(again, DispatchReport::Sent { .. }), "{again:?}");
        assert_eq!(rig.frames(), 1);

        // Auto resolves to the message path for a positively idle recipient.
        let auto = rig.send("evt-2", Mode::Auto, "auto marker");
        assert!(
            matches!(
                auto,
                DispatchReport::Sent {
                    state: AttemptState::NativeAccepted,
                    ..
                }
            ),
            "{auto:?}"
        );
        assert_eq!(rig.frames(), 2);
        assert_eq!(rig.legacy(), 0);
        rig.native.stop();
    }
}

/// Every receipt shape maps conservatively after the write: a correlated,
/// finitely coded refusal is known-unsent; all other deviations and every
/// unknown are retained as outcome-unknown, and an unknown attempt is never
/// sent again nor routed through the legacy queue or inbox.
#[test]
fn receipts_after_the_write_map_conservatively_and_never_resend() {
    let cases: [(&str, bool); 16] = [
        ("known_unsent:not_idle", true),
        ("known_unsent:awaiting_input", true),
        ("known_unsent:budget", true),
        ("known_unsent:conflict", true),
        ("known_unsent:free text", false),
        ("unknown:native_uncertain", false),
        ("unknown:channel_failed", false),
        ("silent", false),
        ("wrong_call", false),
        ("extra_key", false),
        ("dup_key", false),
        ("garbage", false),
        ("claude_accept", false),
        ("codex_accept", false),
        ("opencode_accept", false),
        ("known_unsent:", false),
    ];
    for harness in [Harness::CODEX, Harness::CLAUDE_CODE, Harness::OPENCODE] {
        for (mode, known_unsent) in cases {
            let wrong_protocol = match harness {
                Harness::CODEX => matches!(mode, "claude_accept" | "opencode_accept"),
                Harness::CLAUDE_CODE => matches!(mode, "codex_accept" | "opencode_accept"),
                Harness::OPENCODE => matches!(mode, "codex_accept" | "claude_accept"),
                _ => unreachable!("built-in harnesses only"),
            };
            let right_protocol = matches!(
                (harness, mode),
                (Harness::CODEX, "codex_accept")
                    | (Harness::CLAUDE_CODE, "claude_accept")
                    | (Harness::OPENCODE, "opencode_accept")
            );
            if right_protocol {
                continue;
            }
            let mut rig = Rig::new("ow2", harness);
            rig.script(mode);
            let report = rig.send("evt-r", Mode::Message, "marker");
            let expected = if known_unsent {
                AttemptState::KnownUnsent
            } else {
                AttemptState::OutcomeUnknown
            };
            assert!(
                matches!(report, DispatchReport::Sent { state, .. } if state == expected),
                "{harness:?} {mode} wrong_protocol={wrong_protocol}: {report:?}"
            );
            assert_eq!(rig.frames(), 1, "{harness:?} {mode}");
            // Repeated drives never resend and never reach a legacy route.
            for _ in 0..3 {
                let _ = dispatch_message(
                    &rig.lab.storage,
                    rig.carrier.as_mut(),
                    &rig.address,
                    &now,
                    &DispatchTiming::default(),
                );
            }
            if !known_unsent {
                assert_eq!(rig.frames(), 1, "{harness:?} {mode}: no resend");
                assert_eq!(rig.state("evt-r"), Some(AttemptState::OutcomeUnknown));
            }
            assert_eq!(rig.legacy(), 0, "{harness:?} {mode}: no fallback");
            rig.native.stop();
        }
    }
}

/// A foreign listener standing where the owner socket should be. It counts the
/// connections that deliver at least one byte, and is shut down and joined
/// deterministically instead of being left blocked in `accept`.
struct Watch {
    /// Set to ask the listener thread to drain pending connections and exit.
    stop: Arc<AtomicBool>,
    /// Connections that delivered at least one byte.
    seen: Arc<AtomicUsize>,
    /// The listener thread; taken by [`Watch::finish`].
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Watch {
    /// Serves `listener` on a thread that polls without blocking, reads each
    /// accepted connection for at most 300 ms, and after `stop` is set makes
    /// one last pass over the connections already queued before exiting.
    fn start(listener: UnixListener) -> Watch {
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(AtomicUsize::new(0));
        let (flag, counter) = (Arc::clone(&stop), Arc::clone(&seen));
        let thread = std::thread::spawn(move || {
            loop {
                let stopping = flag.load(Ordering::SeqCst);
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(Duration::from_millis(300)))
                            .unwrap();
                        let mut byte = [0; 1];
                        if stream.read(&mut byte).unwrap_or(0) > 0 {
                            counter.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                    Err(_) if stopping => break,
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        });
        Watch {
            stop,
            seen,
            thread: Some(thread),
        }
    }

    /// Stops the listener, joins its thread (every connection queued before the
    /// call has been examined by then) and returns how many sent a byte.
    fn finish(mut self) -> usize {
        self.stop.store(true, Ordering::SeqCst);
        self.thread.take().unwrap().join().unwrap();
        self.seen.load(Ordering::SeqCst)
    }
}

impl Drop for Watch {
    /// Asks a listener that was never finished (a failed assertion) to exit.
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// Every unprovable or non-idle condition sends nothing: no owner frame, no
/// legacy queue entry, no inbox frame. Covers active, awaiting-input and
/// ended recipients, a stopped harness, a dead
/// owner, a replaced socket (the new listener sees no byte), a symlinked
/// locator and a socket that is not private.
#[test]
fn unprovable_or_non_idle_recipients_send_nothing_and_never_fall_back() {
    let cases = [
        "active",
        "awaiting",
        "ended",
        "harness_stopped",
        "owner_dead",
        "replaced",
        "symlinked",
        "loose_mode",
    ];
    for harness in [Harness::CODEX, Harness::CLAUDE_CODE] {
        for case in cases {
            let mut rig = Rig::new("ow3", harness);
            rig.script(rig.accept());
            let mut watch: Option<Watch> = None;
            match case {
                "active" => rig.hook("UserPromptSubmit"),
                "awaiting" => rig.hook("PermissionRequest"),
                "ended" => rig.hook("SessionEnd"),
                "harness_stopped" => {
                    rig.native.cmd(json!({"cmd": "owner_stop_harness"}));
                }
                "owner_dead" => {
                    rig.native.cmd(json!({"cmd": "owner_die"}));
                }
                "replaced" | "symlinked" => {
                    // A different process (this test) now answers at the
                    // locator path; it is not the harness's direct parent.
                    let other = rig.socket.with_file_name("x.sock");
                    let _ = std::fs::remove_file(&rig.socket);
                    let listener = UnixListener::bind(if case == "replaced" {
                        &rig.socket
                    } else {
                        &other
                    })
                    .unwrap();
                    if case == "symlinked" {
                        std::os::unix::fs::symlink(&other, &rig.socket).unwrap();
                    }
                    watch = Some(Watch::start(listener));
                }
                "loose_mode" => {
                    std::fs::set_permissions(&rig.socket, std::fs::Permissions::from_mode(0o644))
                        .unwrap();
                }
                _ => {}
            }
            let report = rig.send("evt-n", Mode::Message, "marker");
            assert!(
                !matches!(
                    report,
                    DispatchReport::Sent {
                        state: AttemptState::NativeAccepted
                            | AttemptState::OutcomeUnknown
                            | AttemptState::WrittenNoReceipt,
                        ..
                    }
                ),
                "{harness:?} {case}: {report:?}"
            );
            let bytes = watch.take().map_or(0, Watch::finish);
            assert_eq!(
                bytes, 0,
                "{harness:?} {case}: the foreign listener got a byte"
            );
            // A dead owner cannot be queried; its harness exits with it.
            if case != "owner_dead" {
                assert_eq!(rig.frames(), 0, "{harness:?} {case}");
                assert_eq!(rig.legacy(), 0, "{harness:?} {case}: no fallback");
            }
            rig.native.stop();
        }
    }
}

/// The send path itself re-validates and guards before writing: a changed
/// endpoint epoch and a core attempt with less than 35 seconds left are
/// known-unsent with zero frames, while 35 seconds or more send exactly once.
#[test]
fn send_fences_epoch_and_remaining_budget_before_any_write() {
    for harness in [Harness::CODEX, Harness::CLAUDE_CODE] {
        let mut rig = Rig::new("ow4", harness);
        rig.script(rig.accept());
        let attestation = rig.carrier.attest(&rig.address).unwrap();
        rig.lab
            .publish("evt-g", &rig.address, Mode::Message, "guarded");
        let record = match rig
            .lab
            .storage
            .lock()
            .unwrap()
            .reserve_next(
                &attestation,
                EffectiveMode::Message,
                now(),
                &DispatchTiming::default(),
            )
            .unwrap()
        {
            Selection::Attempt(record) => *record,
            other => panic!("{other:?}"),
        };
        let mut stale = record.clone();
        stale.fence.endpoint_epoch += 1;
        let mut short = record.clone();
        short.deadline_ms = now() + 34_000;
        let mut expired = record.clone();
        expired.deadline_ms = now().saturating_sub(1);
        for (label, attempt) in [("epoch", stale), ("short", short), ("expired", expired)] {
            let outcome = rig.carrier.send(&attempt);
            assert!(
                if label == "epoch" {
                    matches!(outcome, Outcome::DeferredKnownUnsent { .. })
                } else {
                    matches!(outcome, Outcome::KnownUnsent { .. })
                },
                "{harness:?} {label}: {outcome:?}"
            );
            assert_eq!(rig.frames(), 0, "{harness:?} {label}");
        }
        let mut enough = record.clone();
        enough.deadline_ms = now() + 60_000;
        let outcome = rig.carrier.send(&enough);
        assert!(
            matches!(outcome, Outcome::NativeAccepted { .. }),
            "{harness:?}: {outcome:?}"
        );
        assert_eq!(rig.frames(), 1);
        rig.native.stop();
    }
}

/// JSON escaping of the frozen manifest is accounted for: quotes, backslashes,
/// newlines and non-ASCII text in a large payload round-trip byte-exact in the
/// request, and the encoded frame is larger than the decoded text.
#[test]
fn escaped_large_manifest_round_trips_exactly() {
    let payload = "\"\\\n\t\u{e9}\u{1F600}".repeat(4_000);
    for harness in [Harness::CODEX, Harness::CLAUDE_CODE] {
        let mut rig = Rig::new("ow5", harness);
        rig.script(rig.accept());
        let report = rig.send("evt-big", Mode::Message, &payload);
        assert!(
            matches!(
                report,
                DispatchReport::Sent {
                    state: AttemptState::NativeAccepted,
                    ..
                }
            ),
            "{harness:?}: {report:?}"
        );
        let attempt = rig.lab.attempt("evt-big").unwrap();
        let log = rig.log();
        let text = log["frames"][0]["text"].as_str().unwrap();
        assert_eq!(text, attempt.manifest);
        assert!(text.len() > 40_000);
        rig.native.stop();
    }
}

/// An absent owner locator leaves legacy behavior untouched even when an owner
/// is running: on macOS a plain Codex harness still queues through the real confined helper;
/// a plain Claude harness still receives its inbox frame. Linux has no legacy Codex helper.
#[test]
fn absent_locator_preserves_legacy_routes() {
    let lab = Lab::new("ow6");
    // The legacy queue helper is qualified only with the real macOS confinement launcher.
    #[cfg(target_os = "macos")]
    {
        let mut codex = Harnessed::start(Harness::CODEX, &lab.codex_store);
        std::fs::write(lab.codex_store.join("behavior"), "accept").unwrap();
        std::fs::write(lab.codex_store.join("probe_port"), "9").unwrap();
        codex.hook(&lab.socket, Harness::CODEX, hook("SessionStart", SESSION));
        codex.hook(&lab.socket, Harness::CODEX, hook("Stop", SESSION));
        let address = lab.codex_address(SESSION);
        let mut carrier = CodexQueueCarrier::new(
            Arc::clone(&lab.registry),
            "/usr/bin/sandbox-exec".into(),
            Duration::from_secs(10),
        );
        lab.publish("evt-l", &address, Mode::Message, "legacy marker");
        let report = dispatch_message(
            &lab.storage,
            &mut carrier,
            &address,
            &now,
            &DispatchTiming::default(),
        )
        .unwrap();
        assert!(
            matches!(
                report,
                DispatchReport::Sent {
                    state: AttemptState::NativeAccepted,
                    ..
                }
            ),
            "{report:?}"
        );
        let queued = std::fs::read_to_string(lab.codex_store.join("queue.jsonl")).unwrap();
        assert_eq!(queued.lines().count(), 1);
        codex.stop();
    }
    let mut claude = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    claude.cmd(json!({"cmd": "inbox", "session_id": SESSION, "behavior": "delivered"}));
    claude.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", SESSION),
    );
    claude.hook(&lab.socket, Harness::CLAUDE_CODE, hook("Stop", SESSION));
    let address = lab.claude_address(SESSION);
    let mut carrier = ClaudeLaterCarrier::new(
        Arc::clone(&lab.registry),
        Arc::clone(&lab.storage) as Arc<dyn Custody>,
        ClaudeTiming::default(),
    )
    .unwrap();
    lab.publish("evt-c", &address, Mode::Message, "legacy marker");
    let report = dispatch_message(
        &lab.storage,
        &mut carrier,
        &address,
        &now,
        &DispatchTiming::default(),
    )
    .unwrap();
    assert!(matches!(report, DispatchReport::Sent { .. }), "{report:?}");
    assert_eq!(
        claude.cmd(json!({"cmd": "frames"}))["frames"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    claude.stop();
}

/// Unknown metadata is not absence: an exited process and (for a non-root
/// test user) a root-owned process whose environment cannot be read are errors
/// for the owner locator lookup, while a readable environment without the
/// variable is positive absence and one naming it yields the locator.
#[test]
fn unreadable_environment_is_not_positive_absence() {
    use std::process::{Command, Stdio};
    let spawn = |variable: (&str, &str)| {
        let child = Command::new(fixture_exe())
            .arg("harness")
            .env_clear()
            .env(variable.0, variable.1)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        exec_settled(&child);
        child
    };
    let name = "BRIDGE_NATIVE_OWNER_SOCKET";
    let mut named = spawn((name, "/x"));
    let mut plain = spawn(("OTHER", "1"));
    assert_eq!(
        bridge_adapters::os::process_env_checked(named.id(), name)
            .unwrap()
            .unwrap(),
        "/x"
    );
    assert!(
        bridge_adapters::os::process_env_checked(plain.id(), name)
            .unwrap()
            .is_none()
    );
    let me = bridge_adapters::os::process_facts(std::process::id()).unwrap();
    // A private PID namespace can run its init as this test user. Only a
    // genuinely root-owned process proves the foreign unreadable case.
    if me.uid != Some(0)
        && bridge_adapters::os::process_facts(1).is_some_and(|init| init.uid == Some(0))
    {
        assert!(bridge_adapters::os::process_env_checked(1, name).is_err());
    }
    let gone = named.id();
    for child in [&mut named, &mut plain] {
        drop(child.stdin.take());
        child.wait().unwrap();
    }
    assert!(bridge_adapters::os::process_env_checked(gone, name).is_err());
}

/// A PRESENT owner locator whose value is not valid UTF-8 is never positive
/// absence: with the legacy Codex helper queue and Claude inbox both armed and
/// the recipient positively idle, nothing is delivered through either legacy
/// route (the attempt is held), whereas a genuinely absent locator (see
/// `absent_locator_preserves_legacy_routes`) still delivers through them.
#[test]
fn present_non_utf8_locator_holds_and_never_falls_back() {
    for harness in [Harness::CODEX, Harness::CLAUDE_CODE] {
        let lab = Lab::new("ow7");
        let store = match harness {
            Harness::CODEX => lab.codex_store.clone(),
            Harness::CLAUDE_CODE => lab.claude_store.clone(),
            Harness::OPENCODE => lab.opencode_store.clone(),
            _ => lab.generic_store.clone(),
        };
        let mut native = Harnessed::start_with_locator(harness, &store, b"/not-utf8-\xff\xfe.sock");
        let (address, mut carrier): (NativeAddress, Box<dyn DispatchCarrier>) = match harness {
            Harness::CODEX => {
                std::fs::write(lab.codex_store.join("behavior"), "accept").unwrap();
                std::fs::write(lab.codex_store.join("probe_port"), "9").unwrap();
                (
                    lab.codex_address(SESSION),
                    Box::new(CodexQueueCarrier::new(
                        Arc::clone(&lab.registry),
                        "/usr/bin/sandbox-exec".into(),
                        Duration::from_secs(10),
                    )),
                )
            }
            Harness::CLAUDE_CODE => {
                native.cmd(json!({"cmd": "inbox", "session_id": SESSION, "behavior": "delivered"}));
                (
                    lab.claude_address(SESSION),
                    Box::new(
                        ClaudeLaterCarrier::new(
                            Arc::clone(&lab.registry),
                            Arc::clone(&lab.storage) as Arc<dyn Custody>,
                            ClaudeTiming::default(),
                        )
                        .unwrap(),
                    ),
                )
            }
            _ => unreachable!("built-in legacy routes only"),
        };
        for event in ["SessionStart", "Stop"] {
            let reply = native.hook(&lab.socket, harness, hook(event, SESSION));
            assert_eq!(reply["status"], 0, "{reply}");
        }
        lab.publish("evt-u", &address, Mode::Message, "legacy marker");
        let report = dispatch_message(
            &lab.storage,
            carrier.as_mut(),
            &address,
            &now,
            &DispatchTiming::default(),
        )
        .unwrap();
        assert!(
            !matches!(
                report,
                DispatchReport::Sent {
                    state: AttemptState::NativeAccepted
                        | AttemptState::OutcomeUnknown
                        | AttemptState::WrittenNoReceipt,
                    ..
                }
            ),
            "{harness:?}: {report:?}"
        );
        let legacy = match harness {
            Harness::CODEX => std::fs::read_to_string(lab.codex_store.join("queue.jsonl"))
                .map(|text| text.lines().count())
                .unwrap_or(0),
            Harness::CLAUDE_CODE => native.cmd(json!({"cmd": "frames"}))["frames"]
                .as_array()
                .map_or(0, Vec::len),
            _ => 0,
        };
        assert_eq!(legacy, 0, "{harness:?}: no legacy fallback");
        native.stop();
    }
}

/// A same-user owner process that is NOT the exact direct parent of the attested
/// harness is refused with no effect. A second scripted owner (the same
/// fixture executable, older than the harness, same user) has its socket
/// moved over the locator path, so every other fence (canonical private path,
/// mode, user, owner executable, start order) passes and only the direct-parent
/// fence can refuse it; the forged owner must receive no request frame.
#[test]
fn non_parent_owner_is_refused_with_no_effect() {
    for harness in [Harness::CODEX, Harness::CLAUDE_CODE] {
        let forged_dir = TempDir::new("ow8");
        let lab_store = TempDir::new("ow8s");
        let forged_directory = forged_dir.0.join("fo");
        let mut forged = Harnessed::start_owned(harness, &lab_store.0, &forged_directory);
        forged.cmd(json!({"cmd": "owner_script", "mode": match harness {
            Harness::CODEX => "codex_accept",
            Harness::CLAUDE_CODE => "claude_accept",
            _ => unreachable!("built-in harnesses only"),
        }}));
        std::thread::sleep(Duration::from_millis(1100));
        let mut rig = Rig::new("ow8", harness);
        rig.script(rig.accept());
        std::fs::remove_file(&rig.socket).unwrap();
        std::fs::rename(forged_directory.join("o.sock"), &rig.socket).unwrap();
        let report = rig.send("evt-f", Mode::Message, "forged owner marker");
        assert!(
            !matches!(
                report,
                DispatchReport::Sent {
                    state: AttemptState::NativeAccepted
                        | AttemptState::OutcomeUnknown
                        | AttemptState::WrittenNoReceipt,
                    ..
                }
            ),
            "{harness:?}: {report:?}"
        );
        let seen = forged.cmd(json!({"cmd": "owner_log"}));
        assert_eq!(
            seen["frames"].as_array().unwrap().len(),
            0,
            "{harness:?}: the forged owner received a request"
        );
        assert_eq!(rig.frames(), 0, "{harness:?}");
        assert_eq!(rig.legacy(), 0, "{harness:?}: no fallback");
        forged.stop();
        rig.native.stop();
    }
}

/// The owner route needs no predeclared owner path or digest (the lab names
/// none), but the owner's own executable must be trusted and the build the owner
/// loaded: from a private copy of the fixture the control delivers once, then
/// making the running owner's file group-writable refuses the next attempt
/// before any request byte is written, with no owner frame and no legacy
/// fallback. A change of only the status time that keeps owner, mode and inode
/// acceptable does not make the loaded build untrusted and still delivers.
#[test]
fn unsafe_or_changed_owner_executable_is_refused_with_no_effect() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    for harness in [Harness::CODEX, Harness::CLAUDE_CODE] {
        for (label, mode) in [("group-writable", 0o775), ("status change only", 0o755)] {
            // Off Linux a status change alone also refuses: the owner build is
            // judged by whole-second file times, not by the loaded inode.
            let refused = mode == 0o775 || cfg!(not(target_os = "linux"));
            let dir = TempDir::new("ow9");
            let owner_exe = dir.0.join("bridge-fixture-owner");
            std::fs::copy(fixture_exe(), &owner_exe).unwrap();
            std::fs::set_permissions(&owner_exe, std::fs::Permissions::from_mode(0o755)).unwrap();
            // Off Linux the owner must start in a later second than its file's
            // last change.
            #[cfg(not(target_os = "linux"))]
            std::thread::sleep(Duration::from_millis(1100));
            let mut rig = Rig::with_owner_exe("ow9", harness, Some(&owner_exe));
            rig.script(rig.accept());
            let control = rig.send("evt-ok", Mode::Message, "control");
            assert!(
                matches!(
                    control,
                    DispatchReport::Sent {
                        state: AttemptState::NativeAccepted,
                        ..
                    }
                ),
                "{harness:?} {label}: an unchanged trusted owner delivers: {control:?}"
            );
            assert_eq!(rig.frames(), 1);
            let before = std::fs::metadata(&owner_exe).unwrap();
            if mode == 0o755 {
                // A no-op chmod need not change ctime on a shared Linux filesystem. Make a
                // real status-only transition, then restore the safe mode; bytes/mtime stay fixed.
                std::fs::set_permissions(&owner_exe, std::fs::Permissions::from_mode(0o700))
                    .unwrap();
                assert_eq!(std::fs::metadata(&owner_exe).unwrap().mode() & 0o777, 0o700);
            }
            std::fs::set_permissions(&owner_exe, std::fs::Permissions::from_mode(mode)).unwrap();
            let after = std::fs::metadata(&owner_exe).unwrap();
            let owner_start = bridge_adapters::os::process_facts(rig.native.child.id())
                .unwrap()
                .start_time;
            if mode == 0o755 {
                assert_ne!(
                    (before.ctime(), before.ctime_nsec()),
                    (after.ctime(), after.ctime_nsec()),
                    "fixture must actually change status time"
                );
                assert!(
                    after.ctime() >= i64::try_from(owner_start).unwrap(),
                    "fixture change occurs after owner birth"
                );
                assert_eq!(
                    (before.mtime(), before.mtime_nsec()),
                    (after.mtime(), after.mtime_nsec()),
                    "file content/mtime are unchanged"
                );
            }
            let report = rig.send("evt-bad", Mode::Message, "must not reach the owner");
            if !refused {
                assert!(
                    matches!(
                        report,
                        DispatchReport::Sent {
                            state: AttemptState::NativeAccepted,
                            ..
                        }
                    ),
                    "{harness:?} {label}: a metadata-time-only change keeps the loaded build: {report:?}"
                );
                assert_eq!(rig.frames(), 2, "{harness:?} {label}: delivered again");
                rig.native.stop();
                continue;
            }
            assert!(
                !matches!(
                    report,
                    DispatchReport::Sent {
                        state: AttemptState::NativeAccepted
                            | AttemptState::OutcomeUnknown
                            | AttemptState::WrittenNoReceipt,
                        ..
                    }
                ),
                "{harness:?} {label}: {report:?}; ctime {}.{} -> {}.{}; owner start {owner_start}",
                before.ctime(),
                before.ctime_nsec(),
                after.ctime(),
                after.ctime_nsec()
            );
            assert_eq!(rig.frames(), 1, "{harness:?} {label}: no new owner frame");
            assert_eq!(rig.legacy(), 0, "{harness:?} {label}: no fallback");
            rig.native.stop();
        }
    }
}

/// A real private owner may repeatedly prove not_idle without accepting input.
/// Eight such framed refusals keep the same event queued with no charged retry,
/// then the same live owner accepts it exactly once for every supported harness.
#[test]
fn busy_owner_waits_beyond_five_attempts_then_accepts_same_event() {
    for harness in [Harness::CODEX, Harness::CLAUDE_CODE, Harness::OPENCODE] {
        let mut rig = Rig::new("busy-owner", harness);
        rig.script("known_unsent:not_idle");
        rig.lab
            .publish("busy-event", &rig.address, Mode::Message, "busy marker");
        let mut clock = now();
        for _ in 0..8 {
            let report = dispatch_message(
                &rig.lab.storage,
                rig.carrier.as_mut(),
                &rig.address,
                &|| clock,
                &DispatchTiming::default(),
            )
            .unwrap();
            assert!(
                matches!(
                    report,
                    DispatchReport::Sent {
                        state: AttemptState::KnownUnsent,
                        ..
                    }
                ),
                "{harness:?}: {report:?}"
            );
            let storage = rig.lab.storage.lock().unwrap();
            let evidence = storage
                .delivery_evidence(PUBLISHER, "busy-event")
                .unwrap()
                .unwrap();
            assert_eq!(evidence.attempts_made, 0);
            assert_eq!(
                evidence.delivery,
                bridge_core::recovery::DeliveryState::Unhanded
            );
            drop(storage);
            clock += 30_000;
        }
        assert_eq!(rig.frames(), 8);
        rig.script(rig.accept());
        let report = dispatch_message(
            &rig.lab.storage,
            rig.carrier.as_mut(),
            &rig.address,
            &|| clock,
            &DispatchTiming::default(),
        )
        .unwrap();
        assert!(matches!(
            report,
            DispatchReport::Sent {
                state: AttemptState::NativeAccepted,
                ..
            }
        ));
        assert_eq!(rig.frames(), 9);
        assert_eq!(rig.legacy(), 0);
        rig.native.stop();
    }
}

/// The real carrier keeps the hook-derived state active while the exact owner
/// independently completes its turn. KeepAll custody drains in order without
/// a Stop hook, and repeated polling cannot make another early owner request.
#[test]
fn codex_owner_reconciles_missed_idle_observation() {
    check_codex_owner_missed_idle(false);
}

/// A normal event ages past the older urgent event during the owner hold.
/// The urgent event still reaches the exact idle owner via AUTO.
#[test]
fn codex_owner_recheck_honors_aged_normal_before_urgent() {
    check_codex_owner_missed_idle(true);
}

/// Exercises both legacy normal ordering and the mixed-class ordering at recheck time.
fn check_codex_owner_missed_idle(older_event_is_urgent: bool) {
    let mut rig = Rig::new("owner-idle", Harness::CODEX);
    rig.hook("UserPromptSubmit");
    rig.script("known_unsent:not_idle");
    rig.lab.publish_class(
        "first",
        &rig.address,
        if older_event_is_urgent {
            Mode::Message
        } else {
            Mode::Auto
        },
        "first held marker",
        older_event_is_urgent,
    );
    rig.lab
        .publish("second", &rig.address, Mode::Message, "second held marker");
    let (checked_first, checked_second) = if older_event_is_urgent {
        ("second", "first")
    } else {
        ("first", "second")
    };
    let start = now();
    let busy = "native owner recipient is not positively idle";
    for at in [start, start + 59_999] {
        assert_eq!(dispatch_at(&mut rig, at), DispatchReport::Held(busy.into()));
        assert_eq!(rig.frames(), 0);
        assert!(rig.state(checked_first).is_none());
        assert!(rig.state(checked_second).is_none());
    }
    assert!(matches!(
        dispatch_at(&mut rig, start + 60_000),
        DispatchReport::Sent {
            state: AttemptState::KnownUnsent,
            ..
        },
    ));
    assert_eq!(
        dispatch_at(&mut rig, start + 62_000),
        DispatchReport::Held(busy.into())
    );
    assert_eq!(rig.frames(), 1);
    {
        let storage = rig.lab.storage.lock().unwrap();
        let evidence = storage
            .delivery_evidence(PUBLISHER, checked_first)
            .unwrap()
            .unwrap();
        assert_eq!(evidence.attempts_made, 0);
        let requested_mode = if older_event_is_urgent {
            Mode::Message
        } else {
            Mode::Auto
        };
        assert_eq!(evidence.attempt.unwrap().requested_mode, requested_mode);
        assert_eq!(
            evidence.delivery,
            bridge_core::recovery::DeliveryState::Unhanded
        );
        assert_eq!(evidence.hold_reason.as_deref(), Some(busy));
    }

    // Only the native owner's decision changes. No lifecycle hook is sent.
    rig.script("codex_accept");
    for (event, at) in [
        (checked_first, start + 120_000),
        (checked_second, start + 180_000),
    ] {
        let at = if older_event_is_urgent && event == checked_second {
            rig.script("known_unsent:not_idle");
            assert!(matches!(
                dispatch_at(&mut rig, at),
                DispatchReport::Sent {
                    state: AttemptState::KnownUnsent,
                    ..
                },
            ));
            let attempt = rig.lab.attempt(event).unwrap();
            assert_eq!(attempt.requested_mode, Mode::Auto);
            assert_eq!(attempt.state, AttemptState::KnownUnsent);
            assert_eq!(
                dispatch_at(&mut rig, at + 2_000),
                DispatchReport::Held(busy.into())
            );
            rig.script("codex_accept");
            at + 60_000
        } else {
            at
        };
        assert!(matches!(
            dispatch_at(&mut rig, at),
            DispatchReport::Sent {
                state: AttemptState::NativeAccepted,
                ..
            },
        ));
        assert_eq!(rig.state(event), Some(AttemptState::NativeAccepted));
        if event == checked_first {
            assert_eq!(dispatch_at(&mut rig, at), DispatchReport::Held(busy.into()));
            assert!(rig.state(checked_second).is_none());
        }
        if older_event_is_urgent && event == "first" {
            assert_eq!(rig.lab.attempt(event).unwrap().requested_mode, Mode::Auto);
        }
    }
    let log = rig.log();
    let frames = log["frames"].as_array().unwrap();
    let mut expected = vec![checked_first, checked_first, checked_second];
    if older_event_is_urgent {
        expected.push(checked_second);
    }
    assert_eq!(frames.len(), expected.len());
    assert!(
        frames
            .iter()
            .all(|frame| frame["wake_only"] == true && frame["thread_id"] == SESSION)
    );
    for (frame, event) in frames.iter().zip(expected) {
        assert!(
            frame["text"]
                .as_str()
                .unwrap()
                .contains(&format!("{event} held marker"))
        );
    }
    assert_eq!(rig.legacy(), 0);
    rig.native.stop();
}

/// A correlated closing refusal proves no native handoff and updates the
/// existing incident. Unknown receipts still fence the event from all retries.
#[test]
fn codex_owner_closing_and_unknown_receipts_do_not_deliver() {
    let mut rig = Rig::new("owner-end", Harness::CODEX);
    rig.hook("UserPromptSubmit");
    let start = now();
    let busy = "native owner recipient is not positively idle";
    let closing = "native owner session is closing or finished";
    rig.lab
        .publish("closing", &rig.address, Mode::Auto, "closing");
    assert_eq!(
        dispatch_at(&mut rig, start),
        DispatchReport::Held(busy.into())
    );
    {
        let mut storage = rig.lab.storage.lock().unwrap();
        storage.run_maintenance(start + 600_000).unwrap();
        let incident = storage
            .open_incidents(start + 600_000, 1)
            .unwrap()
            .pop()
            .unwrap();
        assert!(incident.reason.ends_with(busy));
    }
    rig.script("known_unsent:finished");
    assert!(matches!(
        dispatch_at(&mut rig, start + 600_000),
        DispatchReport::Sent {
            state: AttemptState::KnownUnsent,
            ..
        },
    ));
    assert_eq!(
        dispatch_at(&mut rig, start + 602_000),
        DispatchReport::Held(closing.into())
    );
    assert_eq!(rig.frames(), 1);
    {
        let storage = rig.lab.storage.lock().unwrap();
        let incident = storage
            .open_incidents(start + 602_000, 1)
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(incident.created_ms, start + 600_000);
        assert!(incident.reason.ends_with(closing));
        let evidence = storage
            .delivery_evidence(PUBLISHER, "closing")
            .unwrap()
            .unwrap();
        assert_eq!(evidence.attempts_made, 0);
        assert_eq!(evidence.hold_reason.as_deref(), Some(closing));
        assert_eq!(
            evidence.delivery,
            bridge_core::recovery::DeliveryState::Unhanded
        );
    }

    rig.script("wrong_call");
    assert!(matches!(
        dispatch_at(&mut rig, start + 660_000),
        DispatchReport::Sent {
            state: AttemptState::OutcomeUnknown,
            ..
        },
    ));
    rig.script("codex_accept");
    assert_eq!(dispatch_at(&mut rig, start + 730_000), DispatchReport::Idle);
    assert_eq!(rig.state("closing"), Some(AttemptState::OutcomeUnknown));
    assert_eq!(rig.frames(), 2);
    assert_eq!(rig.legacy(), 0);
    rig.native.stop();
}

/// Drives one dispatcher pass on the fixture's synthetic millisecond clock.
fn dispatch_at(rig: &mut Rig, at: u64) -> DispatchReport {
    dispatch_message(
        &rig.lab.storage,
        rig.carrier.as_mut(),
        &rig.address,
        &|| at,
        &DispatchTiming::default(),
    )
    .unwrap()
}

/// Every supported harness.
const OWNED: [Harness; 4] = [
    Harness::CODEX,
    Harness::CLAUDE_CODE,
    Harness::OPENCODE,
    GENERIC,
];

/// The sorted keys of one recorded request frame.
fn keys(frame: &Value) -> Vec<&str> {
    let mut keys: Vec<_> = frame
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    keys
}

/// An owner that advertises active input takes an urgent message during a
/// running turn, once, with its event named. Other work waits for idle and is
/// then sent as a wake-only request that also names its event. A Claude owner's
/// `written` receipt is stored as hook-tier evidence with a truthful text.
#[test]
fn active_input_hands_over_only_urgent_work_during_a_turn() {
    for harness in OWNED {
        let mut rig = Rig::with_features("oact", harness, Some("active_v1"), true);
        rig.hook("UserPromptSubmit");
        let (receipt, state) = match harness {
            Harness::CLAUDE_CODE => ("claude_written", AttemptState::HookSubmitted),
            _ => (rig.accept(), AttemptState::NativeAccepted),
        };
        rig.script(receipt);
        let held = rig.send("normal", Mode::Message, "normal marker");
        assert!(matches!(held, DispatchReport::Held(_)), "{held:?}");
        assert_eq!(rig.frames(), 0);

        let report = rig.send_urgent("steer");
        assert_eq!(report, DispatchReport::Sent { state, events: 1 });
        let steer = rig.lab.attempt("steer").unwrap();
        if harness == Harness::CLAUDE_CODE {
            let note = steer.note.as_deref().unwrap();
            assert!(note.starts_with("hook_emitted: "), "{note}");
            assert!(note.contains("stdin frame written"), "{note}");
        }
        let again = rig.dispatch();
        assert!(matches!(again, DispatchReport::Held(_)), "{again:?}");
        assert!(rig.state("normal").is_none());

        rig.hook("Stop");
        rig.script(rig.accept());
        let idle = rig.dispatch();
        assert_eq!(
            idle,
            DispatchReport::Sent {
                state: AttemptState::NativeAccepted,
                events: 1
            }
        );
        let log = rig.log();
        let frames = log["frames"].as_array().unwrap();
        assert_eq!(frames.len(), 2, "{harness:?}");
        for (frame, wake_only, event) in
            [(&frames[0], false, "steer"), (&frames[1], true, "normal")]
        {
            assert_eq!(
                keys(frame),
                [
                    "call_id",
                    "native_pid",
                    "native_start_time",
                    "source",
                    "text",
                    "thread_id",
                    "wake_only"
                ]
            );
            assert_eq!(frame["wake_only"], wake_only);
            assert_eq!(
                frame["source"],
                json!({"producer": PUBLISHER, "event_id": event, "scope": null})
            );
            assert_eq!(
                frame["text"],
                rig.lab.attempt(event).unwrap().manifest.as_str()
            );
        }
        assert_eq!(rig.legacy(), 0);
        rig.native.stop();
    }
}

/// Without the exact feature, or with a carrier that did not opt in (the
/// system worker), a running recipient gets nothing and an idle one gets the
/// plain six-key request.
#[test]
fn without_negotiated_active_input_nothing_changes() {
    for (features, opt_in) in [
        (None, true),
        (Some("active_v2"), true),
        (Some("active_v1"), false),
    ] {
        for harness in OWNED {
            let mut rig = Rig::with_features("onof", harness, features, opt_in);
            rig.script(rig.accept());
            rig.hook("UserPromptSubmit");
            let busy = rig.send_urgent("steer");
            assert!(!matches!(busy, DispatchReport::Sent { .. }), "{busy:?}");
            assert_eq!(rig.frames(), 0);
            assert!(rig.state("steer").is_none());
            rig.hook("Stop");
            assert!(matches!(rig.dispatch(), DispatchReport::Sent { .. }));
            let log = rig.log();
            let frame = &log["frames"][0];
            assert_eq!(
                keys(frame),
                [
                    "call_id",
                    "native_pid",
                    "native_start_time",
                    "text",
                    "thread_id",
                    "wake_only"
                ]
            );
            assert_eq!(frame["wake_only"], true);
            rig.native.stop();
        }
    }
}

/// A lost receipt after the active request was written is unknown and never
/// written again, by the owner route or by PostToolUse, active or idle.
#[test]
fn lost_active_receipt_is_unknown_and_never_written_again() {
    for harness in OWNED {
        let mut rig = Rig::with_features("olos", harness, Some("active_v1"), true);
        rig.hook("UserPromptSubmit");
        rig.script("silent");
        assert_eq!(
            rig.send_urgent("steer"),
            DispatchReport::Sent {
                state: AttemptState::OutcomeUnknown,
                events: 1
            }
        );
        rig.script(rig.accept());
        rig.hook("PostToolUse");
        assert_eq!(rig.dispatch(), DispatchReport::Idle);
        rig.hook("Stop");
        assert_eq!(rig.dispatch(), DispatchReport::Idle);
        assert_eq!(rig.frames(), 1);
        assert_eq!(rig.legacy(), 0);
        assert_eq!(rig.state("steer"), Some(AttemptState::OutcomeUnknown));
        rig.native.stop();
    }
}

/// Reserves the next message-path attempt of `rig` as the dispatcher would.
fn reserve(rig: &mut Rig) -> AttemptRecord {
    let attestation = rig.carrier.attest(&rig.address).unwrap();
    let selection = rig
        .lab
        .storage
        .lock()
        .unwrap()
        .reserve_next(
            &attestation,
            EffectiveMode::Message,
            now(),
            &DispatchTiming::default(),
        )
        .unwrap();
    match selection {
        Selection::Attempt(record) => *record,
        other => panic!("{other:?}"),
    }
}

/// Every carrier repeats the lifecycle, opt-in and binding checks at send time:
/// work reserved for an idle recipient never enters a turn that started since,
/// and an active-input attempt is refused once its owner no longer accepts it or
/// its frozen binding differs. Nothing is written until the exact attempt is sent.
#[test]
fn send_repeats_the_active_input_fences_before_any_write() {
    for harness in OWNED {
        let mut rig = Rig::with_features("ofnc", harness, Some("active_v1"), true);
        rig.script(rig.accept());
        rig.lab
            .publish("normal", &rig.address, Mode::Message, "normal marker");
        let idle = reserve(&mut rig);
        assert!(!idle.active_input());
        rig.hook("UserPromptSubmit");
        rig.lab
            .publish_class("steer", &rig.address, Mode::Message, "steer marker", true);
        // The first reservation still owns its event, so only the steer is due.
        let steer = reserve(&mut rig);
        assert!(steer.active_input());
        let mut refused = vec![("idle work", idle)];
        if harness == Harness::CODEX {
            let mut other = steer.clone();
            other.proof_ref.push_str("-changed");
            refused.push(("binding", other));
        }
        for (label, attempt) in refused {
            let outcome = rig.carrier.send(&attempt);
            assert!(
                matches!(outcome, Outcome::DeferredKnownUnsent { .. }),
                "{harness:?} {label}: {outcome:?}"
            );
        }
        // The same live route seen by a carrier that does not honor active input.
        let honoring = std::mem::replace(&mut rig.carrier, carrier(&rig.lab, harness, false));
        let outcome = rig.carrier.send(&steer);
        assert!(
            matches!(outcome, Outcome::DeferredKnownUnsent { .. }),
            "{harness:?} withdrawn: {outcome:?}"
        );
        rig.carrier = honoring;
        assert_eq!((rig.frames(), rig.legacy()), (0, 0), "{harness:?}");

        let outcome = rig.carrier.send(&steer);
        assert!(
            matches!(outcome, Outcome::NativeAccepted { .. }),
            "{harness:?}: {outcome:?}"
        );
        assert_eq!(rig.frames(), 1);
        rig.native.stop();
    }
}

/// An active-input attempt whose owner locator is gone at send time is deferred:
/// it never falls back to the Claude inbox, which would accept it.
#[test]
fn active_input_without_an_owner_never_uses_the_claude_inbox() {
    let lab = Lab::new("oinb");
    let mut native = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    native.cmd(json!({"cmd": "inbox", "session_id": SESSION, "behavior": "delivered"}));
    for event in ["SessionStart", "Stop"] {
        native.hook(&lab.socket, Harness::CLAUDE_CODE, hook(event, SESSION));
    }
    let address = lab.claude_address(SESSION);
    let mut carrier = carrier(&lab, Harness::CLAUDE_CODE, true);
    let attestation = carrier.attest(&address).unwrap();
    lab.publish_class("steer", &address, Mode::Message, "steer marker", true);
    let selection = lab
        .storage
        .lock()
        .unwrap()
        .reserve_next(
            &attestation,
            EffectiveMode::Message,
            now(),
            &DispatchTiming::default(),
        )
        .unwrap();
    let Selection::Attempt(inbox) = selection else {
        panic!("{selection:?}");
    };
    let mut steer = inbox.clone();
    steer.proof_ref = format!("{ACTIVE_INPUT_ROUTE}{}", inbox.proof_ref);
    let outcome = carrier.send(&steer);
    assert!(
        matches!(&outcome, Outcome::DeferredKnownUnsent { evidence }
            if evidence == "the native owner route changed before handoff"),
        "{outcome:?}"
    );
    let frames = |native: &mut Harnessed| {
        native.cmd(json!({"cmd": "frames"}))["frames"]
            .as_array()
            .map_or(0, Vec::len)
    };
    assert_eq!(frames(&mut native), 0);
    // The untagged attempt shows that the inbox itself was ready to accept.
    carrier.send(&inbox);
    assert_eq!(frames(&mut native), 1);
    native.stop();
}

/// Several events in one request have no single source, so the request carries
/// none, even for an owner that accepts it.
#[test]
fn a_batch_carries_no_source() {
    for harness in [Harness::CODEX, Harness::CLAUDE_CODE] {
        let mut rig = Rig::with_features("obat", harness, Some("active_v1"), true);
        rig.script(rig.accept());
        for event in ["first", "second"] {
            let envelope = Envelope::new(
                PublisherId::new(PUBLISHER).unwrap(),
                EventId::new(event).unwrap(),
                rig.address.clone(),
                Kind::new("worker.completed").unwrap(),
                Mode::Message,
                Policy::Batch {
                    group: "lab-group".into(),
                },
                Payload::new("batch marker").unwrap(),
                Metadata::new(),
                None,
            )
            .unwrap();
            let mut storage = rig.lab.storage.lock().unwrap();
            storage.publish(&envelope, now()).unwrap();
        }
        assert_eq!(
            rig.dispatch(),
            DispatchReport::Sent {
                state: AttemptState::NativeAccepted,
                events: 2
            }
        );
        let log = rig.log();
        assert!(!keys(&log["frames"][0]).contains(&"source"), "{harness:?}");
        rig.native.stop();
    }
}

/// A real PostToolUse hook that takes the urgent message first leaves nothing
/// for the owner.
#[test]
fn tool_boundary_may_take_the_urgent_message_before_the_owner() {
    for harness in [Harness::CODEX, Harness::CLAUDE_CODE] {
        let mut rig = Rig::with_features("otbf", harness, Some("active_v1"), true);
        rig.script(rig.accept());
        rig.hook("UserPromptSubmit");
        rig.lab
            .publish_class("steer", &rig.address, Mode::Message, "steer marker", true);
        rig.hook("PostToolUse");
        let attempt = rig.lab.attempt("steer").unwrap();
        assert_eq!(attempt.effective_mode, EffectiveMode::Inject);
        assert_eq!(rig.dispatch(), DispatchReport::Idle);
        assert_eq!(rig.frames(), 0);
        rig.native.stop();
    }
}
