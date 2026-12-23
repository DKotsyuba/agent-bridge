//! Faults of one account under the real system coordinator and real workers.
//!
//! A stopped (`SIGSTOP`) worker process stands in for an account whose disk or
//! processor stalls: its connection stays up and it answers late. Whatever one
//! account does, the service and the other account's worker have to survive it.

#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::time::{Duration, Instant};

use bridge_core::Harness;
use serde_json::{Value, json};

use crate::common::{Harnessed, eventually, hook};
use crate::system_deliver::{Account, SESSION, Unit, write};

/// Reports one lifecycle event to the account's own worker.
fn event(native: &mut Harnessed, account: &Account, event: &str) -> Value {
    native.hook(&account.channel(), account.harness, hook(event, SESSION))
}

/// Starts two accounts; the first one has a running session.
fn unit() -> (Unit, Harnessed) {
    let unit = Unit::start_messaging([Harness::CLAUDE_CODE, Harness::CLAUDE_CODE]);
    let mut native = Harnessed::start(Harness::CLAUDE_CODE, &unit.accounts[0].store());
    for name in ["SessionStart", "UserPromptSubmit"] {
        event(&mut native, &unit.accounts[0], name);
    }
    assert!(!unit.failed(), "{}", unit.log());
    (unit, native)
}

/// Publishes from the second account to the first and lets hooks fetch it, so
/// both stores and the route between them work.
fn delivers(unit: &Unit, native: &mut Harnessed, name: &str) {
    let [target, source] = &unit.accounts;
    source.publish(name, target, &format!("PUSH_{name}"));
    let mut handed = String::new();
    for _ in 0..40 {
        let reply = event(native, target, "PostToolUse");
        handed += reply["stdout"].as_str().unwrap_or_default();
        if handed.contains(&format!("PUSH_{name}")) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(handed.contains(&format!("PUSH_{name}")), "{}", unit.log());
    assert!(eventually(10_000, || {
        source.push_state(name) == ("hook_submitted".to_owned(), 1)
    }));
}

/// Stops the second worker for `stall` while the first one serves `name`.
/// Returns the second worker's process before and after. The service and the
/// first worker must survive, and afterwards both accounts work together.
fn stalled(name: &str, stall: Duration) -> [u32; 2] {
    let (mut unit, mut native) = unit();
    let before = [0, 1].map(|index| unit.pid(index));
    unit.signal(1, "-STOP");
    std::thread::scope(|scope| {
        scope.spawn(|| event(&mut native, &unit.accounts[0], name));
        std::thread::sleep(stall);
        // It may have been given up and killed already.
        let _ = Command::new("/bin/kill")
            .args(["-CONT", &before[1].to_string()])
            .status();
    });
    std::thread::sleep(Duration::from_secs(1));
    assert!(!unit.failed(), "{}", unit.log());
    unit.up();
    assert_eq!(unit.pid(0), before[0], "{}", unit.log());
    delivers(&unit, &mut native, "after");
    [before[1], unit.pid(1)]
}

/// The time left to a hook says nothing about the health of another account
/// that it asks for frames: nobody is restarted.
#[test]
fn a_slow_source_survives_a_hook_drain() {
    let [before, after] = stalled("PostToolUse", Duration::from_millis(3_000));
    assert_eq!(before, after);
}

/// A stall of several seconds during a binding of another account, longer than
/// the bound that all accounts once shared, restarts nobody.
#[test]
fn a_slow_account_survives_a_binding() {
    let [before, after] = stalled("SessionStart", Duration::from_millis(4_600));
    assert_eq!(before, after);
}

/// An account that never answers is replaced alone, and has the binding it
/// missed before it serves again.
#[test]
fn a_hung_account_is_replaced_alone() {
    let [before, after] = stalled("SessionStart", Duration::from_secs(22));
    assert_ne!(before, after);
}

/// Restored sessions of one account wait neither for the health of another one
/// nor end the start of the service.
#[test]
fn a_slow_account_does_not_end_the_start_of_another() {
    let (mut unit, mut native) = unit();
    unit.kill();
    let journal = unit.accounts[0].channel().with_extension("bindings.json");
    let mark = unit.accounts[0].home.join("mark");
    std::fs::write(&mark, "").unwrap();
    // The journal is replaced just before the restored bindings are announced;
    // shell builtins stop the other worker within that short time.
    let script = r#"while ! [ "$1" -nt "$2" ]; do :; done
kill -STOP "$3"; sleep 4.6; kill -CONT "$3" 2>/dev/null; true"#;
    let mut pids = [0; 2];
    unit.up_while(|first| {
        pids.copy_from_slice(first);
        let status = Command::new("/bin/sh")
            .args(["-c", script, "sh"])
            .args([&journal, &mark])
            .arg(first[1].to_string())
            .status();
        assert!(status.unwrap().success());
    });
    assert!(!unit.failed(), "{}", unit.log());
    assert_eq!([0, 1].map(|index| unit.pid(index)), pids, "{}", unit.log());
    delivers(&unit, &mut native, "after");
}

/// One account whose relay misses its bound is started again. Meanwhile the
/// other account serves, but the service is not ready.
#[test]
fn ready_waits_for_the_account_whose_relay_was_slow() {
    let (mut unit, _native) = unit();
    unit.kill();
    std::fs::write(unit.accounts[1].state().join("relay.slow"), "").unwrap();
    let mut first = [0; 2];
    unit.up_while(|pids| first.copy_from_slice(pids));
    assert_eq!(unit.pid(0), first[0], "{}", unit.log());
    assert_ne!(unit.pid(1), first[1], "{}", unit.log());
}

/// A killed worker is replaced, including its orphaned relay, while the other
/// account keeps its process. A worker that cannot start is tried at a bounded
/// rate, never ends the service, and serves once its fault is repaired.
#[test]
fn a_dead_worker_is_replaced_alone_and_at_a_bounded_rate() {
    let (mut unit, mut native) = unit();
    let first = [0, 1].map(|index| unit.pid(index));
    unit.signal(1, "-KILL");
    assert!(eventually(10_000, || !unit.ready()));
    unit.up();
    assert_eq!(unit.pid(0), first[0]);
    assert_ne!(unit.pid(1), first[1]);
    delivers(&unit, &mut native, "replaced");

    let config = unit.accounts[1].state().join("daemon.toml");
    let aside = config.with_extension("aside");
    std::fs::rename(&config, &aside).unwrap();
    unit.signal(1, "-KILL");
    let mut starts = vec![unit.pid(1)];
    let end = Instant::now() + Duration::from_secs(6);
    while Instant::now() < end {
        if starts.last() != Some(&unit.pid(1)) {
            starts.push(unit.pid(1));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!((2..=5).contains(&starts.len()), "{starts:?}");
    assert!(!unit.failed() && !unit.ready());
    assert!(unit.serving(0) && !unit.serving(1));
    assert_eq!(unit.pid(0), first[0]);
    let reply = event(&mut native, &unit.accounts[0], "PostToolUse");
    assert_eq!(reply["status"], 0, "{reply}");

    std::fs::rename(&aside, &config).unwrap();
    unit.up();
    delivers(&unit, &mut native, "repaired");

    // An orderly stop is clean with every account serving, and with one missing.
    unit.stop().unwrap();
    unit.up();
    std::fs::rename(&config, &aside).unwrap();
    unit.signal(1, "-KILL");
    assert!(eventually(10_000, || !unit.ready()));
    unit.stop().unwrap();
}

/// Inert in ordinary runs; re-executed under a harness it takes a hook reply
/// with frames, never confirms it, optionally rebinds the session, and leaves.
#[test]
fn system_faults_silent_peer() {
    let Ok(socket) = std::env::var("BRIDGE_SYSTEM_TEST_SILENT") else {
        return;
    };
    let ask = |event: &str| {
        let mut stream = UnixStream::connect(&socket).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        let request =
            json!({"op": "hook", "harness": Harness::CLAUDE_CODE, "payload": hook(event, SESSION)});
        writeln!(stream, "{request}").unwrap();
        let mut line = String::new();
        let _ = BufReader::new(stream.try_clone().unwrap()).read_line(&mut line);
        (stream, line)
    };
    let mut held = ask("PostToolUse");
    for _ in 0..40 {
        if held.1.contains("inject") {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
        held = ask("PostToolUse");
    }
    assert!(held.1.contains("PUSH"), "{}", held.1);
    if std::env::var_os("BRIDGE_SYSTEM_TEST_REBIND").is_some() {
        ask("SessionStart");
    }
}

/// A hook client takes one frame and leaves without confirming it: the frame
/// becomes uncertain, and no worker is lost.
fn silent_client(environment: &str) {
    let (unit, mut native) = unit();
    let before = [0, 1].map(|index| unit.pid(index));
    let peer = unit.accounts[0].home.join("silent");
    let test = "system_faults::system_faults_silent_peer";
    let script = format!(
        "#!/bin/sh\nBRIDGE_SYSTEM_TEST_SILENT=\"$1\" {environment} exec '{}' --exact {test} --nocapture\n",
        std::env::current_exe().unwrap().display(),
    );
    write(&peer, &script, 0o700);
    unit.accounts[1].publish("push", &unit.accounts[0], "PUSH");
    let reply = native.cmd(json!({
        "cmd": "hook", "bin": peer, "socket": unit.accounts[0].channel(),
        "harness": Harness::CLAUDE_CODE, "payload": {},
    }));
    assert_eq!(reply["status"], 0, "{reply}");
    assert!(
        eventually(10_000, || {
            unit.accounts[1].push_state("push") == ("outcome_unknown".to_owned(), 1)
        }),
        "{}",
        unit.log()
    );
    assert!(!unit.failed() && unit.ready(), "{}", unit.log());
    assert_eq!([0, 1].map(|index| unit.pid(index)), before);
    // A later binding waits for one that is still being applied.
    event(&mut native, &unit.accounts[0], "SessionStart");
    delivers(&unit, &mut native, "after");
}

/// It disconnects before its confirmation.
#[test]
fn a_hook_client_may_leave_without_confirming() {
    silent_client("");
}

/// Its session rebinds while it still holds the frame.
#[test]
fn a_session_may_rebind_while_a_client_holds_a_frame() {
    silent_client("BRIDGE_SYSTEM_TEST_REBIND=1");
}
