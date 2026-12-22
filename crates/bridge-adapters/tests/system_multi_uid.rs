//! Process-level check of the system worker's inherited-socket parent fence,
//! plus synthetic channel regressions for the shadow Pull path shared with
//! account workers. `system_deliver.rs` covers deliver through real workers.
//!
//! The successful system-worker path requires a root parent and a UID drop, so
//! this harness never exercises cross-UID routing or worker configuration
//! refusals; those remain process preconditions outside this binary.

#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bridge_adapters::os;
use bridge_adapters::server::pull::PullConfig;
use bridge_adapters::server::{ChannelServer, Custody};
use bridge_core::dispatch::{AttemptState, DispatchTiming};
use bridge_core::{Harness, Mode};
use serde_json::{Value, json};

use crate::common::{self, Harnessed, Lab, eventually, hook};

/// A worker refuses an unprivileged socket owner before reading configuration.
#[test]
fn worker_refuses_unprivileged_parent() {
    let (parent, worker) = UnixStream::pair().unwrap();
    let peer = os::peer_identity(&worker).unwrap();
    assert_eq!(peer.pid, std::process::id());
    if peer.uid == 0 {
        eprintln!("worker parent check requires a non-root test runner; skipped");
        return;
    }

    let output = Command::new(env!("CARGO_BIN_EXE_bridge-native-daemon"))
        .args([
            "--system-worker",
            "/dev/null/never-read-daemon.toml",
            "/dev/null/never-read-interfaces.toml",
            "1",
        ])
        .stdin(Stdio::from(OwnedFd::from(worker)))
        .output()
        .unwrap();
    drop(parent);

    assert!(!output.status.success());
    let log: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(log["event"], "system_worker_failed");
    assert_eq!(
        log["detail"],
        "worker channel is not owned by its root parent"
    );
}

/// Quotes one shell word with single quotes.
fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// Writes an owned executable test script.
fn write_executable(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// Module-qualified exact name of a test in this integration binary.
fn exact_test(name: &str) -> String {
    match module_path!().split_once("::") {
        Some((_, module)) => format!("{module}::{name}"),
        None => name.to_owned(),
    }
}

/// Restarts the lab channel with a synthetic shadow-only Pull configuration.
fn start_shadow_channel(lab: &mut Lab, producer: &str, deadline_ms: u32) {
    let uid = os::process_facts(std::process::id())
        .and_then(|facts| facts.uid)
        .expect("own uid");
    let shell = std::fs::canonicalize("/bin/sh").unwrap_or_else(|_| "/bin/sh".into());
    let argv = serde_json::to_string(&json!([shell, "-c", producer])).unwrap();
    let config = format!(
        r#"version = 1
deliver_generations = []
shadow_generations = [11]
budget_bytes = 8192
[harness.claude-code]
events = ["UserPromptSubmit"]
host_timeout_ms = {{ UserPromptSubmit = 4000 }}
[[producer]]
name = "shadow"
order = 10
events = ["UserPromptSubmit"]
fields = ["session_id", "hook_event_name"]
deadline_ms = {deadline_ms}
max_bytes = 4096
argv.claude-code = {argv}
"#
    );
    let pull = PullConfig::parse(&config, uid).expect("valid shadow-only pull config");
    lab.channel.take().unwrap().stop();
    let deadline = Instant::now() + Duration::from_secs(10);
    let channel = loop {
        match ChannelServer::start_with_pull(
            &lab.socket,
            Arc::clone(&lab.registry),
            Arc::clone(&lab.storage) as Arc<dyn Custody>,
            DispatchTiming::default(),
            Some(pull.clone()),
        ) {
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            other => break other.expect("shadow channel starts"),
        }
    };
    lab.channel = Some(channel);
}

/// A synthetic shadow-only configuration invokes its producer on the matched
/// `--pull-gen`, emits none of the returned shadow text, and keeps one queued
/// ordinary push in the flushed hook reply.
#[test]
fn shadow_only_config_runs_producer_without_shadow_text_and_keeps_push() {
    let mut lab = Lab::new("sysshadow");
    let marker = lab.dir.0.join("shadow-ran");
    let session = "ses-system-shadow";
    let producer = format!(
        r#"IFS= read -r line || exit 1
printf 'ran\n' > {}
rest=${{line#*'"request_id":"'}}
id=${{rest%%'"'*}}
printf '{{"protocol":"bridge.pull.v1","request_id":"%s","status":"ok","items":[{{"kind":"memory.brief","text":"SHADOW_ONLY_TEXT"}}],"cookie":"shadow-cookie","diag":{{"code":"ok","ms":1}}}}\n' "$id"
"#,
        shell_quote(&marker.to_string_lossy())
    );
    start_shadow_channel(&mut lab, &producer, 1000);

    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    let bound = harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", session),
    );
    assert_eq!(bound["status"], 0, "{bound}");
    assert_eq!(bound["stdout"], "", "{bound}");

    let address = lab.claude_address(session);
    lab.publish(
        "evt-shadow-push",
        &address,
        Mode::Inject,
        "ordinary push text",
    );

    let hook_home = lab.dir.0.join("home");
    let hook_state = lab.dir.0.join("state");
    for directory in [&hook_home, &hook_state] {
        std::fs::create_dir(directory).unwrap();
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let hook_pull = lab.dir.0.join("hook-pull");
    write_executable(
        &hook_pull,
        &format!(
            "#!/bin/sh\nexport HOME={} XDG_STATE_HOME={}\nexec {} \"$1\" \"$2\" --pull-gen 11\n",
            shell_quote(&hook_home.to_string_lossy()),
            shell_quote(&hook_state.to_string_lossy()),
            shell_quote(&common::hook_exe().to_string_lossy()),
        ),
    );
    let reply = harness.cmd(json!({
        "cmd": "hook",
        "bin": hook_pull,
        "socket": &lab.socket,
        "harness": Harness::CLAUDE_CODE.as_str(),
        "payload": hook("UserPromptSubmit", session),
    }));
    assert_eq!(reply["status"], 0, "{reply}");
    assert!(marker.is_file(), "shadow producer was not invoked: {reply}");
    let stdout = reply["stdout"].as_str().unwrap_or_default();
    assert!(stdout.contains("ordinary push text"), "{reply}");
    assert!(!stdout.contains("SHADOW_ONLY_TEXT"), "{reply}");
    assert!(eventually(10_000, || lab
        .attempt("evt-shadow-push")
        .is_some_and(
            |attempt| attempt.state == AttemptState::HookSubmitted
        )));
    harness.stop();
}

/// Owned raw channel peer for the abandoned-shadow regression: on a shadow
/// plan it waits for the daemon's second reply without completing the plan and
/// records whether an inject reply confirmed an ordinary push.
#[test]
fn system_shadow_raw_peer() {
    let Some(socket) = std::env::var_os("BRIDGE_SHADOW_TEST_SOCKET") else {
        return;
    };
    let socket = std::path::PathBuf::from(socket);
    let harness = std::env::var("BRIDGE_SHADOW_TEST_HARNESS").expect("harness name");
    let session = std::env::var("BRIDGE_SHADOW_TEST_SESSION").expect("session id");
    let mut stream = UnixStream::connect(&socket).expect("connect shadow channel");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let request = json!({
        "op": "hook",
        "harness": harness,
        "payload": {"hook_event_name": "UserPromptSubmit", "session_id": session, "cwd": "/ignored"},
        "pull": {"v": 1, "gen": 11},
    });
    writeln!(stream, "{request}").expect("shadow hook write");
    stream.flush().expect("shadow hook flush");
    let mut reader = BufReader::new(stream.try_clone().expect("shadow reader clone"));
    let mut line = String::new();
    reader.read_line(&mut line).expect("shadow plan read");
    let first: Value = serde_json::from_str(&line).expect("shadow plan JSON");
    let mut second = Value::Null;
    let mut flushed = false;
    if first["result"] == "pull_plan" {
        // Deliberately send no pull_complete: the daemon abandons the shadow
        // plan and must leave any queued ordinary push for a later hook.
        line.clear();
        reader.read_line(&mut line).expect("shadow reply read");
        second = serde_json::from_str(&line).expect("shadow reply JSON");
        if second["result"] == "inject" {
            writeln!(
                stream,
                "{}",
                json!({"op": "flushed", "digest": second["digest"]})
            )
            .expect("shadow flush write");
            stream.flush().expect("shadow flush confirmation");
            line.clear();
            let _ = reader.read_line(&mut line);
            flushed = true;
        }
    }
    let result = json!({"first": first, "second": second, "flushed": flushed});
    std::fs::write(socket.with_extension("shadow-result"), result.to_string())
        .expect("shadow result write");
}

/// An abandoned shadow plan leaves the ordinary push queued for a later hook.
#[test]
fn abandoned_shadow_plan_leaves_push_for_next_hook() {
    let mut lab = Lab::new("sysshadowlate");
    start_shadow_channel(&mut lab, "exit 0", 100);
    let session = "ses-system-shadow-late";
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    let bound = harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", session),
    );
    assert_eq!(bound["status"], 0, "{bound}");
    assert_eq!(bound["stdout"], "", "{bound}");

    let address = lab.claude_address(session);
    lab.publish(
        "evt-shadow-late",
        &address,
        Mode::Inject,
        "late ordinary push",
    );
    let peer_bin = lab.dir.0.join("shadow-peer");
    std::fs::copy(std::env::current_exe().unwrap(), &peer_bin).unwrap();
    std::fs::set_permissions(&peer_bin, std::fs::Permissions::from_mode(0o700)).unwrap();
    let peer_hook = lab.dir.0.join("shadow-peer-hook");
    write_executable(
        &peer_hook,
        &format!(
            "#!/bin/sh\nBRIDGE_SHADOW_TEST_SOCKET=\"$1\" BRIDGE_SHADOW_TEST_HARNESS=\"$2\" BRIDGE_SHADOW_TEST_SESSION=\"{session}\" exec {} --exact {} --nocapture\n",
            shell_quote(&peer_bin.to_string_lossy()),
            shell_quote(&exact_test("system_shadow_raw_peer")),
        ),
    );
    let reply = harness.cmd(json!({
        "cmd": "hook",
        "bin": peer_hook,
        "socket": &lab.socket,
        "harness": Harness::CLAUDE_CODE,
        "payload": {},
    }));
    assert_eq!(reply["status"], 0, "{reply}");
    let result_path = lab.socket.with_extension("shadow-result");
    assert!(
        eventually(10_000, || result_path.is_file()),
        "raw shadow peer did not record its result: {reply}"
    );
    let result: Value = serde_json::from_slice(&std::fs::read(&result_path).unwrap()).unwrap();
    assert_eq!(result["first"]["result"], "pull_plan", "{result}");
    assert_eq!(
        result["first"]["pulls"][0]["request"]["mode"], "shadow",
        "{result}"
    );
    assert_eq!(result["second"]["result"], "ok", "{result}");
    assert_eq!(result["flushed"], false, "{result}");
    assert!(
        lab.attempt("evt-shadow-late").is_none(),
        "abandoned shadow reserved the ordinary push"
    );
    let next = harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("UserPromptSubmit", session),
    );
    assert_eq!(next["status"], 0, "{next}");
    assert!(
        next["stdout"]
            .as_str()
            .unwrap_or_default()
            .contains("late ordinary push"),
        "{next}"
    );
    assert!(
        eventually(10_000, || {
            lab.attempt("evt-shadow-late")
                .is_some_and(|attempt| attempt.state == AttemptState::HookSubmitted)
        }),
        "next hook did not deliver the queued ordinary push"
    );
    harness.stop();
}
