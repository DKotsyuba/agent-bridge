//! Adapter boundary tests over real owned processes.
//!
//! Each test runs the real adapter channel, the real `bridge-hook`
//! binary and real core custody, with `bridge-fixture` processes standing
//! in for harnesses, Claude inboxes and the Codex App Server. They verify
//! the trust boundaries and the evidence each carrier records; they do
//! not establish delivery to, or context in, a real model.

use crate::common;

use std::os::unix::fs::DirBuilderExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bridge_adapters::RegistryAttestor;
use bridge_adapters::claude::{ClaudeLaterCarrier, ClaudeTiming, MAX_MESSAGE_BYTES};
use bridge_adapters::codex::CodexQueueCarrier;
use bridge_adapters::registry::{CallerAttestor, PresentedMeta, SealedProof, Unattested};
use bridge_adapters::server::Custody;
use bridge_core::dispatch::{
    AttemptRecord, AttemptState, Attestation, DispatchCarrier, DispatchReport, DispatchTiming,
    Outcome, dispatch_message,
};
use bridge_core::{Harness, Mode, NativeAddress, Storage};
use common::*;
use serde_json::json;

/// The workspace gate runs the first-party plugin's synthetic Node lifecycle
/// contract without native sessions, sockets, credentials or model inference.
#[test]
fn opencode_plugin_synthetic_lifecycle_contract() {
    let node = std::env::var("BRIDGE_TEST_NODE").expect("BRIDGE_TEST_NODE required");
    assert!(std::path::Path::new(&node).is_absolute());
    let output = std::process::Command::new(node)
        .arg("--expose-gc")
        .arg("--test")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/plugins/opencode/index.test.js"
        ))
        .output()
        .expect("synthetic plugin test starts");
    assert!(
        output.status.success(),
        "synthetic plugin lifecycle contract failed"
    );
}

/// Claude `_meta` for a tool-use id.
fn claude_meta(call: &str) -> serde_json::Value {
    json!({"claudecode/toolUseId": call, "progressToken": 1})
}

/// OpenCode's trusted plugin context joins the actual same-session native hook
/// once; vendor session-only metadata, wrong sessions and consumed calls refuse.
/// Session discovery is unknown, only actual Stop is idle, and feed loss revokes
/// readiness. Enabling unqualified hook injection is rejected at configuration.
#[test]
fn opencode_plugin_call_joins_only_its_actual_owned_session() {
    let lab = Lab::new("ocm");
    let mut harness = Harnessed::start(Harness::OPENCODE, &lab.opencode_store);
    let started = harness.hook(
        &lab.socket,
        Harness::OPENCODE,
        hook("SessionStart", "ses-root"),
    );
    assert_eq!(started["status"], 0, "{started}");
    use bridge_core::dispatch::Lifecycle::{Active, Inactive, Unknown};
    for (event, expected) in [
        ("SessionStart", Unknown),
        ("OpenCodeActivity", Active),
        ("Stop", Inactive),
        ("OpenCodeUnknown", Unknown),
    ] {
        harness.hook(&lab.socket, Harness::OPENCODE, hook(event, "ses-root"));
        let actual = lab
            .registry
            .lock()
            .unwrap()
            .attest_recipient(&lab.opencode_address("ses-root"))
            .unwrap()
            .0
            .lifecycle();
        assert_eq!(actual, expected, "{event}");
    }
    harness.hook(
        &lab.socket,
        Harness::OPENCODE,
        tool_hook("PreToolUse", "ses-root", "call-root", None),
    );
    let native =
        json!({"ai.opencode/sessionID":"ses-root","ai.agent_bridge/toolCallID":"call-root"});
    assert_eq!(
        harness.mcp(&lab.socket, json!({"ai.opencode/sessionID":"ses-root"}))["err"],
        "not_evidence"
    );
    assert_eq!(
        harness.mcp(
            &lab.socket,
            json!({"ai.opencode/sessionID":"ses-other","ai.agent_bridge/toolCallID":"call-root"})
        )["err"],
        "conflicting"
    );
    let accepted = harness.mcp(&lab.socket, native.clone());
    assert_eq!(accepted["ok"]["role"], "root", "{accepted}");
    assert_eq!(accepted["ok"]["native_id"], "ses-root");
    assert_eq!(
        accepted["ok"]["address"],
        lab.opencode_address("ses-root").to_canonical_string()
    );
    assert_eq!(accepted["ok"]["may_act_as_address"], true);
    assert_eq!(harness.mcp(&lab.socket, native)["err"], "duplicate");
    harness.stop();
}

/// An OpenCode child (the plugin's `agent_id` = its own session id) is never a
/// MESSAGE recipient: a message publication to its address refuses before
/// acceptance, while the root's is accepted. Its `Stop` never makes it idle,
/// its caller attestation still joins as the child, and its own `SessionEnd`
/// retires its binding while the root binding stays served and idle-capable.
#[test]
fn opencode_child_refuses_messages_before_custody_and_retires_at_its_end() {
    let lab = Lab::new("ock");
    let mut harness = Harnessed::start(Harness::OPENCODE, &lab.opencode_store);
    let child = |event: &str| json!({"hook_event_name": event, "session_id": "ses-kid", "agent_id": "ses-kid", "source": "opencode"});
    harness.hook(
        &lab.socket,
        Harness::OPENCODE,
        hook("SessionStart", "ses-top"),
    );
    harness.hook(&lab.socket, Harness::OPENCODE, child("SessionStart"));
    let kid = lab.opencode_address("ses-kid");
    let top = lab.opencode_address("ses-top");
    let refused = lab.try_publish("evt-kid", &kid, Mode::Message).unwrap_err();
    assert!(
        refused.contains("unsupported") || refused.contains("capab"),
        "{refused}"
    );
    assert!(lab.attempt("evt-kid").is_none());
    lab.try_publish("evt-top", &top, Mode::Message).unwrap();
    let lifecycle = |address: &NativeAddress| {
        lab.registry
            .lock()
            .unwrap()
            .attest_recipient(address)
            .map(|(attestation, _)| attestation.lifecycle())
    };
    harness.hook(&lab.socket, Harness::OPENCODE, child("Stop"));
    assert_ne!(
        lifecycle(&kid).unwrap(),
        bridge_core::dispatch::Lifecycle::Inactive
    );
    harness.hook(
        &lab.socket,
        Harness::OPENCODE,
        tool_hook("PreToolUse", "ses-kid", "call-kid", Some("ses-kid")),
    );
    let caller = harness.mcp(
        &lab.socket,
        json!({"ai.opencode/sessionID":"ses-kid","ai.agent_bridge/toolCallID":"call-kid"}),
    );
    assert_eq!(caller["ok"]["role"], "child", "{caller}");
    harness.hook(&lab.socket, Harness::OPENCODE, child("SessionEnd"));
    assert!(lifecycle(&kid).is_err(), "the ended child stays retired");
    harness.hook(&lab.socket, Harness::OPENCODE, hook("Stop", "ses-top"));
    assert_eq!(
        lifecycle(&top).unwrap(),
        bridge_core::dispatch::Lifecycle::Inactive
    );
    harness.stop();
}

/// A daemon restart over a route journal written by an earlier build, whose
/// OpenCode rows carry no actor fact and whose child row still advertises
/// MESSAGE, never lets core accept a message for the live child: the restored
/// child and the ambiguous old root are both refused before acceptance, yet
/// kept (no row is lost). A root row recorded by this build is restored with
/// MESSAGE and accepts with no new hook. The old root regains MESSAGE from its
/// own next genuine hook (the role is then recorded), the child's next hook
/// keeps it refused, and a later restart restores both from their recorded
/// roles with no hook. A Codex row is restored unchanged and never gains a role.
#[test]
fn restart_over_an_old_journal_never_restores_opencode_child_messages() {
    let mut lab = Lab::new("ocj");
    let mut harness = Harnessed::start(Harness::OPENCODE, &lab.opencode_store);
    let mut codex = Harnessed::start(Harness::CODEX, &lab.codex_store);
    let child = |event: &str| json!({"hook_event_name": event, "session_id": "ses-kid", "agent_id": "ses-kid", "source": "opencode"});
    harness.hook(
        &lab.socket,
        Harness::OPENCODE,
        hook("SessionStart", "ses-top"),
    );
    harness.hook(
        &lab.socket,
        Harness::OPENCODE,
        hook("SessionStart", "ses-old"),
    );
    harness.hook(&lab.socket, Harness::OPENCODE, child("SessionStart"));
    codex.hook(
        &lab.socket,
        Harness::CODEX,
        hook("SessionStart", "thread-j"),
    );
    let (kid, top, old, thread) = (
        lab.opencode_address("ses-kid"),
        lab.opencode_address("ses-top"),
        lab.opencode_address("ses-old"),
        lab.codex_address("thread-j"),
    );
    let journal = lab.socket.with_extension("bindings.json");
    // Every saved row by the session id in its address, epoch removed.
    let rows = || -> std::collections::BTreeMap<String, serde_json::Value> {
        let snapshot: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&journal).unwrap()).unwrap();
        snapshot["bindings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                let mut row = row.clone();
                row.as_object_mut().unwrap().remove("epoch");
                let address = row["address"].to_string();
                let name = ["ses-kid", "ses-top", "ses-old", "thread-j"]
                    .into_iter()
                    .find(|name| address.contains(name))
                    .unwrap();
                (name.to_string(), row)
            })
            .collect()
    };
    // Starts a fresh registry and channel over the saved journal.
    let start = |lab: &mut Lab| {
        let owner =
            bridge_adapters::server::private_directory(lab.socket.parent().unwrap()).unwrap();
        lab.registry = Arc::new(Mutex::new(
            bridge_adapters::Registry::new(lab.config.clone(), owner).unwrap(),
        ));
        lab.channel = Some(
            bridge_adapters::ChannelServer::start(
                &lab.socket,
                Arc::clone(&lab.registry),
                Arc::clone(&lab.storage) as Arc<dyn Custody>,
                DispatchTiming::default(),
            )
            .unwrap(),
        );
    };
    let before = rows();
    assert_eq!(before["ses-top"]["role"], "root");
    assert_eq!(before["ses-kid"]["role"], "child");
    assert!(
        before["thread-j"].get("role").is_none(),
        "Codex rows keep their shape"
    );
    // Rewrite the journal as an earlier build wrote it: no actor fact on the
    // child and the `ses-old` root, and the child still advertising MESSAGE.
    lab.channel.take().unwrap().stop();
    let mut snapshot: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&journal).unwrap()).unwrap();
    for row in snapshot["bindings"].as_array_mut().unwrap() {
        let text = row["address"].to_string();
        #[cfg(target_os = "linux")]
        if text.contains("thread-j") {
            assert!(row.as_object_mut().unwrap().remove("birth").is_some());
        }
        if text.contains("ses-kid") || text.contains("ses-old") {
            row.as_object_mut().unwrap().remove("role");
        }
        if text.contains("ses-kid") {
            row["capabilities"]["message"] = json!(true);
            row["qualified"]["message"] = json!(true);
        }
    }
    std::fs::write(&journal, serde_json::to_vec(&snapshot).unwrap()).unwrap();
    start(&mut lab);
    let refused = lab.try_publish("evt-kid", &kid, Mode::Message);
    assert!(
        refused.is_err(),
        "the restored child must not take messages"
    );
    assert!(lab.attempt("evt-kid").is_none());
    lab.try_publish("evt-top", &top, Mode::Message).unwrap();
    lab.try_publish("evt-old", &old, Mode::Message).unwrap_err();
    lab.try_publish("evt-j", &thread, Mode::Message).unwrap();
    let restored = rows();
    assert_eq!(restored.len(), 4, "no row is lost");
    #[cfg(target_os = "linux")]
    {
        let row = &restored["thread-j"];
        assert!(row.get("birth").is_none() && row["retired"] == true);
        assert!(
            lab.registry
                .lock()
                .unwrap()
                .attest_recipient(&thread)
                .is_err()
        );
        codex.hook(&lab.socket, Harness::CODEX, hook("Stop", "thread-j"));
        assert!(rows()["thread-j"]["birth"].is_array());
        assert!(
            lab.registry
                .lock()
                .unwrap()
                .attest_recipient(&thread)
                .is_ok()
        );
    }
    #[cfg(not(target_os = "linux"))]
    assert_eq!(restored["thread-j"], before["thread-j"]);
    assert!(restored["ses-old"].get("role").is_none());
    harness.hook(
        &lab.socket,
        Harness::OPENCODE,
        hook("OpenCodeActivity", "ses-old"),
    );
    lab.try_publish("evt-old2", &old, Mode::Message).unwrap();
    harness.hook(&lab.socket, Harness::OPENCODE, child("OpenCodeActivity"));
    lab.try_publish("evt-kid2", &kid, Mode::Message)
        .unwrap_err();
    let renewed = rows();
    assert_eq!(renewed["ses-old"]["role"], "root");
    assert_eq!(renewed["ses-kid"]["role"], "child");
    assert_eq!(renewed["ses-kid"]["capabilities"]["message"], false);
    // Later restarts restore from the recorded roles with no hook at all.
    lab.channel.take().unwrap().stop();
    start(&mut lab);
    lab.try_publish("evt-old3", &old, Mode::Message).unwrap();
    lab.try_publish("evt-top3", &top, Mode::Message).unwrap();
    lab.try_publish("evt-kid3", &kid, Mode::Message)
        .unwrap_err();
    harness.stop();
    codex.stop();
}

/// Root and subagent callers join exactly one single-use record; replay, unknown, mixed-host and renewed-epoch ids refuse.
#[test]
fn claude_root_and_child_callers_join_single_use_records() {
    let lab = Lab::new("cc");
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    let reply = harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "sess-1"),
    );
    assert_eq!(reply["status"], 0);
    assert_eq!(reply["stdout"], "");

    // Root call joins exactly one record and is the addressed actor.
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        tool_hook("PreToolUse", "sess-1", "tu-root", None),
    );
    let root = harness.mcp(&lab.socket, claude_meta("tu-root"));
    assert_eq!(root["ok"]["role"], "root", "{root}");
    assert_eq!(root["ok"]["native_id"], "sess-1");
    assert_eq!(root["ok"]["may_act_as_address"], true);
    assert_eq!(
        root["ok"]["address"],
        lab.claude_address("sess-1").to_canonical_string()
    );

    // Replaying the same per-call id is a duplicate.
    assert_eq!(
        harness.mcp(&lab.socket, claude_meta("tu-root"))["err"],
        "duplicate"
    );

    // A subagent shares the session id but is a distinct child actor that
    // may not act as the address.
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        tool_hook("PreToolUse", "sess-1", "tu-child", Some("agent-a")),
    );
    let child = harness.mcp(&lab.socket, claude_meta("tu-child"));
    assert_eq!(child["ok"]["role"], "child", "{child}");
    assert_eq!(child["ok"]["native_id"], "agent-a");
    assert_eq!(child["ok"]["may_act_as_address"], false);

    // Unknown ids, mixed host metadata and Codex metadata for a Claude
    // harness all refuse.
    assert_eq!(
        harness.mcp(&lab.socket, claude_meta("tu-unknown"))["err"],
        "missing"
    );
    assert_eq!(
        harness.mcp(
            &lab.socket,
            json!({"claudecode/toolUseId": "tu-x", "threadId": "t", "callId": "c"})
        )["err"],
        "not_evidence"
    );
    assert_eq!(
        harness.mcp(
            &lab.socket,
            json!({"threadId": "sess-1", "callId": "tu-root", "x-codex-turn-metadata": {}})
        )["err"],
        "not_evidence"
    );

    // Renewal (a new SessionStart) invalidates records of the old epoch.
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        tool_hook("PreToolUse", "sess-1", "tu-old", None),
    );
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "sess-1"),
    );
    assert_eq!(
        harness.mcp(&lab.socket, claude_meta("tu-old"))["err"],
        "stale"
    );
    harness.stop();
}

/// Callers outside a marked harness process and a relabeled harness are refused,
/// while a harness in an unlisted store and one beside a relay with a wrong digest
/// register (neither a store path nor a relay digest is a recipient trust input).
#[test]
fn non_harness_callers_and_relabeled_harnesses_refuse_while_unlisted_stores_register() {
    let lab = Lab::new("nh");
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "sess-2"),
    );
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        tool_hook("PreToolUse", "sess-2", "tu-1", None),
    );

    // The test process is not a harness-launched MCP server: its claim of
    // a real recorded id is still refused.
    let attestor = RegistryAttestor::new(&lab.socket, Duration::from_secs(5), 600_000);
    let meta = PresentedMeta::Claude {
        tool_use_id: "tu-1".into(),
    };
    assert_eq!(
        attestor.attest(&meta, now()).unwrap_err().class(),
        "not_evidence"
    );
    // The fail-closed default provider refuses everything.
    assert_eq!(
        Unattested.attest(&meta, now()).unwrap_err().class(),
        "caller_unattested"
    );
    // The record was not consumed by the refused attempts.
    assert_eq!(
        harness.mcp(&lab.socket, claude_meta("tu-1"))["ok"]["role"],
        "root"
    );
    // The hook command's harness label (an argv value) cannot relabel a
    // Claude harness as Codex: the process carries no Codex product marker.
    let relabeled = harness.hook(&lab.socket, Harness::CODEX, hook("SessionStart", "sess-2"));
    assert!(
        relabeled["stderr"]
            .as_str()
            .unwrap()
            .contains("not_evidence"),
        "{relabeled}"
    );
    harness.stop();

    // A harness in a store no configuration names registers from its own hook:
    // no store path or executable is predeclared.
    let foreign = lab.dir.0.join("foreign-store");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&foreign)
        .unwrap();
    let mut stranger = Harnessed::start(Harness::CLAUDE_CODE, &foreign);
    let reply = stranger.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "sess-3"),
    );
    assert_eq!(reply["status"], 0, "{reply}");
    assert!(
        lab.registry
            .lock()
            .unwrap()
            .attest_recipient(&lab.claude_address("sess-3"))
            .is_ok(),
        "the dynamic store's session is a bound recipient"
    );
    stranger.stop();

    // The digests configured for Bridge's own relay are irrelevant to a native
    // recipient: a wrong relay digest does not refuse a harness.
    let mismatched = Lab::with_digest("uq", Some("0".repeat(64)));
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &mismatched.claude_store);
    let reply = harness.hook(
        &mismatched.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "sess-4"),
    );
    assert_eq!(reply["status"], 0, "{reply}");
    harness.stop();
}

/// Only the root context point receives the frozen manifest; a subagent hook never drains root data.
#[test]
fn root_hook_drains_manifest_first_and_children_never_drain() {
    let lab = Lab::new("rd");
    let address = lab.claude_address("sess-5");
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "sess-5"),
    );
    lab.publish(
        "evt-inject",
        &address,
        Mode::Inject,
        "build <finished> & green",
    );

    // A subagent's natural context point never consumes root data.
    let child = harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        tool_hook("PostToolUse", "sess-5", "tu-c", Some("agent-b")),
    );
    assert_eq!(child["stdout"], "");
    assert!(lab.attempt("evt-inject").is_none());

    // The root's PostToolUse receives the source-wrapped manifest.
    let root = harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        tool_hook("PostToolUse", "sess-5", "tu-r", None),
    );
    let printed: serde_json::Value =
        serde_json::from_str(root["stdout"].as_str().unwrap().trim()).unwrap();
    assert_eq!(
        printed["hookSpecificOutput"]["hookEventName"],
        "PostToolUse"
    );
    let context = printed["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(context.contains("build <finished> & green"), "{context}");
    assert!(context.contains(PUBLISHER));
    // The hook can read the flushed bytes before the server persists its
    // post-write outcome. Wait for that positive receipt, not scheduling luck.
    assert!(eventually(10_000, || lab
        .attempt("evt-inject")
        .is_some_and(
            |attempt| attempt.state == AttemptState::HookSubmitted
        )));
    let attempt = lab.attempt("evt-inject").unwrap();
    assert_eq!(attempt.state, AttemptState::HookSubmitted);
    assert_eq!(
        attempt.manifest, context,
        "the frozen manifest is exactly what was printed"
    );
    assert_eq!(attempt.actor, "sess-5");

    // Nothing is offered twice.
    let again = harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        tool_hook("PostToolUse", "sess-5", "tu-r2", None),
    );
    assert_eq!(again["stdout"], "");
    harness.stop();
}

/// A reply the hook could not print is a retained unknown outcome and is never offered again.
#[test]
fn lost_hook_reply_is_retained_unknown_and_never_reoffered() {
    let lab = Lab::new("lr");
    let address = lab.claude_address("sess-6");
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "sess-6"),
    );
    lab.publish("evt-lost", &address, Mode::Inject, "payload");
    let reply = harness.hook_lost_stdout(
        &lab.socket,
        Harness::CLAUDE_CODE,
        tool_hook("PostToolUse", "sess-6", "tu-1", None),
    );
    assert_eq!(reply["status"], 0, "the harness survives: {reply}");
    assert!(eventually(3_000, || {
        lab.attempt("evt-lost")
            .is_some_and(|a| a.state == AttemptState::OutcomeUnknown)
    }));
    let next = harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        tool_hook("PostToolUse", "sess-6", "tu-2", None),
    );
    assert_eq!(
        next["stdout"], "",
        "an unknown hand-off is never re-offered"
    );
    let incidents = lab
        .storage
        .lock()
        .unwrap()
        .incidents(false, now(), 10)
        .unwrap();
    assert!(
        incidents
            .iter()
            .any(|i| i.event_id == "evt-lost" && i.kind == "unknown_handoff")
    );
    harness.stop();
}

/// Unknown, permission-wait, paused and disconnected recipients hold messages; an active Auto recipient waits for its own context hook instead of using the message carrier.
#[test]
fn lifecycle_holds_unknown_input_waits_pause_and_ended_sessions() {
    let lab = Lab::new("lh");
    let address = lab.claude_address("sess-7");
    let custody = Arc::clone(&lab.storage) as Arc<dyn Custody>;
    let mut carrier =
        ClaudeLaterCarrier::new(Arc::clone(&lab.registry), custody, ClaudeTiming::default())
            .unwrap();
    let timing = DispatchTiming::default();

    // No binding yet: unknown, never inactive.
    lab.publish("evt-auto", &address, Mode::Auto, "auto payload");
    let report = dispatch_message(&lab.storage, &mut carrier, &address, &now, &timing).unwrap();
    assert!(matches!(report, DispatchReport::Held(_)), "{report:?}");

    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    harness.cmd(json!({"cmd": "inbox", "session_id": "sess-7", "behavior": "delivered"}));
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "sess-7"),
    );
    // Active: auto waits for the hook, the message path takes nothing.
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("UserPromptSubmit", "sess-7"),
    );
    let report = dispatch_message(&lab.storage, &mut carrier, &address, &now, &timing).unwrap();
    assert!(!matches!(report, DispatchReport::Sent { .. }), "{report:?}");
    // A permission request holds; it is never answered or woken.
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("PermissionRequest", "sess-7"),
    );
    lab.publish("evt-msg", &address, Mode::Message, "message payload");
    let report = dispatch_message(&lab.storage, &mut carrier, &address, &now, &timing).unwrap();
    assert!(matches!(report, DispatchReport::Held(_)), "{report:?}");
    // Idle but paused: the durable no-wake policy holds.
    harness.hook(&lab.socket, Harness::CLAUDE_CODE, hook("Stop", "sess-7"));
    let recipient = address.to_canonical_string();
    lab.storage
        .lock()
        .unwrap()
        .set_no_wake(&recipient, true, Some("owner pause"), "operator", now())
        .unwrap();
    let report = dispatch_message(&lab.storage, &mut carrier, &address, &now, &timing).unwrap();
    assert!(matches!(report, DispatchReport::Held(_)), "{report:?}");
    assert!(
        harness.cmd(json!({"cmd": "frames"}))["frames"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    lab.storage
        .lock()
        .unwrap()
        .set_no_wake(&recipient, false, None, "operator", now())
        .unwrap();

    // The harness process ends: disconnected is unknown, not inactive.
    harness.stop();
    let report = dispatch_message(&lab.storage, &mut carrier, &address, &now, &timing).unwrap();
    assert!(matches!(report, DispatchReport::Held(_)), "{report:?}");
}

/// An executable made unsafe (group-writable) after attestation holds before a
/// write, while its late receipt cannot accept or replay an already-written
/// attempt.
#[test]
fn claude_changed_executable_holds_before_write_and_rejects_late_receipt() {
    use std::os::unix::fs::PermissionsExt;

    for before_write in [true, false] {
        let lab = Lab::new(if before_write { "cxpre" } else { "cxlate" });
        let address = lab.claude_address("sess-changed");
        let executable = lab.dir.0.join("bridge-fixture-claude");
        std::fs::copy(fixture_exe(), &executable).unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        // Off Linux the build is judged by whole-second file times, so the
        // process must start in a later second than the copy's last change.
        #[cfg(not(target_os = "linux"))]
        std::thread::sleep(Duration::from_millis(2_100));
        let mut harness =
            Harnessed::start_from(&executable, Harness::CLAUDE_CODE, &lab.claude_store);
        harness.cmd(json!({"cmd": "inbox", "session_id": "sess-changed", "behavior": "none"}));
        harness.hook(
            &lab.socket,
            Harness::CLAUDE_CODE,
            hook("SessionStart", "sess-changed"),
        );
        harness.hook(
            &lab.socket,
            Harness::CLAUDE_CODE,
            hook("Stop", "sess-changed"),
        );
        lab.registry
            .lock()
            .unwrap()
            .attest_recipient(&address)
            .expect("the unchanged executable must register before the negative control");
        let custody = Arc::clone(&lab.storage) as Arc<dyn Custody>;
        let timing = ClaudeTiming {
            receipt_wait: Duration::from_millis(50),
            ..ClaudeTiming::default()
        };
        let mut carrier =
            ClaudeLaterCarrier::new(Arc::clone(&lab.registry), custody, timing).unwrap();
        lab.publish("evt-changed", &address, Mode::Message, "retained payload");
        if before_write {
            std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o770)).unwrap();
        }
        let report = dispatch_message(
            &lab.storage,
            &mut carrier,
            &address,
            &now,
            &DispatchTiming::default(),
        )
        .unwrap();
        if before_write {
            assert!(matches!(report, DispatchReport::Held(_)), "{report:?}");
            assert!(lab.attempt("evt-changed").is_none());
            assert!(
                harness.cmd(json!({"cmd": "frames"}))["frames"]
                    .as_array()
                    .unwrap()
                    .is_empty()
            );
        } else {
            assert!(
                matches!(
                    report,
                    DispatchReport::Sent {
                        state: AttemptState::WrittenNoReceipt,
                        ..
                    }
                ),
                "{report:?}"
            );
            let attempt = lab.attempt("evt-changed").unwrap();
            let frames = harness.cmd(json!({"cmd": "frames"}));
            let msg_id = frames["frames"][0]["msg_id"].as_str().unwrap();
            std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o770)).unwrap();
            assert_eq!(
                harness.cmd(json!({"cmd": "receipt", "msg_id": msg_id, "status": "delivered", "close": true}))["sent"],
                true
            );
            std::thread::sleep(Duration::from_millis(200));
            let retained = lab.attempt("evt-changed").unwrap();
            assert_eq!(retained.fence, attempt.fence);
            assert_eq!(retained.state, AttemptState::WrittenNoReceipt);
            let _ = dispatch_message(
                &lab.storage,
                &mut carrier,
                &address,
                &now,
                &DispatchTiming::default(),
            )
            .unwrap();
            assert_eq!(
                harness.cmd(json!({"cmd": "frames"}))["frames"]
                    .as_array()
                    .unwrap()
                    .len(),
                1,
                "post-write uncertainty must not replay"
            );
        }
        harness.stop();
    }
}

/// An exact transcript observation returns directly from a silent native send.
#[test]
fn claude_transcript_settles_inside_callback_window() {
    let lab = Lab::new("early-transcript");
    let session = "sess-early";
    let address = lab.claude_address(session);
    let timing = ClaudeTiming {
        receipt_wait: Duration::from_secs(8),
        close_interval: Duration::from_secs(30),
        ..ClaudeTiming::default()
    };
    let mut carrier = ClaudeLaterCarrier::new(
        Arc::clone(&lab.registry),
        Arc::clone(&lab.storage) as Arc<dyn Custody>,
        timing,
    )
    .unwrap();
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    harness.cmd(json!({"cmd":"inbox","session_id":session,"behavior":"none"}));
    let path = lab.claude_store.join("early.jsonl");
    std::fs::write(&path, "").unwrap();
    let mut start = hook("SessionStart", session);
    start["transcript_path"] = json!(path);
    harness.hook(&lab.socket, Harness::CLAUDE_CODE, start);
    harness.hook(&lab.socket, Harness::CLAUDE_CODE, hook("Stop", session));
    lab.publish("evt-early", &address, Mode::Message, "silent input");

    let started = std::time::Instant::now();
    let report = std::thread::scope(|scope| {
        let send = scope.spawn(|| {
            dispatch_message(
                &lab.storage,
                &mut carrier,
                &address,
                &now,
                &DispatchTiming::default(),
            )
        });
        let mut seen = serde_json::Value::Null;
        assert!(eventually(2_000, || {
            seen = harness.cmd(json!({"cmd":"frames"}));
            seen["frames"][0]["from"].is_string()
        }));
        // The append comes after the initial check, well before the recovery scan.
        std::thread::sleep(Duration::from_millis(120));
        let frame = &seen["frames"][0];
        let input = json!({"type":"user","sessionId":session,
            "origin":{"kind":"peer","from":frame["from"]},
            "message":{"content":frame["message"]["content"]}});
        std::fs::write(&path, format!("{input}\n")).unwrap();
        send.join().unwrap().unwrap()
    });
    assert!(started.elapsed() < timing.receipt_wait);
    assert_eq!(
        lab.attempt("evt-early").unwrap().state,
        AttemptState::NativeAccepted,
        "{report:?}"
    );
    let evidence = lab
        .storage
        .lock()
        .unwrap()
        .delivery_evidence(PUBLISHER, "evt-early")
        .unwrap()
        .unwrap();
    assert!(
        evidence
            .tiers
            .iter()
            .any(|entry| entry.tier.as_str() == "context_observed")
    );
    harness.stop();
}

/// Claude later: held then released by the recipient, forged receipts ignored, silence closed only by the exact transcript marker.
#[test]
fn claude_later_held_release_receipts_and_transcript_closure() {
    let lab = Lab::new("cl");
    let address = lab.claude_address("sess-8");
    let custody = Arc::clone(&lab.storage) as Arc<dyn Custody>;
    let timing = ClaudeTiming {
        receipt_wait: Duration::from_millis(800),
        ..ClaudeTiming::default()
    };
    let mut carrier = ClaudeLaterCarrier::new(Arc::clone(&lab.registry), custody, timing).unwrap();
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    harness.cmd(json!({"cmd": "inbox", "session_id": "sess-8", "behavior": "held"}));
    let transcript = lab.claude_store.join("projects").join("t.jsonl");
    std::fs::create_dir_all(transcript.parent().unwrap()).unwrap();
    std::fs::write(&transcript, "").unwrap();
    let mut start = hook("SessionStart", "sess-8");
    start["transcript_path"] = json!(transcript);
    harness.hook(&lab.socket, Harness::CLAUDE_CODE, start);
    harness.hook(&lab.socket, Harness::CLAUDE_CODE, hook("Stop", "sess-8"));

    // Held is non-terminal; a later release from the recipient closes it.
    lab.publish("evt-held", &address, Mode::Message, "held payload");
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
                state: AttemptState::NativeHeld,
                ..
            }
        ),
        "{report:?}"
    );
    let frames = harness.cmd(json!({"cmd": "frames"}));
    let frame = &frames["frames"][0];
    assert_eq!(frame["priority"], "later");
    assert!(frame.get("shouldQuery").is_none());
    assert_eq!(frame["session_id"], "sess-8");
    let msg_id = frame["msg_id"].as_str().unwrap().to_string();
    assert_eq!(
        frame["message"]["content"],
        lab.attempt("evt-held").unwrap().manifest
    );
    // A receipt from another, still-connected process (this test) is
    // ignored even with the right message id.
    let from = frame["from"]
        .as_str()
        .unwrap()
        .strip_prefix("uds:")
        .unwrap()
        .to_string();
    {
        use std::io::Write;
        let mut forged = std::os::unix::net::UnixStream::connect(&from).unwrap();
        let line = json!({"type":"control","action":"peer_message_status","orig_msg_id":msg_id,"status":"delivered"});
        writeln!(forged, "{line}").unwrap();
        forged.shutdown(std::net::Shutdown::Write).unwrap();
        std::thread::sleep(Duration::from_millis(300));
    }
    // A guessed message id from a closed sender is ignored too, and so is
    // the *known* message id from a sender that disconnects at once.
    for id in ["bridge_1_guess", msg_id.as_str()] {
        use std::io::Write;
        let mut closed = std::os::unix::net::UnixStream::connect(&from).unwrap();
        let line = json!({"type":"control","action":"peer_message_status","orig_msg_id":id,"status":"delivered"});
        writeln!(closed, "{line}").unwrap();
    }
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        lab.attempt("evt-held").unwrap().state,
        AttemptState::NativeHeld
    );
    // The exact native sender cannot settle this callback with another attempt's
    // identifier. This isolates correlation from the foreign-PID checks above.
    assert_eq!(
        harness.cmd(json!({"cmd": "receipt", "msg_id": msg_id, "orig_msg_id": "other-attempt", "status": "delivered"}))["sent"],
        true
    );
    assert_eq!(
        lab.attempt("evt-held").unwrap().state,
        AttemptState::NativeHeld
    );
    harness.cmd(json!({"cmd": "receipt", "msg_id": msg_id, "status": "delivered"}));
    assert!(eventually(3_000, || lab.attempt("evt-held").unwrap().state
        == AttemptState::NativeAccepted));

    // Silence is the ordinary written-without-receipt; only the exact
    // manifest in the session's own transcript closes it positively.
    harness.cmd(json!({"cmd": "inbox", "session_id": "sess-8", "behavior": "none"}));
    lab.publish("evt-quiet", &address, Mode::Message, "quiet payload");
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
                state: AttemptState::WrittenNoReceipt,
                ..
            }
        ),
        "{report:?}"
    );
    std::thread::sleep(Duration::from_millis(2_500));
    assert_eq!(
        lab.attempt("evt-quiet").unwrap().state,
        AttemptState::WrittenNoReceipt
    );
    let manifest = lab.attempt("evt-quiet").unwrap().manifest;
    let frames = harness.cmd(json!({"cmd": "frames"}));
    let from = frames["frames"][1]["from"].as_str().unwrap().to_string();
    let tiers = |event: &str| -> Vec<String> {
        let evidence = lab
            .storage
            .lock()
            .unwrap()
            .delivery_evidence(PUBLISHER, event)
            .unwrap()
            .unwrap();
        evidence
            .tiers
            .iter()
            .map(|entry| entry.tier.as_str().to_string())
            .collect()
    };
    // Native shapes (Claude 2.1.296) that are NOT this hand-off's evidence:
    // the manifest without a peer origin, a peer origin from another sender,
    // another session's entry.
    let wrapped = format!(
        "Another Claude session sent a message:\n{manifest}\n\nThis came from another Claude session."
    );
    let decoys = [
        json!({"type": "user", "sessionId": "sess-8", "message": {"role": "user", "content": wrapped}}),
        json!({"type": "user", "sessionId": "sess-8", "origin": {"kind": "peer", "from": "uds:/elsewhere.sock"}, "message": {"role": "user", "content": wrapped}}),
        json!({"type": "user", "sessionId": "other", "origin": {"kind": "peer", "from": from}, "message": {"role": "user", "content": wrapped}}),
    ];
    let text: String = decoys.iter().map(|line| format!("{line}\n")).collect();
    std::fs::write(&transcript, &text).unwrap();
    std::thread::sleep(Duration::from_millis(2_500));
    assert_eq!(
        lab.attempt("evt-quiet").unwrap().state,
        AttemptState::WrittenNoReceipt
    );
    // The native enqueue carries no attempt identity, so it settles nothing;
    // only the peer-origin entry from this attempt's own callback is context.
    let enqueue = json!({"type": "queue-operation", "operation": "enqueue", "sessionId": "sess-8", "content": manifest});
    std::fs::write(&transcript, format!("{text}{enqueue}\n")).unwrap();
    std::thread::sleep(Duration::from_millis(1_500));
    assert!(!tiers("evt-quiet").contains(&"native_accepted".to_string()));
    assert!(!tiers("evt-quiet").contains(&"context_observed".to_string()));
    let peer = json!({"type": "user", "sessionId": "sess-8", "isMeta": true, "origin": {"kind": "peer", "from": from}, "message": {"role": "user", "content": wrapped}});
    std::fs::write(&transcript, format!("{text}{enqueue}\n{peer}\n")).unwrap();
    assert!(eventually(6_000, || tiers("evt-quiet")
        .contains(&"context_observed".to_string())));
    harness.stop();
}

/// A full 16 KiB UTF-8 body (the advertised root body bound), escaped and
/// wrapped past the former 4096-byte inbox cap, is written to the Claude
/// inbox byte-exact in one frame, not refused.
#[test]
fn claude_later_delivers_a_full_16_kib_body_exactly() {
    let lab = Lab::new("cb16");
    let address = lab.claude_address("sess-16");
    let custody = Arc::clone(&lab.storage) as Arc<dyn Custody>;
    let mut carrier =
        ClaudeLaterCarrier::new(Arc::clone(&lab.registry), custody, ClaudeTiming::default())
            .unwrap();
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    harness.cmd(json!({"cmd": "inbox", "session_id": "sess-16", "behavior": "none"}));
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "sess-16"),
    );
    harness.hook(&lab.socket, Harness::CLAUDE_CODE, hook("Stop", "sess-16"));
    let body = "&\u{e9}\u{1F600}\n".repeat(2048);
    assert_eq!(body.len(), 16 * 1024);
    lab.publish("evt-16k", &address, Mode::Message, &body);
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
                state: AttemptState::WrittenNoReceipt,
                ..
            }
        ),
        "{report:?}"
    );
    let manifest = lab.attempt("evt-16k").unwrap().manifest;
    assert!(manifest.len() > 4096);
    let frames = harness.cmd(json!({"cmd": "frames"}));
    assert_eq!(frames["frames"].as_array().unwrap().len(), 1);
    assert_eq!(frames["frames"][0]["message"]["content"], manifest);
    harness.stop();
}

/// Carrier decorator that pads the frozen manifest to an exact byte length
/// before the real Claude carrier sees it, so the inbox size boundary is
/// reachable although core never frames more than its own bound.
struct PaddedManifest {
    /// The real carrier under test.
    inner: ClaudeLaterCarrier,
    /// Exact manifest length handed to the inner carrier, in bytes.
    len: usize,
}

impl DispatchCarrier for PaddedManifest {
    /// Delegates attestation unchanged.
    fn attest(&mut self, recipient: &NativeAddress) -> Result<Attestation, String> {
        self.inner.attest(recipient)
    }

    /// Hands the inner carrier the attempt with its manifest extended by
    /// trailing spaces to exactly `len` bytes (never shortened).
    fn send(&mut self, attempt: &AttemptRecord) -> Outcome {
        let mut padded = attempt.clone();
        assert!(padded.manifest.len() <= self.len);
        padded
            .manifest
            .push_str(&" ".repeat(self.len - padded.manifest.len()));
        self.inner.send(&padded)
    }
}

/// Sends one small event whose manifest is padded to `len` bytes through a
/// live fixture inbox; returns the report and the frames the inbox received.
fn claude_padded_send(tag: &str, len: usize) -> (DispatchReport, Vec<serde_json::Value>) {
    let lab = Lab::new(tag);
    let address = lab.claude_address("sess-pad");
    let custody = Arc::clone(&lab.storage) as Arc<dyn Custody>;
    let inner =
        ClaudeLaterCarrier::new(Arc::clone(&lab.registry), custody, ClaudeTiming::default())
            .unwrap();
    let mut carrier = PaddedManifest { inner, len };
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    harness.cmd(json!({"cmd": "inbox", "session_id": "sess-pad", "behavior": "none"}));
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "sess-pad"),
    );
    harness.hook(&lab.socket, Harness::CLAUDE_CODE, hook("Stop", "sess-pad"));
    lab.publish("evt-pad", &address, Mode::Message, "small");
    let report = dispatch_message(
        &lab.storage,
        &mut carrier,
        &address,
        &now,
        &DispatchTiming::default(),
    )
    .unwrap();
    let frames = harness.cmd(json!({"cmd": "frames"}))["frames"]
        .as_array()
        .unwrap()
        .clone();
    harness.stop();
    (report, frames)
}

/// The inbox bound is exact: a manifest of exactly `MAX_MESSAGE_BYTES` is
/// written as one frame; one byte more is a permanent refusal and nothing
/// reaches the inbox (no frame, no resend, no chunking).
#[test]
fn claude_later_inbox_bound_is_exact_and_refusal_writes_nothing() {
    let (report, frames) = claude_padded_send("cbx", MAX_MESSAGE_BYTES);
    assert!(
        matches!(
            report,
            DispatchReport::Sent {
                state: AttemptState::WrittenNoReceipt,
                ..
            }
        ),
        "{report:?}"
    );
    assert_eq!(frames.len(), 1);
    assert_eq!(
        frames[0]["message"]["content"].as_str().unwrap().len(),
        MAX_MESSAGE_BYTES
    );
    let (report, frames) = claude_padded_send("cby", MAX_MESSAGE_BYTES + 1);
    assert!(
        matches!(
            report,
            DispatchReport::Sent {
                state: AttemptState::PermanentRefusal,
                ..
            }
        ),
        "{report:?}"
    );
    assert!(frames.is_empty(), "{frames:?}");
}

/// A recipient whose loaded harness positively runs without a native inbox
/// loses the message capability: the waiting message holds visibly (no
/// attempt) and later message publications are refused before acceptance.
/// A not-yet-written descriptor is only a transient hold, never disabled.
#[test]
fn disabled_inbox_refuses_before_acceptance_and_absent_inbox_only_holds() {
    let lab = Lab::new("di");
    let address = lab.claude_address("sess-di");
    let custody = Arc::clone(&lab.storage) as Arc<dyn Custody>;
    let mut carrier =
        ClaudeLaterCarrier::new(Arc::clone(&lab.registry), custody, ClaudeTiming::default())
            .unwrap();
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "sess-di"),
    );
    harness.hook(&lab.socket, Harness::CLAUDE_CODE, hook("Stop", "sess-di"));

    // Absent descriptor: held, nothing invoked, capability kept.
    lab.publish("evt-absent", &address, Mode::Message, "absent payload");
    let report = dispatch_message(
        &lab.storage,
        &mut carrier,
        &address,
        &now,
        &DispatchTiming::default(),
    )
    .unwrap();
    assert!(matches!(report, DispatchReport::Held(_)), "{report:?}");
    assert!(lab.attempt("evt-absent").is_none());
    lab.try_publish("evt-still-accepted", &address, Mode::Message)
        .unwrap();

    // Positively disabled: the descriptor of this session and PID exists
    // without an inbox.
    harness.cmd(json!({"cmd": "descriptor_disabled", "session_id": "sess-di"}));
    let report = dispatch_message(
        &lab.storage,
        &mut carrier,
        &address,
        &now,
        &DispatchTiming::default(),
    )
    .unwrap();
    assert!(
        matches!(report, DispatchReport::Held(ref reason) if reason.contains("capability")),
        "{report:?}"
    );
    assert!(lab.attempt("evt-absent").is_none());
    let refused = lab
        .try_publish("evt-after-disable", &address, Mode::Message)
        .unwrap_err();
    assert!(
        refused.contains("unsupported") || refused.contains("capab"),
        "{refused}"
    );
    // inject stays supported.
    lab.try_publish("evt-inject-ok", &address, Mode::Inject)
        .unwrap();

    // Native late binding: the same session and incarnation now advertises
    // its inbox. Message is restored (the build is qualified for it), the
    // held events go out exactly once each, and new publications are
    // accepted again.
    harness.cmd(json!({"cmd": "inbox", "session_id": "sess-di", "behavior": "delivered"}));
    let mut sent = 0;
    for _ in 0..4 {
        match dispatch_message(
            &lab.storage,
            &mut carrier,
            &address,
            &now,
            &DispatchTiming::default(),
        )
        .unwrap()
        {
            DispatchReport::Sent {
                state: AttemptState::NativeAccepted,
                events,
            } => sent += events,
            DispatchReport::Idle => break,
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(sent, 2, "evt-absent and evt-still-accepted, once each");
    lab.try_publish("evt-after-restore", &address, Mode::Message)
        .unwrap();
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
                events: 1,
            }
        ),
        "{report:?}"
    );
    let capture = harness.cmd(json!({"cmd": "frames"}));
    let frames: Vec<_> = capture["frames"]
        .as_array()
        .unwrap()
        .iter()
        .map(|frame| frame["message"]["content"].as_str().unwrap())
        .collect();
    let backlog = lab.attempt("evt-absent").unwrap();
    let restored = lab.attempt("evt-after-restore").unwrap();
    assert_ne!(backlog.fence, restored.fence);
    assert!(
        frames == [backlog.manifest.as_str(), restored.manifest.as_str()],
        "the inbox must see the two exact frozen manifests once each"
    );

    let storage = lab.storage.lock().unwrap();
    for (attempt, events) in [
        (&backlog, &["evt-absent", "evt-still-accepted"][..]),
        (&restored, &["evt-after-restore"][..]),
    ] {
        assert_eq!(attempt.state, AttemptState::NativeAccepted);
        let members: Vec<_> = attempt
            .members
            .iter()
            .map(|member| member.event_id.as_str())
            .collect();
        assert_eq!(members, events);
        for event in events {
            let id = format!(" id=\"{event}\"");
            let occurrences: usize = frames.iter().map(|frame| frame.matches(&id).count()).sum();
            assert_eq!(occurrences, 1, "{event} must reach the native inbox once");

            let evidence = storage
                .delivery_evidence(PUBLISHER, event)
                .unwrap()
                .unwrap();
            assert_eq!(
                evidence.delivery,
                bridge_core::recovery::DeliveryState::Accepted,
                "{event}"
            );
            assert_eq!(evidence.attempts_made, 1, "{event}");
            let accepted: Vec<_> = evidence
                .tiers
                .iter()
                .filter(|entry| entry.tier == bridge_core::recovery::EvidenceTier::NativeAccepted)
                .map(|entry| entry.attempt_seq)
                .collect();
            assert_eq!(accepted, [attempt.fence.attempt_seq], "{event}");
        }
    }
    drop(storage);
    harness.stop();
}

/// A harness whose message carrier the host disabled stays without message even
/// when its inbox is advertised: a late inbox never promotes beyond what the
/// policy and host allow.
#[test]
fn late_inbox_never_promotes_a_disabled_message_capability() {
    let lab = Lab::new("np");
    lab.registry
        .lock()
        .unwrap()
        .disable_message(Harness::CLAUDE_CODE);
    let address = lab.claude_address("sess-np");
    let custody = Arc::clone(&lab.storage) as Arc<dyn Custody>;
    let mut carrier =
        ClaudeLaterCarrier::new(Arc::clone(&lab.registry), custody, ClaudeTiming::default())
            .unwrap();
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    harness.cmd(json!({"cmd": "inbox", "session_id": "sess-np", "behavior": "delivered"}));
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "sess-np"),
    );
    harness.hook(&lab.socket, Harness::CLAUDE_CODE, hook("Stop", "sess-np"));
    assert!(
        lab.try_publish("evt-np-1", &address, Mode::Message)
            .is_err()
    );
    let report = dispatch_message(
        &lab.storage,
        &mut carrier,
        &address,
        &now,
        &DispatchTiming::default(),
    )
    .unwrap();
    assert_eq!(report, DispatchReport::Idle);
    assert!(
        lab.try_publish("evt-np-2", &address, Mode::Message)
            .is_err()
    );
    assert!(
        harness.cmd(json!({"cmd": "frames"}))["frames"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    harness.stop();
}

/// Custody that does not run the next `failures` actions (as an unattached
/// or failing store would), then runs every action on the lab's store.
struct FlakyCustody {
    /// The lab's store.
    inner: Arc<Mutex<Storage>>,
    /// Actions still to refuse.
    failures: AtomicUsize,
    /// Actions refused so far.
    refused: AtomicUsize,
}

impl Custody for FlakyCustody {
    /// Refuses (returns `false` without running `action`) while
    /// `failures` is positive, decrementing it; otherwise runs `action` on
    /// the lab's store.
    fn run(&self, action: &mut dyn FnMut(&mut Storage)) -> bool {
        if self
            .failures
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .is_ok()
        {
            self.refused.fetch_add(1, Ordering::SeqCst);
            return false;
        }
        self.inner.run(action)
    }
}

/// A message capability withdrawn by a disabled inbox comes back when the
/// same session and incarnation later advertises its inbox although no
/// event is pending (the withdrawal-triggering event was disposed, and
/// publications refuse meanwhile, so no dispatch would re-attest) and no
/// hook arrives; a one-shot failed core write of the restore is retried
/// rather than leaving the registry and core apart. The next publication
/// is then accepted and handed off once.
#[test]
fn withdrawn_message_recovers_from_a_late_inbox_without_pending_work() {
    let lab = Lab::new("wr");
    let address = lab.claude_address("sess-wr");
    let custody = Arc::new(FlakyCustody {
        inner: Arc::clone(&lab.storage),
        failures: AtomicUsize::new(0),
        refused: AtomicUsize::new(0),
    });
    let mut carrier = ClaudeLaterCarrier::new(
        Arc::clone(&lab.registry),
        Arc::clone(&custody) as Arc<dyn Custody>,
        ClaudeTiming::default(),
    )
    .unwrap();
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "sess-wr"),
    );
    harness.hook(&lab.socket, Harness::CLAUDE_CODE, hook("Stop", "sess-wr"));
    harness.cmd(json!({"cmd": "descriptor_disabled", "session_id": "sess-wr"}));
    lab.publish("evt-trigger", &address, Mode::Message, "trigger payload");
    let report = dispatch_message(
        &lab.storage,
        &mut carrier,
        &address,
        &now,
        &DispatchTiming::default(),
    )
    .unwrap();
    assert!(
        matches!(report, DispatchReport::Held(ref reason) if reason.contains("capability")),
        "{report:?}"
    );
    // The waiter that triggered the withdrawal goes away: nothing pending.
    lab.storage
        .lock()
        .unwrap()
        .dispose_event(
            PUBLISHER,
            "evt-trigger",
            "operator",
            "regression: no pending work",
            now(),
        )
        .unwrap();
    assert!(
        lab.try_publish("evt-refused", &address, Mode::Message)
            .is_err()
    );
    // Late inbox, no hook, no work; the first core write of the restore
    // fails once.
    custody.failures.store(1, Ordering::SeqCst);
    harness.cmd(json!({"cmd": "inbox", "session_id": "sess-wr", "behavior": "delivered"}));
    let mut tries = 0;
    assert!(eventually(10_000, || {
        tries += 1;
        lab.try_publish(&format!("evt-late-{tries}"), &address, Mode::Message)
            .is_ok()
    }));
    assert_eq!(
        custody.refused.load(Ordering::SeqCst),
        1,
        "the failed restore write was retried"
    );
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
                events: 1
            }
        ),
        "{report:?}"
    );
    assert_eq!(
        harness.cmd(json!({"cmd": "frames"}))["frames"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    harness.stop();
}

/// An observation taken under an old incarnation's snapshot never changes
/// the renewed binding of the same session: the old process's disabled
/// inbox cannot withdraw message from the new, verified incarnation,
/// which keeps receiving.
#[test]
fn an_old_incarnation_snapshot_never_changes_a_renewed_binding() {
    let lab = Lab::new("os");
    let address = lab.claude_address("sess-os");
    let custody = Arc::clone(&lab.storage) as Arc<dyn Custody>;
    let mut carrier =
        ClaudeLaterCarrier::new(Arc::clone(&lab.registry), custody, ClaudeTiming::default())
            .unwrap();
    let mut first = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    first.cmd(json!({"cmd": "descriptor_disabled", "session_id": "sess-os"}));
    first.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "sess-os"),
    );
    let (_, old) = lab
        .registry
        .lock()
        .unwrap()
        .attest_recipient(&address)
        .unwrap();
    first.stop();
    let mut second = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    second.cmd(json!({"cmd": "inbox", "session_id": "sess-os", "behavior": "delivered"}));
    second.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "sess-os"),
    );
    second.hook(&lab.socket, Harness::CLAUDE_CODE, hook("Stop", "sess-os"));
    {
        let mut registry = lab.registry.lock().unwrap();
        assert!(registry.message_change(&address, &old, false).is_err());
        assert!(registry.commit_message(&address, &old, false).is_err());
    }
    lab.publish(
        "evt-new",
        &address,
        Mode::Message,
        "new incarnation payload",
    );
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
    second.stop();
}

/// When every callback slot is held by an unsettled hand-off, the next
/// message is held visibly before any attempt: no attempt is reserved or
/// consumed and its payload stays pending, however often dispatch runs.
/// Once a slot frees (the earlier hand-off settles) it is handed off once.
#[test]
fn full_callback_slots_hold_without_consuming_attempts() {
    let lab = Lab::new("cs");
    let address = lab.claude_address("sess-cs");
    let custody = Arc::clone(&lab.storage) as Arc<dyn Custody>;
    let timing = ClaudeTiming {
        receipt_wait: Duration::from_millis(100),
        max_callbacks: 2,
        ..ClaudeTiming::default()
    };
    let mut carrier = ClaudeLaterCarrier::new(Arc::clone(&lab.registry), custody, timing).unwrap();
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    harness.cmd(json!({"cmd": "inbox", "session_id": "sess-cs", "behavior": "none"}));
    let transcript = lab.claude_store.join("projects").join("cs.jsonl");
    std::fs::create_dir_all(transcript.parent().unwrap()).unwrap();
    std::fs::write(&transcript, "").unwrap();
    let mut start = hook("SessionStart", "sess-cs");
    start["transcript_path"] = json!(transcript);
    harness.hook(&lab.socket, Harness::CLAUDE_CODE, start);
    harness.hook(&lab.socket, Harness::CLAUDE_CODE, hook("Stop", "sess-cs"));
    let dispatch = |carrier: &mut ClaudeLaterCarrier| {
        dispatch_message(
            &lab.storage,
            carrier,
            &address,
            &now,
            &DispatchTiming::default(),
        )
        .unwrap()
    };
    for event in ["evt-1", "evt-2"] {
        lab.publish(event, &address, Mode::Message, event);
        let report = dispatch(&mut carrier);
        assert!(
            matches!(
                report,
                DispatchReport::Sent {
                    state: AttemptState::WrittenNoReceipt,
                    ..
                }
            ),
            "{report:?}"
        );
    }
    lab.publish("evt-3", &address, Mode::Message, "evt-3");
    for _ in 0..4 {
        let report = dispatch(&mut carrier);
        assert!(
            matches!(report, DispatchReport::Held(ref reason) if reason.contains("callback slots")),
            "{report:?}"
        );
        assert!(lab.attempt("evt-3").is_none(), "no attempt consumed");
    }
    let frames = harness.cmd(json!({"cmd": "frames"}));
    assert_eq!(frames["frames"].as_array().unwrap().len(), 2);
    // The first hand-off settles through its own transcript entry.
    let from = frames["frames"][0]["from"].as_str().unwrap().to_string();
    let manifest = lab.attempt("evt-1").unwrap().manifest;
    let entry = json!({"type": "user", "sessionId": "sess-cs", "origin": {"kind": "peer", "from": from}, "message": {"role": "user", "content": manifest}});
    std::fs::write(&transcript, format!("{entry}\n")).unwrap();
    assert!(eventually(10_000, || matches!(
        dispatch(&mut carrier),
        DispatchReport::Sent {
            state: AttemptState::WrittenNoReceipt,
            ..
        }
    )));
    assert_eq!(lab.attempt("evt-3").unwrap().fence.attempt_seq, 3);
    assert_eq!(
        harness.cmd(json!({"cmd": "frames"}))["frames"]
            .as_array()
            .unwrap()
            .len(),
        3,
        "handed off once"
    );
    harness.stop();
}

/// Under full callback slots the attestation-time capacity check reads no
/// transcript and frees only held hand-offs past their recheck horizon;
/// written-without-receipt slots are left to the background pass, which
/// reads the transcript before releasing one past its deadline. Positive
/// evidence that appears after a hand-off's closure deadline but before the
/// next background pass is therefore still recorded as context; its slot
/// then frees and the waiting message is handed off once, never earlier
/// (no attempt meanwhile).
#[test]
fn capacity_check_reads_no_transcript_and_keeps_late_evidence() {
    let lab = Lab::new("ce");
    let address = lab.claude_address("sess-ce");
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    harness.cmd(json!({"cmd": "inbox", "session_id": "sess-ce", "behavior": "none"}));
    let transcript = lab.claude_store.join("projects").join("ce.jsonl");
    std::fs::create_dir_all(transcript.parent().unwrap()).unwrap();
    std::fs::write(&transcript, "").unwrap();
    let mut start = hook("SessionStart", "sess-ce");
    start["transcript_path"] = json!(transcript);
    harness.hook(&lab.socket, Harness::CLAUDE_CODE, start);
    harness.hook(&lab.socket, Harness::CLAUDE_CODE, hook("Stop", "sess-ce"));
    let custody = Arc::clone(&lab.storage) as Arc<dyn Custody>;
    let interval = Duration::from_secs(5);
    let timing = ClaudeTiming {
        receipt_wait: Duration::from_millis(100),
        receipt_deadline_ms: 1_000,
        max_callbacks: 2,
        close_interval: interval,
        ..ClaudeTiming::default()
    };
    // The background pass runs once now, then every `interval`.
    let mut carrier = ClaudeLaterCarrier::new(Arc::clone(&lab.registry), custody, timing).unwrap();
    let next_pass = std::time::Instant::now() + interval;
    let dispatch = |carrier: &mut ClaudeLaterCarrier| {
        dispatch_message(
            &lab.storage,
            carrier,
            &address,
            &now,
            &DispatchTiming::default(),
        )
        .unwrap()
    };
    let context = |event: &str| {
        lab.storage
            .lock()
            .unwrap()
            .delivery_evidence(PUBLISHER, event)
            .unwrap()
            .unwrap()
            .tiers
            .iter()
            .any(|tier| tier.tier.as_str() == "context_observed")
    };
    for event in ["evt-1", "evt-2"] {
        lab.publish(event, &address, Mode::Message, event);
        assert!(matches!(
            dispatch(&mut carrier),
            DispatchReport::Sent {
                state: AttemptState::WrittenNoReceipt,
                ..
            }
        ));
    }
    let past_deadline = std::time::Instant::now() + Duration::from_millis(1_300);
    lab.publish("evt-3", &address, Mode::Message, "evt-3");
    std::thread::sleep(past_deadline.saturating_duration_since(std::time::Instant::now()));
    // Positive evidence for the first hand-off appears after its deadline,
    // before the next background pass.
    let frames = harness.cmd(json!({"cmd": "frames"}));
    let from = frames["frames"][0]["from"].as_str().unwrap().to_string();
    let manifest = lab.attempt("evt-1").unwrap().manifest;
    let entry = json!({"type": "user", "sessionId": "sess-ce", "origin": {"kind": "peer", "from": from}, "message": {"role": "user", "content": manifest}});
    std::fs::write(&transcript, format!("{entry}\n")).unwrap();
    let held = dispatch(&mut carrier);
    let no_attempt = lab.attempt("evt-3").is_none();
    let context_before_pass = context("evt-1");
    assert!(
        std::time::Instant::now() + Duration::from_millis(500) < next_pass,
        "setup outran the background-pass window; the control would not discriminate"
    );
    // The background pass reads the transcript before releasing the slot.
    assert!(
        eventually(10_000, || context("evt-1")),
        "positive evidence that appeared across the deadline was lost"
    );
    assert!(
        matches!(held, DispatchReport::Held(ref reason) if reason.contains("callback slots")),
        "dispatched before the background pass: {held:?}"
    );
    assert!(no_attempt, "no attempt consumed while the slots were full");
    assert!(!context_before_pass, "the capacity check read a transcript");
    assert!(eventually(10_000, || matches!(
        dispatch(&mut carrier),
        DispatchReport::Sent {
            state: AttemptState::WrittenNoReceipt,
            ..
        }
    )));
    assert_eq!(lab.attempt("evt-3").unwrap().fence.attempt_seq, 3);
    assert_eq!(
        harness.cmd(json!({"cmd": "frames"}))["frames"]
            .as_array()
            .unwrap()
            .len(),
        3,
        "handed off once"
    );
    harness.stop();
}

/// The exact per-process descriptor `sessions/<pid>.json` is found even
/// when more than the legacy scan bound of other owned descriptors sort
/// before it in a wide store.
#[test]
fn direct_pid_descriptor_is_not_starved_by_a_wide_store() {
    let lab = Lab::new("wd");
    let address = lab.claude_address("sess-wd");
    let custody = Arc::clone(&lab.storage) as Arc<dyn Custody>;
    let mut carrier =
        ClaudeLaterCarrier::new(Arc::clone(&lab.registry), custody, ClaudeTiming::default())
            .unwrap();
    let sessions = lab.claude_store.join("sessions");
    std::fs::create_dir_all(&sessions).unwrap();
    for index in 0..600 {
        std::fs::write(
            sessions.join(format!("0000{index:04}.json")),
            json!({"sessionId": format!("other-{index}"), "pid": 1, "messagingSocketPath": null})
                .to_string(),
        )
        .unwrap();
    }
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    harness.cmd(json!({"cmd": "inbox", "session_id": "sess-wd", "behavior": "delivered"}));
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "sess-wd"),
    );
    harness.hook(&lab.socket, Harness::CLAUDE_CODE, hook("Stop", "sess-wd"));
    lab.publish("evt-wd", &address, Mode::Message, "wide store payload");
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
    harness.stop();
}

/// Evidence is per attempt: after an audited manual retry of the same event
/// (same session, same manifest), the earlier attempt's peer entry — whether
/// already in the transcript or appended late — cannot settle the new
/// attempt, because each attempt has its own callback origin; the new
/// attempt's own entry does.
#[test]
fn earlier_attempt_evidence_cannot_settle_a_retried_attempt() {
    let lab = Lab::new("ra");
    let address = lab.claude_address("sess-ra");
    let custody = Arc::clone(&lab.storage) as Arc<dyn Custody>;
    let mut carrier =
        ClaudeLaterCarrier::new(Arc::clone(&lab.registry), custody, ClaudeTiming::default())
            .unwrap();
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    harness.cmd(json!({"cmd": "inbox", "session_id": "sess-ra", "behavior": "none"}));
    let transcript = lab.claude_store.join("projects").join("ra.jsonl");
    std::fs::create_dir_all(transcript.parent().unwrap()).unwrap();
    std::fs::write(&transcript, "").unwrap();
    let mut start = hook("SessionStart", "sess-ra");
    start["transcript_path"] = json!(transcript);
    harness.hook(&lab.socket, Harness::CLAUDE_CODE, start);
    harness.hook(&lab.socket, Harness::CLAUDE_CODE, hook("Stop", "sess-ra"));
    lab.publish("evt-retry", &address, Mode::Message, "retry payload");
    let first = dispatch_message(
        &lab.storage,
        &mut carrier,
        &address,
        &now,
        &DispatchTiming::default(),
    )
    .unwrap();
    assert!(
        matches!(
            first,
            DispatchReport::Sent {
                state: AttemptState::WrittenNoReceipt,
                ..
            }
        ),
        "{first:?}"
    );
    let attempt_one = lab.attempt("evt-retry").unwrap();
    lab.storage
        .lock()
        .unwrap()
        .authorize_manual_retry(
            PUBLISHER,
            "evt-retry",
            "operator",
            "regression: audited retry",
            now(),
        )
        .unwrap();
    let second = dispatch_message(
        &lab.storage,
        &mut carrier,
        &address,
        &now,
        &DispatchTiming::default(),
    )
    .unwrap();
    assert!(
        matches!(
            second,
            DispatchReport::Sent {
                state: AttemptState::WrittenNoReceipt,
                ..
            }
        ),
        "{second:?}"
    );
    let attempt_two = lab.attempt("evt-retry").unwrap();
    assert_ne!(attempt_one.fence.attempt_seq, attempt_two.fence.attempt_seq);
    assert_eq!(
        attempt_one.manifest, attempt_two.manifest,
        "same event, same manifest"
    );
    let frames = harness.cmd(json!({"cmd": "frames"}));
    let from_one = frames["frames"][0]["from"].as_str().unwrap().to_string();
    let from_two = frames["frames"][1]["from"].as_str().unwrap().to_string();
    assert_ne!(
        from_one, from_two,
        "each attempt has its own callback origin"
    );
    let entry = |from: &str| {
        json!({"type": "user", "sessionId": "sess-ra", "origin": {"kind": "peer", "from": from},
               "message": {"role": "user", "content": format!("Another Claude session sent a message:
{}
", attempt_two.manifest)}})
    };
    let context_for = |seq: u64| {
        let evidence = lab
            .storage
            .lock()
            .unwrap()
            .delivery_evidence(PUBLISHER, "evt-retry")
            .unwrap()
            .unwrap();
        evidence
            .tiers
            .iter()
            .any(|tier| tier.attempt_seq == seq && tier.tier.as_str() == "context_observed")
    };
    // Historical entry of the first attempt.
    std::fs::write(
        &transcript,
        format!(
            "{}
",
            entry(&from_one)
        ),
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(2_500));
    // A delayed copy of the first attempt's entry appended after the retry.
    std::fs::write(
        &transcript,
        format!(
            "{}
{}
",
            entry(&from_one),
            entry(&from_one)
        ),
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(2_500));
    assert!(
        !context_for(attempt_two.fence.attempt_seq),
        "old evidence settled the retried attempt"
    );
    assert_eq!(
        lab.attempt("evt-retry").unwrap().state,
        AttemptState::WrittenNoReceipt
    );
    // The retried attempt's own entry settles it.
    std::fs::write(
        &transcript,
        format!(
            "{}
{}
{}
",
            entry(&from_one),
            entry(&from_one),
            entry(&from_two)
        ),
    )
    .unwrap();
    assert!(eventually(6_000, || context_for(
        attempt_two.fence.attempt_seq
    )));
    harness.stop();
}

/// Losing the callback (carrier restart) never resends; core turns the overdue hold into an incident.
#[test]
fn lost_callback_after_restart_stays_retained_without_replay() {
    let lab = Lab::new("rs");
    let address = lab.claude_address("sess-9");
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    harness.cmd(json!({"cmd": "inbox", "session_id": "sess-9", "behavior": "held"}));
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "sess-9"),
    );
    harness.hook(&lab.socket, Harness::CLAUDE_CODE, hook("Stop", "sess-9"));
    lab.publish("evt-restart", &address, Mode::Message, "restart payload");
    {
        let custody = Arc::clone(&lab.storage) as Arc<dyn Custody>;
        let mut carrier =
            ClaudeLaterCarrier::new(Arc::clone(&lab.registry), custody, ClaudeTiming::default())
                .unwrap();
        dispatch_message(
            &lab.storage,
            &mut carrier,
            &address,
            &now,
            &DispatchTiming::default(),
        )
        .unwrap();
        // The carrier (and its callback memory) goes away: a restart.
    }
    // Its callback socket left the inbox directory with it; only the
    // fixture inbox's own socket remains.
    let sockets: Vec<String> = std::fs::read_dir(lab.claude_store.join("sessions"))
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".sock"))
        .collect();
    assert_eq!(sockets.len(), 1, "{sockets:?}");
    assert!(sockets[0].ends_with(".inbox.sock"));
    assert_eq!(
        lab.attempt("evt-restart").unwrap().state,
        AttemptState::NativeHeld
    );
    // A fresh carrier never resends a possibly handed event.
    let custody = Arc::clone(&lab.storage) as Arc<dyn Custody>;
    let mut fresh =
        ClaudeLaterCarrier::new(Arc::clone(&lab.registry), custody, ClaudeTiming::default())
            .unwrap();
    let report = dispatch_message(
        &lab.storage,
        &mut fresh,
        &address,
        &now,
        &DispatchTiming::default(),
    )
    .unwrap();
    assert_eq!(report, DispatchReport::Idle);
    assert_eq!(
        harness.cmd(json!({"cmd": "frames"}))["frames"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    // Past the recheck deadline core turns it into a retained incident.
    let attempt = lab.attempt("evt-restart").unwrap();
    lab.storage
        .lock()
        .unwrap()
        .run_maintenance(attempt.recheck_ms.unwrap() + 1)
        .unwrap();
    let incidents = lab
        .storage
        .lock()
        .unwrap()
        .incidents(false, now(), 10)
        .unwrap();
    assert!(
        incidents.iter().any(|i| i.event_id == "evt-restart"),
        "{incidents:?}"
    );
    harness.stop();
}

/// Writes the fake App Server behavior and probe port.
#[cfg(target_os = "macos")]
fn codex_setup(lab: &Lab, behavior: &str, port: u16) {
    std::fs::write(lab.codex_store.join("behavior"), behavior).unwrap();
    std::fs::write(lab.codex_store.join("probe_port"), port.to_string()).unwrap();
    let _ = std::fs::remove_file(lab.codex_store.join("probe.json"));
}

/// The Codex helper runs confined (negative probe plus positive control) and classifies accept, refusal and silence.
#[test]
#[cfg(target_os = "macos")]
fn codex_queue_helper_is_confined_and_classifies_outcomes() {
    let lab = Lab::new("cx");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let address = lab.codex_address("thread-root");
    let mut harness = Harnessed::start(Harness::CODEX, &lab.codex_store);
    harness.hook(
        &lab.socket,
        Harness::CODEX,
        hook("SessionStart", "thread-root"),
    );
    harness.hook(&lab.socket, Harness::CODEX, hook("Stop", "thread-root"));
    let mut carrier = CodexQueueCarrier::new(
        Arc::clone(&lab.registry),
        "/usr/bin/sandbox-exec".into(),
        Duration::from_secs(10),
    );
    let timing = DispatchTiming::default();

    codex_setup(&lab, "accept", port);
    lab.publish("evt-q1", &address, Mode::Message, "queued payload");
    let report = dispatch_message(&lab.storage, &mut carrier, &address, &now, &timing).unwrap();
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
    let queued: serde_json::Value = serde_json::from_str(
        std::fs::read_to_string(lab.codex_store.join("queue.jsonl"))
            .unwrap()
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(queued["threadId"], "thread-root");
    assert_eq!(
        queued["input"][0]["text"],
        lab.attempt("evt-q1").unwrap().manifest
    );
    // Actual OS confinement inside the launched helper: no network, no
    // child process.
    let probe: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(lab.codex_store.join("probe.json")).unwrap())
            .unwrap();
    assert_eq!(
        probe,
        json!({"network_connected": false, "child_spawned": false})
    );
    // Positive control: the same probe outside the confinement can reach
    // the listener and spawn a child, so the negative result is the
    // policy's doing.
    {
        use std::io::Write;
        let mut unconfined = std::process::Command::new(fixture_exe())
            .arg("app-server")
            .env("CODEX_HOME", &lab.codex_store)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let mut stdin = unconfined.stdin.take().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"id": 1, "method": "initialize", "params": {}})
        )
        .unwrap();
        drop(stdin);
        unconfined.wait().unwrap();
    }
    let control: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(lab.codex_store.join("probe.json")).unwrap())
            .unwrap();
    assert_eq!(
        control,
        json!({"network_connected": true, "child_spawned": true})
    );

    // Native errors after the write (validation-like or internal after a
    // queue effect) and a success without a correlated submission are all
    // unknown: retained, never known-unsent, never retried.
    for (event, behavior) in [
        ("evt-q2", "refuse"),
        ("evt-q2i", "internal"),
        ("evt-q2m", "malformed"),
    ] {
        codex_setup(&lab, behavior, port);
        lab.publish(event, &address, Mode::Message, "refused payload");
        let report = dispatch_message(&lab.storage, &mut carrier, &address, &now, &timing).unwrap();
        assert!(
            matches!(
                report,
                DispatchReport::Sent {
                    state: AttemptState::OutcomeUnknown,
                    ..
                }
            ),
            "{behavior}: {report:?}"
        );
    }

    codex_setup(&lab, "silent", port);
    let mut slow = CodexQueueCarrier::new(
        Arc::clone(&lab.registry),
        "/usr/bin/sandbox-exec".into(),
        Duration::from_secs(2),
    );
    lab.publish("evt-q3", &address, Mode::Message, "silent payload");
    let report = dispatch_message(&lab.storage, &mut slow, &address, &now, &timing).unwrap();
    assert!(
        matches!(
            report,
            DispatchReport::Sent {
                state: AttemptState::OutcomeUnknown,
                ..
            }
        ),
        "{report:?}"
    );
    drop(listener);
    harness.stop();
}

/// A Codex child thread drains only its own address and its caller join needs its own thread id.
#[test]
fn codex_child_thread_has_its_own_address_and_drains_only_its_own() {
    let lab = Lab::new("ct");
    let mut harness = Harnessed::start(Harness::CODEX, &lab.codex_store);
    harness.hook(
        &lab.socket,
        Harness::CODEX,
        hook("SessionStart", "thread-r"),
    );
    let child_start = json!({"hook_event_name": "SessionStart", "session_id": "thread-r", "agent_id": "thread-c"});
    harness.hook(&lab.socket, Harness::CODEX, child_start);
    lab.publish(
        "evt-root",
        &lab.codex_address("thread-r"),
        Mode::Inject,
        "for the root",
    );
    lab.publish(
        "evt-child",
        &lab.codex_address("thread-c"),
        Mode::Inject,
        "for the child",
    );

    let child = harness.hook(
        &lab.socket,
        Harness::CODEX,
        tool_hook("PostToolUse", "thread-r", "call-c", Some("thread-c")),
    );
    assert!(
        child["stdout"].as_str().unwrap().contains("for the child"),
        "{child}"
    );
    assert!(
        lab.attempt("evt-root").is_none(),
        "the child never drains the root"
    );

    // Codex caller: threadId must be the recorded actor of the call id.
    harness.hook(
        &lab.socket,
        Harness::CODEX,
        tool_hook("PreToolUse", "thread-r", "call-x", Some("thread-c")),
    );
    let wrong = harness.mcp(
        &lab.socket,
        json!({"threadId": "thread-r", "callId": "call-x", "x-codex-turn-metadata": {}}),
    );
    assert_eq!(wrong["err"], "conflicting", "{wrong}");
    harness.hook(
        &lab.socket,
        Harness::CODEX,
        tool_hook("PreToolUse", "thread-r", "call-y", Some("thread-c")),
    );
    let right = harness.mcp(
        &lab.socket,
        json!({"threadId": "thread-c", "callId": "call-y", "x-codex-turn-metadata": {}}),
    );
    assert_eq!(
        right["ok"]["address"],
        lab.codex_address("thread-c").to_canonical_string(),
        "{right}"
    );
    assert_eq!(right["ok"]["may_act_as_address"], true);
    harness.stop();
}

/// The production Desktop chain (Codex harness, the signed Node frontend that
/// replaced the launched MCP process, its Rust MCP child) attests the child's
/// caller through exactly that one Node hop: real Node runs the embedded
/// client, which removes both capability variables from the child. The hop is
/// refused when Node is not the runtime its host environment named, when the
/// application pipe capability is absent, and for a non-Codex harness; the
/// direct (Node-free) MCP child keeps attesting as before.
#[test]
fn signed_node_hop_attests_only_the_qualified_codex_frontend_child() {
    let Some(node) = std::env::var("BRIDGE_TEST_NODE").ok() else {
        eprintln!("signed Node hop check skipped: BRIDGE_TEST_NODE missing");
        return;
    };
    let lab = Lab::new("nh");
    let pipe = lab.dir.0.join("app.sock");
    let mut harness = Harnessed::start(Harness::CODEX, &lab.codex_store);
    let meta =
        |call: &str| json!({"threadId": "thread-n", "callId": call, "x-codex-turn-metadata": {}});
    let attest =
        |harness: &mut Harnessed, call: &str, node_path: &str, pipe: Option<&std::path::Path>| {
            harness.hook(
                &lab.socket,
                Harness::CODEX,
                tool_hook("PreToolUse", "thread-n", call, None),
            );
            harness.cmd(
                json!({"cmd": "mcp", "socket": lab.socket, "meta": meta(call),
            "node": node, "node_path": node_path, "pipe": pipe}),
            )
        };
    let qualified = attest(&mut harness, "call-n1", &node, Some(&pipe));
    assert_eq!(
        qualified["ok"]["address"],
        lab.codex_address("thread-n").to_canonical_string(),
        "{qualified}"
    );
    for (call, node_path, pipe) in [
        ("call-n2", "/usr/bin/true", Some(pipe.as_path())),
        ("call-n3", node.as_str(), None),
    ] {
        let refused = attest(&mut harness, call, node_path, pipe);
        assert!(refused.get("ok").is_none(), "{call}: {refused}");
    }
    harness.hook(
        &lab.socket,
        Harness::CODEX,
        tool_hook("PreToolUse", "thread-n", "call-n4", None),
    );
    let direct = harness.mcp(&lab.socket, meta("call-n4"));
    assert_eq!(direct["ok"]["may_act_as_address"], true, "{direct}");
    harness.stop();
    let mut claude = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    claude.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        tool_hook("PreToolUse", "sess-n", "tu-n", None),
    );
    let refused = claude.cmd(json!({"cmd": "mcp", "socket": lab.socket,
        "meta": claude_meta("tu-n"), "node": node, "pipe": pipe}));
    assert!(refused.get("ok").is_none(), "{refused}");
    claude.stop();
}

/// A message capability unavailable on the host refuses publication before acceptance.
#[test]
fn unsupported_message_capability_refuses_before_acceptance() {
    let lab = Lab::new("us");
    lab.registry.lock().unwrap().disable_message(Harness::CODEX);
    let mut harness = Harnessed::start(Harness::CODEX, &lab.codex_store);
    harness.hook(
        &lab.socket,
        Harness::CODEX,
        hook("SessionStart", "thread-u"),
    );
    let address = lab.codex_address("thread-u");
    let refused = lab
        .try_publish("evt-u", &address, Mode::Message)
        .unwrap_err();
    assert!(
        refused.contains("unsupported") || refused.contains("capab"),
        "{refused}"
    );
    // inject stays supported.
    lab.try_publish("evt-i", &address, Mode::Inject).unwrap();
    harness.stop();
}

/// Leaves the child waitable until its fixture guard reaps it, independently
/// observing the kernel zombie state before testing either liveness interface.
#[cfg(target_os = "linux")]
fn leave_zombie(child: &mut Harnessed) {
    use bridge_adapters::os;
    let pid = child.child.id();
    let facts = os::process_facts(pid).unwrap();
    let uid = facts.uid.unwrap();
    let full = os::attempt::kernel_incarnation(pid, uid).unwrap();
    assert!(os::incarnation_alive(pid, facts.start_time));
    child.child.kill().unwrap();
    assert!(eventually(2000, || {
        std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
            stat.rsplit_once(')')
                .is_some_and(|(_, tail)| tail.starts_with(" Z "))
        })
    }));
    assert!(!os::incarnation_alive(pid, facts.start_time));
    assert_ne!(os::attempt::kernel_incarnation(pid, uid).ok(), Some(full));
}

/// A still-valid held event reaches the unique verified successor inbox once;
/// discovery grants no ordinary authority and its later hook starts a fresh epoch.
#[cfg(target_os = "linux")]
#[test]
fn zombie_recovery_delivers_once_without_a_hook() {
    run_zombie_recovery(true);
}

/// With discovery omitted, sweeps make no connection and a verified successor
/// hook renews the epoch and delivers only the still-valid message once.
#[cfg(target_os = "linux")]
#[test]
fn default_waits_for_verified_hook_without_probing_the_successor() {
    let parsed: bridge_adapters::RegistryConfig = toml::from_str("host_id = 'lab-host'").unwrap();
    assert!(!parsed.native_discovery);
    run_zombie_recovery(parsed.native_discovery);
}

/// Exercises expiry, a prior uncertain attempt and one queued event across
/// real process replacement under the configured discovery policy.
#[cfg(target_os = "linux")]
fn run_zombie_recovery(discover: bool) {
    let lab = if discover {
        Lab::with_discovery("zr")
    } else {
        Lab::new("zr")
    };
    let session = "replacement";
    let address = lab.claude_address(session);
    let mut old = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    old.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", session),
    );
    let epoch = lab
        .registry
        .lock()
        .unwrap()
        .attest_recipient(&address)
        .unwrap()
        .1
        .epoch;

    let mut carrier = ClaudeLaterCarrier::new(
        Arc::clone(&lab.registry),
        Arc::clone(&lab.storage) as Arc<dyn Custody>,
        ClaudeTiming::default(),
    )
    .unwrap();
    let dispatch = |carrier: &mut ClaudeLaterCarrier| {
        dispatch_message(
            &lab.storage,
            carrier,
            &address,
            &now,
            &DispatchTiming::default(),
        )
        .unwrap()
    };
    old.cmd(json!({"cmd":"inbox","session_id":session,"behavior":"refused"}));
    lab.publish("uncertain", &address, Mode::Message, "prior attempt");
    assert!(matches!(
        dispatch(&mut carrier),
        DispatchReport::Sent {
            state: AttemptState::OutcomeUnknown,
            ..
        }
    ));
    let uncertain = lab.attempt("uncertain").unwrap().fence;
    assert_eq!(uncertain.endpoint_epoch, epoch);
    std::fs::remove_file(
        lab.claude_store
            .join("sessions")
            .join(format!("{}.json", old.child.id())),
    )
    .unwrap();
    lab.publish("held", &address, Mode::Message, "frozen message");
    let accepted = now();
    let deadline = accepted + 1000;
    let expiring = bridge_core::Envelope::new(
        bridge_core::PublisherId::new(PUBLISHER).unwrap(),
        bridge_core::EventId::new("expiring").unwrap(),
        address.clone(),
        bridge_core::Kind::new("worker.completed").unwrap(),
        Mode::Message,
        bridge_core::Policy::KeepAll,
        bridge_core::Payload::new("expires during hold").unwrap(),
        bridge_core::Metadata::new(),
        Some(bridge_core::ExpiresAt::from_unix_millis(deadline).unwrap()),
    )
    .unwrap();
    lab.storage
        .lock()
        .unwrap()
        .publish(&expiring, accepted)
        .unwrap();
    assert!(matches!(dispatch(&mut carrier), DispatchReport::Held(_)));
    assert!(lab.attempt("held").is_none());
    leave_zombie(&mut old);
    assert_eq!(lab.storage.lock().unwrap().expire_due(deadline).unwrap(), 1);
    let mut new = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    // Descriptor freshness accounts for kernel start-tick rounding.
    std::thread::sleep(Duration::from_millis(80));
    let socket_path = replacement_inbox_fixture(&lab, &mut new, session);
    let socket = socket_path.as_path();
    let sessions = socket.parent().unwrap();
    if !discover {
        use std::os::unix::fs::PermissionsExt;
        let path = sessions.join("test.sock");
        let probe = std::os::unix::net::UnixListener::bind(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let descriptor = sessions.join(format!("{}.json", new.child.id()));
        let original = std::fs::read(&descriptor).unwrap();
        let mut advertised: serde_json::Value = serde_json::from_slice(&original).unwrap();
        advertised["messagingSocketPath"] = json!(path);
        std::fs::write(&descriptor, advertised.to_string()).unwrap();
        let report = dispatch(&mut carrier);
        assert!(
            matches!(report, DispatchReport::Held(ref reason) if reason.contains("waiting for replacement verified hook")),
            "{report:?}"
        );
        assert!(lab.attempt("held").is_none());
        probe.set_nonblocking(true).unwrap();
        assert_eq!(
            probe.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        std::fs::write(&descriptor, original).unwrap();
        new.hook(
            &lab.socket,
            Harness::CLAUDE_CODE,
            hook("SessionStart", session),
        );
    }
    if discover {
        let mut partial = Vec::new();
        for missing in ["status", "messagingSocketPath"] {
            let harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
            let pid = harness.child.id();
            std::thread::sleep(Duration::from_millis(60));
            let mut record = json!({"kind":"interactive","status":"idle","sessionId":session,"pid":pid,"messagingSocketPath":socket});
            record.as_object_mut().unwrap().remove(missing);
            std::fs::write(sessions.join(format!("{pid}.json")), record.to_string()).unwrap();
            partial.push(harness);
        }
        // A recycled PID may still have an older, otherwise exact descriptor.
        let stale = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
        let stale_pid = stale.child.id();
        let stale_path = sessions.join(format!("{stale_pid}.json"));
        std::fs::write(&stale_path,json!({"kind":"interactive","status":"idle","sessionId":session,"pid":stale_pid,"messagingSocketPath":socket}).to_string()).unwrap();
        std::fs::File::open(stale_path)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH)
            .unwrap();
        for n in 0..513 {
            std::fs::write(sessions.join(format!("{n}.key")), []).unwrap();
        }
        std::fs::write(sessions.join("9999999.json"), "{").unwrap();
        std::fs::write(sessions.join("9999998.json"), vec![0; 128 * 1024]).unwrap();
    }
    let report = dispatch(&mut carrier);
    assert!(
        matches!(
            report,
            DispatchReport::Sent {
                state: AttemptState::NativeAccepted,
                events: 1
            }
        ),
        "{report:?}"
    );
    let recovered = lab.attempt("held").unwrap().fence.endpoint_epoch;
    assert!(recovered > epoch);
    assert_eq!(lab.attempt("uncertain").unwrap().fence, uncertain);
    assert!(lab.attempt("expiring").is_none());
    assert_eq!(
        lab.storage
            .lock()
            .unwrap()
            .lookup(&expiring.publisher, &expiring.event_id)
            .unwrap()
            .unwrap()
            .state,
        bridge_core::EventState::Expired
    );
    assert!(matches!(dispatch(&mut carrier), DispatchReport::Idle));
    assert_eq!(
        new.cmd(json!({"cmd":"frames"}))["frames"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    if !discover {
        assert_eq!(
            lab.registry
                .lock()
                .unwrap()
                .attest_recipient(&address)
                .unwrap()
                .1
                .epoch,
            recovered
        );
        return;
    }
    assert!(
        lab.registry
            .lock()
            .unwrap()
            .attest_recipient(&address)
            .is_err()
    );
    new.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", session),
    );
    assert!(
        lab.registry
            .lock()
            .unwrap()
            .attest_recipient(&address)
            .unwrap()
            .1
            .epoch
            > recovered
    );
}

/// Advertises an owned interactive inbox from the actual fixture harness.
#[cfg(target_os = "linux")]
fn replacement_inbox_fixture(
    lab: &Lab,
    harness: &mut Harnessed,
    session: &str,
) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let inbox = harness.cmd(json!({"cmd":"inbox","session_id":session,"behavior":"delivered"}));
    let socket = std::path::PathBuf::from(inbox["socket"].as_str().unwrap());
    let sessions = lab.claude_store.join("sessions");
    std::fs::set_permissions(&sessions, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    let pid = harness.child.id();
    let path = sessions.join(format!("{pid}.json"));
    std::fs::write(&path, json!({"kind":"interactive","status":"idle","sessionId":session,"pid":pid,"messagingSocketPath":socket}).to_string()).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    socket
}

/// Losing a hook-established route after reservation sends zero frames and
/// yields the outcome that refunds core's transport retry charge.
#[cfg(target_os = "linux")]
#[test]
fn ordinary_hook_proof_loss_defers_without_sending() {
    use bridge_core::dispatch::{EffectiveMode, Selection};
    let lab = Lab::new("proof-loss");
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    let session = "proof-loss";
    let address = lab.claude_address(session);
    replacement_inbox_fixture(&lab, &mut harness, session);
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", session),
    );
    let mut carrier = ClaudeLaterCarrier::new(
        Arc::clone(&lab.registry),
        Arc::clone(&lab.storage) as Arc<dyn Custody>,
        ClaudeTiming::default(),
    )
    .unwrap();
    let att = carrier.attest(&address).unwrap();
    lab.publish("waiting", &address, Mode::Message, "proof loss");
    let Selection::Attempt(record) = lab
        .storage
        .lock()
        .unwrap()
        .reserve_next(
            &att,
            EffectiveMode::Message,
            now(),
            &DispatchTiming::default(),
        )
        .unwrap()
    else {
        panic!("expected reservation")
    };
    std::fs::remove_file(
        lab.claude_store
            .join("sessions")
            .join(format!("{}.json", harness.child.id())),
    )
    .unwrap();
    assert!(matches!(
        carrier.send(&record),
        Outcome::DeferredKnownUnsent { .. }
    ));
    assert_eq!(
        harness.cmd(json!({"cmd":"frames"}))["frames"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
}

/// Both hook-derived predecessors survive a daemon restart and exact native
/// rediscovery. Only the managed one still requires managed ancestry at renewal.
#[cfg(target_os = "linux")]
#[test]
fn restart_preserves_discovery_and_predecessor_hook_requirements() {
    for managed in [false, true] {
        let mut lab = if managed {
            crate::attempt_binding::lab()
        } else {
            Lab::new("ended")
        };
        let session = "restart";
        let address = lab.claude_address(session);
        let journal = lab.socket.with_extension("bindings.json");
        let rows = || {
            serde_json::from_slice::<serde_json::Value>(&std::fs::read(&journal).unwrap()).unwrap()
                ["bindings"][0]
                .clone()
        };
        let mut old = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
        old.hook(
            &lab.socket,
            Harness::CLAUDE_CODE,
            hook("SessionStart", session),
        );
        assert_eq!(rows()["managed_incarnation"].is_object(), managed);
        let epoch = rows()["epoch"].as_u64().unwrap();
        leave_zombie(&mut old);
        lab.config.native_discovery = true;
        let mappings = std::mem::take(&mut lab.config.managed_tools);
        crate::attempt_binding::restart(&mut lab);
        assert!(
            lab.registry
                .lock()
                .unwrap()
                .attest_recipient(&address)
                .is_err()
        );
        let mut new = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
        std::thread::sleep(Duration::from_millis(80));
        replacement_inbox_fixture(&lab, &mut new, session);
        let mut carrier = ClaudeLaterCarrier::new(
            Arc::clone(&lab.registry),
            Arc::clone(&lab.storage) as Arc<dyn Custody>,
            ClaudeTiming::default(),
        )
        .unwrap();
        let discovered = carrier.attest(&address).unwrap();
        assert!(discovered.endpoint_epoch() > epoch && !discovered.capabilities().inject);
        let row = rows();
        assert!(row.get("managed_incarnation").is_none());
        assert_eq!(row["discovered"]["incarnation"]["pid"], new.child.id());
        assert_eq!(row["discovered"]["requires_managed_ancestry"], managed);
        // Restarting with the switch off cannot reactivate a journaled
        // discovery-only epoch, even while its physical peer is still live.
        lab.config.native_discovery = false;
        crate::attempt_binding::restart(&mut lab);
        let mut disabled = ClaudeLaterCarrier::new(
            Arc::clone(&lab.registry),
            Arc::clone(&lab.storage) as Arc<dyn Custody>,
            ClaudeTiming::default(),
        )
        .unwrap();
        assert_eq!(
            disabled.attest(&address).unwrap_err(),
            "waiting for replacement verified hook"
        );
        assert_eq!(rows(), row);
        let reply = new.hook(&lab.socket, Harness::CLAUDE_CODE, hook("Stop", session));
        if managed {
            assert!(
                reply["stderr"].as_str().unwrap().contains("not_evidence"),
                "{reply}"
            );
            assert_eq!(rows(), row);
            lab.config.managed_tools = mappings;
            crate::attempt_binding::restart(&mut lab);
            new.hook(&lab.socket, Harness::CLAUDE_CODE, hook("Stop", session));
        }
        assert!(
            lab.registry
                .lock()
                .unwrap()
                .attest_recipient(&address)
                .unwrap()
                .1
                .epoch
                > discovered.endpoint_epoch()
        );
        assert!(rows().get("discovered").is_none());
    }
}

/// Scripted successor App Server. It serves one exact loaded thread and drops
/// the receipt after recording each native turn; the parent owns its lifetime.
#[cfg(target_os = "linux")]
#[test]
fn replacement_server_fixture() {
    use std::os::unix::fs::PermissionsExt;
    let Some(dir) = std::env::var_os("BRIDGE_TEST_REPLACEMENT_STORE") else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let control = dir.join("app-server-control");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&control)
        .unwrap();
    let path = dir.join("s");
    std::thread::sleep(Duration::from_millis(60));
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::symlink(path, control.join("app-server-control.sock")).unwrap();
    for stream in listener.incoming() {
        let Ok(mut ws) = tungstenite::accept(stream.unwrap()) else {
            continue;
        };
        while let Ok(tungstenite::Message::Text(text)) = ws.read() {
            let request: serde_json::Value = serde_json::from_str(&text).unwrap();
            let result = match request["method"].as_str().unwrap() {
                "initialize" => json!({}),
                "initialized" => continue,
                "thread/read" => {
                    json!({"thread":{"id":"loaded", "status":{"type":"idle"}}})
                }
                "turn/start" => {
                    use std::io::Write;
                    std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(dir.join("turns"))
                        .unwrap()
                        .write_all(b"1")
                        .unwrap();
                    break;
                }
                _ => panic!("unexpected fixture method"),
            };
            ws.send(tungstenite::Message::Text(
                json!({"id":request["id"],"result":result})
                    .to_string()
                    .into(),
            ))
            .unwrap();
        }
    }
}

/// A verified successor can deliver only to its loaded thread. A missing
/// receipt remains tied to the original attempt even after another attestation.
#[cfg(target_os = "linux")]
#[test]
fn zombie_codex_recovery_requires_loaded_thread_and_preserves_unknown() {
    use std::os::unix::fs::PermissionsExt;
    let lab = Lab::with_discovery("zc");
    let mut old = Harnessed::start(Harness::CODEX, &lab.codex_store);
    for session in ["loaded", "other", "spoof"] {
        old.hook(&lab.socket, Harness::CODEX, hook("SessionStart", session));
        lab.publish(
            session,
            &lab.codex_address(session),
            Mode::Message,
            "fixture",
        );
    }
    leave_zombie(&mut old);
    // A same-user socket and exact store name cannot substitute for a marked
    // native process. The hold is visible without a single delivery attempt.
    let control = lab.codex_store.join("app-server-control");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&control)
        .unwrap();
    let fake = lab.codex_store.join("f");
    let listener = std::os::unix::net::UnixListener::bind(&fake).unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::symlink(fake, control.join("app-server-control.sock")).unwrap();
    let mut probe = CodexQueueCarrier::new(
        Arc::clone(&lab.registry),
        lab.dir.0.join("unused"),
        Duration::from_secs(2),
    );
    assert_eq!(
        probe.attest(&lab.codex_address("spoof")).unwrap_err(),
        "native socket birth or peer continuity unverified"
    );
    assert!(lab.attempt("spoof").is_none());
    drop(listener);
    std::fs::remove_dir_all(control).unwrap();
    let exe = lab.dir.0.join("bridge-fixture-server");
    std::fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut command = ChildGuard::command(exe);
    command
        .args(["--exact", "native::replacement_server_fixture"])
        .env("CODEX_HOME", &lab.codex_store)
        .env("BRIDGE_TEST_REPLACEMENT_STORE", &lab.codex_store)
        .env_remove("CODEX_APP_TOOLS_PIPE_PATH")
        .env_remove("BRIDGE_NATIVE_OWNER_SOCKET");
    let _child = ChildGuard::spawn(command);
    assert!(eventually(2000, || lab
        .codex_store
        .join("app-server-control/app-server-control.sock")
        .exists()));
    let mut carrier = CodexQueueCarrier::new(
        Arc::clone(&lab.registry),
        lab.dir.0.join("unused"),
        Duration::from_secs(2),
    );
    let loaded = lab.codex_address("loaded");
    carrier.attest(&loaded).unwrap();
    // A second metadata-only sweep uses the recent positive result. Sending
    // will still need the real endpoint and a fresh native thread state.
    let control_socket = lab
        .codex_store
        .join("app-server-control/app-server-control.sock");
    let hidden = control_socket.with_extension("hidden");
    std::fs::rename(&control_socket, &hidden).unwrap();
    carrier.attest(&loaded).unwrap();
    std::fs::rename(hidden, control_socket).unwrap();
    let mut dispatch = |session| {
        dispatch_message(
            &lab.storage,
            &mut carrier,
            &lab.codex_address(session),
            &now,
            &DispatchTiming::default(),
        )
        .unwrap()
    };
    let refused = dispatch("other");
    assert!(
        matches!(refused, DispatchReport::Held(ref reason) if reason.contains("native thread state unavailable")),
        "{refused:?}"
    );
    assert!(lab.attempt("other").is_none());
    let sent = dispatch("loaded");
    assert!(
        matches!(
            sent,
            DispatchReport::Sent {
                state: AttemptState::OutcomeUnknown,
                ..
            }
        ),
        "{sent:?}"
    );
    let original = lab.attempt("loaded").unwrap().fence;
    assert!(matches!(dispatch("loaded"), DispatchReport::Idle));
    assert_eq!(lab.attempt("loaded").unwrap().fence, original);
    assert_eq!(std::fs::read(lab.codex_store.join("turns")).unwrap(), b"1");
}

/// A second live harness process cannot take over a bound session; a later renewal fences old records.
#[test]
fn a_second_live_incarnation_cannot_take_over_a_bound_session() {
    let lab = Lab::new("ti");
    let mut first = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    first.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "sess-10"),
    );
    let mut second = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    let reply = second.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "sess-10"),
    );
    assert!(
        reply["stderr"].as_str().unwrap().contains("conflicting"),
        "{reply}"
    );
    // After the first ends, the session may be renewed by the second with a
    // larger epoch; the first's records are stale.
    first.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        tool_hook("PreToolUse", "sess-10", "tu-a", None),
    );
    let old_epoch = lab
        .registry
        .lock()
        .unwrap()
        .attest_recipient(&lab.claude_address("sess-10"))
        .unwrap()
        .1
        .epoch;
    #[cfg(target_os = "linux")]
    leave_zombie(&mut first);
    #[cfg(not(target_os = "linux"))]
    first.stop();
    second.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "sess-10"),
    );
    let new_epoch = lab
        .registry
        .lock()
        .unwrap()
        .attest_recipient(&lab.claude_address("sess-10"))
        .unwrap()
        .1
        .epoch;
    assert!(new_epoch > old_epoch);
    assert_eq!(
        second.mcp(&lab.socket, claude_meta("tu-a"))["err"],
        "missing"
    );
    second.stop();
}

/// Sealed proofs redeem once, only in a configured relay, and go stale on renewal.
#[test]
fn sealed_proof_relays_registry_facts_once_to_a_configured_relay() {
    let lab = Lab::new("sp");
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "sess-11"),
    );
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        tool_hook("PreToolUse", "sess-11", "tu-s1", Some("agent-z")),
    );
    let frontend = harness.mcp_sealed(&lab.socket, claude_meta("tu-s1"));
    let proof = frontend["proof"].as_str().unwrap().to_string();
    assert_eq!(frontend["ok"]["relayed"], false);

    // The test process is not a configured relay: refused before the proof
    // is even looked up.
    let attestor = RegistryAttestor::new(&lab.socket, Duration::from_secs(5), 600_000);
    let foreign = attestor.attest(
        &PresentedMeta::sealed(SealedProof::from_wire(proof.clone())),
        now(),
    );
    assert_eq!(foreign.unwrap_err().class(), "not_evidence");

    // A fresh proof redeems once in the relay with exactly the registry's
    // facts (child agent-z, not acting as the address).
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        tool_hook("PreToolUse", "sess-11", "tu-s2", Some("agent-z")),
    );
    let proof = harness.mcp_sealed(&lab.socket, claude_meta("tu-s2"))["proof"]
        .as_str()
        .unwrap()
        .to_string();
    let relayed = relay_redeem(&lab.socket, &proof);
    assert_eq!(relayed["ok"]["native_id"], "agent-z", "{relayed}");
    assert_eq!(relayed["ok"]["role"], "child");
    assert_eq!(relayed["ok"]["relayed"], true);
    assert_eq!(relayed["ok"]["may_act_as_address"], false);
    assert_eq!(
        relay_redeem(&lab.socket, &proof)["err"],
        "missing",
        "single use"
    );
    assert_eq!(relay_redeem(&lab.socket, "00")["err"], "missing");

    // Renewal between sealing and redemption makes the proof stale.
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        tool_hook("PreToolUse", "sess-11", "tu-s3", None),
    );
    let proof = harness.mcp_sealed(&lab.socket, claude_meta("tu-s3"))["proof"]
        .as_str()
        .unwrap()
        .to_string();
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "sess-11"),
    );
    assert_eq!(relay_redeem(&lab.socket, &proof)["err"], "stale");
    harness.stop();
}

/// One total budget bounds the Codex helper: a notification flood never
/// extends it and a helper that stops reading cannot block the write past
/// it; both possibly-written hand-offs end unknown, never accepted.
#[test]
#[cfg(target_os = "macos")]
fn codex_helper_total_budget_survives_floods_and_stalled_writes() {
    let lab = Lab::new("cb");
    let address = lab.codex_address("thread-b");
    let mut harness = Harnessed::start(Harness::CODEX, &lab.codex_store);
    harness.hook(
        &lab.socket,
        Harness::CODEX,
        hook("SessionStart", "thread-b"),
    );
    harness.hook(&lab.socket, Harness::CODEX, hook("Stop", "thread-b"));
    let mut carrier = CodexQueueCarrier::new(
        Arc::clone(&lab.registry),
        "/usr/bin/sandbox-exec".into(),
        Duration::from_secs(2),
    );
    let timing = DispatchTiming::default();
    // The JSON-encoded text exceeds a pipe buffer, so a non-reading helper blocks
    // the write.
    let big = "\\".repeat(40_000);
    for (event, behavior) in [("evt-flood", "flood"), ("evt-stall", "stall")] {
        codex_setup(&lab, behavior, 9);
        lab.publish(event, &address, Mode::Message, &big);
        let started = std::time::Instant::now();
        let report = dispatch_message(&lab.storage, &mut carrier, &address, &now, &timing).unwrap();
        let took = started.elapsed();
        assert!(
            matches!(
                report,
                DispatchReport::Sent {
                    state: AttemptState::OutcomeUnknown,
                    ..
                }
            ),
            "{behavior}: {report:?}"
        );
        assert!(took < Duration::from_secs(5), "{behavior} took {took:?}");
    }
    harness.stop();
}

/// A real `bridge-native-daemon` killed with SIGKILL leaves its core and
/// channel sockets behind; a restart with the same configuration reclaims both
/// stale sockets and serves the channel from the new process. While that
/// daemon lives, a rival daemon with its own core socket but the same channel
/// refuses at the channel lock and leaves the live endpoints served.
#[test]
fn native_daemon_restarts_after_a_crash_left_stale_sockets() {
    let dir = TempDir::new("cr");
    let channel_dir = dir.0.join("ch");
    bridge_adapters::server::private_directory(&channel_dir).unwrap();
    let channel = channel_dir.join("c.sock");
    let core = dir.0.join("core.sock");
    let config = format!(
        "database = \"{db}\"\nsocket = \"{core}\"\n[limits]\nmax_admitted_events = 10\n[adapters]\nchannel = \"{channel}\"\nhost_id = \"{HOST}\"\n[[adapters.harnesses]]\nharness = \"ClaudeCode\"\nnamespace = \"claude-lab\"\ninject = true\nmessage = true\nexecutable_markers = [\"bridge-fixture\"]\n",
        db = dir.0.join("b.db").display(),
        core = core.display(),
        channel = channel.display(),
    );
    let config_path = dir.0.join("bridge.toml");
    std::fs::write(&config_path, config).unwrap();
    // A rival daemon with its own core socket and database but the same channel.
    let rival_path = dir.0.join("rival.toml");
    std::fs::write(
        &rival_path,
        std::fs::read_to_string(&config_path)
            .unwrap()
            .replace("core.sock", "rival.sock")
            .replace("b.db", "r.db"),
    )
    .unwrap();
    let spawn = |config: &std::path::Path| spawn_native_daemon(config, std::process::Stdio::null());
    let served_by = |socket: &std::path::Path, pid: u32| {
        std::os::unix::net::UnixStream::connect(socket)
            .ok()
            .and_then(|stream| bridge_adapters::os::peer_identity(&stream).ok())
            .is_some_and(|peer| peer.pid == pid)
    };
    let mut first = spawn(&config_path);
    assert!(eventually(10_000, || served_by(&channel, first.id())
        && served_by(&core, first.id())));
    first.kill().unwrap();
    first.wait().unwrap();
    assert!(
        channel.exists() && core.exists(),
        "a crash leaves both sockets"
    );
    let mut second = spawn(&config_path);
    assert!(
        eventually(10_000, || served_by(&channel, second.id())
            && served_by(&core, second.id())),
        "the restarted daemon serves its channel: {:?}",
        second.try_wait()
    );
    let mut rival = spawn(&rival_path);
    let status = rival.wait().unwrap();
    assert!(!status.success(), "a rival never takes a live channel");
    assert!(served_by(&channel, second.id()) && served_by(&core, second.id()));
    assert!(second.try_wait().unwrap().is_none());
    second.kill().unwrap();
    second.wait().unwrap();
}

/// The real `bridge-native-daemon` composition: the probe MCP server
/// launched by the harness attests its root caller from `_meta`, publishes
/// through the core socket, and the root's own `PostToolUse` hook receives
/// the marker as context; the publisher's status shows the hand-off.
#[test]
fn daemon_composition_hands_probe_context_to_the_root_hook() {
    let dir = TempDir::new("dc");
    let store = dir.0.join("s");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&store)
        .unwrap();
    let channel_dir = dir.0.join("ch");
    bridge_adapters::server::private_directory(&channel_dir).unwrap();
    let channel = channel_dir.join("c.sock");
    let core = dir.0.join("core.sock");
    let evidence = dir.0.join("probe.jsonl");
    let token = "probe-token-0123456789abcdef";
    let token_file = dir.0.join("publisher.token");
    std::fs::write(&token_file, token).unwrap();
    std::fs::set_permissions(
        &token_file,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();
    let address =
        bridge_core::NativeAddress::new(HOST, Harness::CLAUDE_CODE, "claude-lab", "sess-d")
            .unwrap();
    let config = format!(
        r#"database = "{db}"
socket = "{core}"
[limits]
max_admitted_events = 100
[[grant]]
token = "{token}"
publisher = "probe-pub"
recipients = ["{recipient}"]
kinds = ["bridge.probe"]
modes = ["inject", "message"]
policies = ["keep_all"]
[adapters]
channel = "{channel}"
host_id = "{HOST}"
[[adapters.harnesses]]
harness = "ClaudeCode"
namespace = "claude-lab"
inject = true
message = true
executable_markers = ["bridge-fixture"]
"#,
        db = dir.0.join("b.db").display(),
        core = core.display(),
        recipient = address.to_canonical_string(),
        channel = channel.display(),
    );
    let config_path = dir.0.join("bridge.toml");
    std::fs::write(&config_path, config).unwrap();
    let mut daemon = spawn_native_daemon(&config_path, std::process::Stdio::null());
    assert!(eventually(5_000, || channel.exists() && core.exists()));

    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &store);
    harness.hook(
        &channel,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "sess-d"),
    );
    harness.hook(
        &channel,
        Harness::CLAUDE_CODE,
        hook("UserPromptSubmit", "sess-d"),
    );
    harness.hook(
        &channel,
        Harness::CLAUDE_CODE,
        tool_hook("PreToolUse", "sess-d", "tu-d1", None),
    );
    let reply = harness.cmd(json!({
        "cmd": "mcp_server",
        "args": [channel, core, token_file, evidence],
        "requests": [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
                "name": "bridge_probe", "arguments": {"claim": "I am root"},
                "_meta": {"claudecode/toolUseId": "tu-d1"}}}
        ]
    }));
    let text = reply["responses"][2]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(text.contains("root"), "{reply}");
    assert!(
        !text.contains("BRIDGE_CTX_"),
        "the marker never travels in the tool result"
    );
    let record: serde_json::Value = serde_json::from_str(
        std::fs::read_to_string(&evidence)
            .unwrap()
            .lines()
            .last()
            .unwrap(),
    )
    .unwrap();
    let marker = record["marker"].as_str().unwrap().to_string();
    assert!(record["publish"].get("Published").is_some(), "{record}");

    let post = harness.hook(
        &channel,
        Harness::CLAUDE_CODE,
        tool_hook("PostToolUse", "sess-d", "tu-d1", None),
    );
    assert!(post["stdout"].as_str().unwrap().contains(&marker), "{post}");
    // Tool annotations: only bridge_me claims to be read-only.
    let tools = reply["responses"][1]["result"]["tools"]
        .as_array()
        .unwrap()
        .clone();
    let read_only = |name: &str| {
        tools.iter().find(|tool| tool["name"] == name).unwrap()["annotations"]["readOnlyHint"]
            .clone()
    };
    assert_eq!(read_only("bridge_me"), json!(true));
    assert_eq!(read_only("bridge_probe"), json!(false));
    assert_eq!(read_only("bridge_unlisted"), json!(false));
    // bridge_me attests the root without publishing; bridge_unlisted only
    // records that it ran (what a host refusal must prevent).
    harness.hook(
        &channel,
        Harness::CLAUDE_CODE,
        tool_hook("PreToolUse", "sess-d", "tu-d2", None),
    );
    let second = harness.cmd(json!({
        "cmd": "mcp_server",
        "args": [channel, core, token_file, evidence],
        "requests": [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "bridge_me", "arguments": {}, "_meta": {"claudecode/toolUseId": "tu-d2"}}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "bridge_unlisted", "arguments": {}}}
        ]
    }));
    assert!(
        second["responses"][1]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("root"),
        "{second}"
    );
    let records: Vec<serde_json::Value> = std::fs::read_to_string(&evidence)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let me = records.iter().find(|r| r["tool"] == "bridge_me").unwrap();
    assert_eq!(me["caller"]["role"], "root");
    assert!(
        me.get("marker").is_none() && me.get("publish").is_none(),
        "{me}"
    );
    assert!(
        records
            .iter()
            .any(|r| r["tool"] == "bridge_unlisted" && r["unlisted_called"] == true)
    );
    // A probe's tool subset: only the named tools are listed, and a call to
    // any other one is refused without running or recording anything.
    let before = std::fs::read_to_string(&evidence).unwrap().lines().count();
    let subset = harness.cmd(json!({
        "cmd": "mcp_server",
        "args": [channel, core, token_file, evidence, "bridge_probe"],
        "requests": [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "bridge_unlisted", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "bridge_me", "arguments": {}}}
        ]
    }));
    let listed: Vec<&str> = subset["responses"][1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(listed, ["bridge_probe"], "{subset}");
    assert!(subset["responses"][2]["error"].is_object(), "{subset}");
    assert!(subset["responses"][3]["error"].is_object(), "{subset}");
    assert_eq!(
        std::fs::read_to_string(&evidence).unwrap().lines().count(),
        before,
        "a tool outside the subset never runs"
    );
    let event = record["event_id"].as_str().unwrap();
    let status = std::process::Command::new(fixture_exe())
        .args([
            "status",
            core.to_str().unwrap(),
            token_file.to_str().unwrap(),
            event,
        ])
        .output()
        .unwrap();
    let status = String::from_utf8_lossy(&status.stdout).to_string();
    assert!(status.contains("Status"), "{status}");
    // A token file readable by group or others is refused before any request.
    std::fs::set_permissions(
        &token_file,
        std::os::unix::fs::PermissionsExt::from_mode(0o644),
    )
    .unwrap();
    let refused = std::process::Command::new(fixture_exe())
        .args([
            "status",
            core.to_str().unwrap(),
            token_file.to_str().unwrap(),
            event,
        ])
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(5));
    assert!(refused.stdout.is_empty());
    harness.stop();
    std::process::Command::new("kill")
        .args(["-TERM", &daemon.id().to_string()])
        .status()
        .unwrap();
    assert!(daemon.wait().unwrap().success());
}

/// Lifecycle of a recipient as the message carrier would see it.
fn recipient_lifecycle(lab: &Lab, session: &str) -> bridge_core::dispatch::Lifecycle {
    let registry = lab.registry.lock().unwrap();
    let (attestation, _) = registry
        .attest_recipient(&lab.claude_address(session))
        .expect("bound recipient");
    attestation.lifecycle()
}

/// A binding first seen through an event that is not a positive root idle/active observation (child events, unrelated notifications, compaction restarts) stays unknown, fresh or renewed; positive root events still transition.
#[test]
fn first_event_without_positive_root_evidence_is_never_inactive() {
    use bridge_core::dispatch::Lifecycle::{Active, AwaitingInput, Inactive, Unknown};
    let lab = Lab::new("lf");
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    let claude = Harness::CLAUDE_CODE;
    let child = |event: &str, session: &str| {
        let mut payload = hook(event, session);
        payload["agent_id"] = json!("agent-a");
        payload
    };
    let note = |session: &str, kind: &str| {
        let mut payload = hook("Notification", session);
        payload["notification_type"] = json!(kind);
        payload
    };

    // Fresh bindings created by events that say nothing about the root.
    for (session, payload) in [
        ("s-sub", child("SubagentStop", "s-sub")),
        ("s-cstop", child("Stop", "s-cstop")),
        ("s-cend", child("SessionEnd", "s-cend")),
        ("s-note", note("s-note", "auth_success")),
        ("s-cidle", {
            let mut payload = note("s-cidle", "idle_prompt");
            payload["agent_id"] = json!("agent-a");
            payload
        }),
        ("s-compact", {
            let mut payload = hook("SessionStart", "s-compact");
            payload["source"] = json!("compact");
            payload
        }),
    ] {
        harness.hook(&lab.socket, claude, payload);
        assert_eq!(recipient_lifecycle(&lab, session), Unknown, "{session}");
    }

    // Positive root observations still move the state, and unrelated
    // events afterwards keep the last positive state.
    harness.hook(&lab.socket, claude, hook("SessionStart", "s-pos"));
    assert_eq!(recipient_lifecycle(&lab, "s-pos"), Inactive);
    harness.hook(&lab.socket, claude, hook("UserPromptSubmit", "s-pos"));
    assert_eq!(recipient_lifecycle(&lab, "s-pos"), Active);
    harness.hook(&lab.socket, claude, child("SubagentStop", "s-pos"));
    harness.hook(&lab.socket, claude, note("s-pos", "auth_success"));
    assert_eq!(recipient_lifecycle(&lab, "s-pos"), Active);
    harness.hook(&lab.socket, claude, hook("PermissionRequest", "s-pos"));
    assert_eq!(recipient_lifecycle(&lab, "s-pos"), AwaitingInput);
    harness.hook(&lab.socket, claude, hook("Stop", "s-pos"));
    assert_eq!(recipient_lifecycle(&lab, "s-pos"), Inactive);
    harness.hook(&lab.socket, claude, child("Stop", "s-pos"));
    assert_eq!(recipient_lifecycle(&lab, "s-pos"), Inactive);
    harness.hook(&lab.socket, claude, hook("UserPromptSubmit", "s-pos"));
    harness.hook(&lab.socket, claude, note("s-pos", "idle_prompt"));
    assert_eq!(recipient_lifecycle(&lab, "s-pos"), Inactive);

    // A renewed binding (root session ended, then a first unrelated event)
    // restarts as unknown rather than inheriting or defaulting to idle.
    harness.hook(&lab.socket, claude, hook("SessionEnd", "s-pos"));
    harness.hook(&lab.socket, claude, child("SubagentStop", "s-pos"));
    assert_eq!(recipient_lifecycle(&lab, "s-pos"), Unknown);
    harness.stop();
}

/// Dispatches one message to `session` after `prepare` shaped the store's `sessions` directory, returning the report and the frames the fixture inbox received.
fn dispatch_with_store(
    tag: &str,
    session: &str,
    prepare: impl FnOnce(&std::path::Path, u32),
) -> (DispatchReport, usize) {
    let lab = Lab::new(tag);
    let address = lab.claude_address(session);
    let custody = Arc::clone(&lab.storage) as Arc<dyn Custody>;
    let mut carrier =
        ClaudeLaterCarrier::new(Arc::clone(&lab.registry), custody, ClaudeTiming::default())
            .unwrap();
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    harness.cmd(json!({"cmd": "inbox", "session_id": session, "behavior": "delivered"}));
    prepare(&lab.claude_store.join("sessions"), harness.child.id());
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", session),
    );
    harness.hook(&lab.socket, Harness::CLAUDE_CODE, hook("Stop", session));
    lab.publish("evt-tok", &address, Mode::Message, "token payload");
    let report = dispatch_message(
        &lab.storage,
        &mut carrier,
        &address,
        &now,
        &DispatchTiming::default(),
    )
    .unwrap();
    let frames = harness.cmd(json!({"cmd": "frames"}))["frames"]
        .as_array()
        .unwrap()
        .len();
    harness.stop();
    (report, frames)
}

/// The recipient's own `<pid>.*.key` peer token is found when more than the scan bound of other session-registry entries sort before it.
#[test]
fn peer_token_is_not_starved_by_a_wide_store() {
    let (report, frames) = dispatch_with_store("wt", "sess-wt", |sessions, _| {
        for index in 0..1_200 {
            std::fs::write(
                sessions.join(format!("0{index:05}.other.key")),
                json!({"peerToken": "foreign-token"}).to_string(),
            )
            .unwrap();
        }
    });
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
    assert_eq!(frames, 1);
}

/// Another process's token and an unsafe (symlinked) token of the right process are never used: nothing is sent.
#[test]
fn foreign_and_symlinked_peer_tokens_are_refused() {
    let (report, frames) = dispatch_with_store("ft", "sess-ft", |sessions, pid| {
        let own = sessions.join(format!("{pid}.fixture.key"));
        let valid = std::fs::read_to_string(&own).unwrap();
        std::fs::remove_file(&own).unwrap();
        // Right content under another process's name, and a symlink under
        // the right name.
        std::fs::write(sessions.join(format!("{}.fixture.key", pid + 1)), &valid).unwrap();
        let target = sessions.join("target.txt");
        std::fs::write(&target, valid).unwrap();
        std::os::unix::fs::symlink(&target, sessions.join(format!("{pid}.link.key"))).unwrap();
    });
    assert!(
        matches!(
            report,
            DispatchReport::Sent {
                state: AttemptState::KnownUnsent,
                ..
            }
        ),
        "{report:?}"
    );
    assert_eq!(frames, 0);
}

/// Dispatches one message to a fixture inbox that answers with the receipt sequence `behavior`, returning the report, the stored attempt state and the number of frames the inbox received.
fn dispatch_with_receipts(
    tag: &str,
    behavior: &str,
) -> (DispatchReport, Option<AttemptState>, usize) {
    let lab = Lab::new(tag);
    let session = format!("sess-{tag}");
    let address = lab.claude_address(&session);
    let custody = Arc::clone(&lab.storage) as Arc<dyn Custody>;
    let timing = ClaudeTiming {
        receipt_wait: Duration::from_millis(3_000),
        ..ClaudeTiming::default()
    };
    let mut carrier = ClaudeLaterCarrier::new(Arc::clone(&lab.registry), custody, timing).unwrap();
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    harness.cmd(json!({"cmd": "inbox", "session_id": session, "behavior": behavior}));
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", &session),
    );
    harness.hook(&lab.socket, Harness::CLAUDE_CODE, hook("Stop", &session));
    lab.publish("evt-rc", &address, Mode::Message, "receipt payload");
    let report = dispatch_message(
        &lab.storage,
        &mut carrier,
        &address,
        &now,
        &DispatchTiming::default(),
    )
    .unwrap();
    // Let any receipt that raced the first one reach the hub.
    std::thread::sleep(Duration::from_millis(500));
    let state = lab.attempt("evt-rc").map(|attempt| attempt.state);
    let frames = harness.cmd(json!({"cmd": "frames"}))["frames"]
        .as_array()
        .unwrap()
        .len();
    harness.stop();
    (report, state, frames)
}

/// A `held` receipt followed at once by its terminal receipt, both inside the first-receipt window, settles on the terminal evidence instead of leaving the attempt held, and nothing is resent.
#[test]
fn held_then_terminal_receipts_in_the_first_window_settle_once() {
    let (report, state, frames) = dispatch_with_receipts("hd", "held,delivered");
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
    assert_eq!(state, Some(AttemptState::NativeAccepted));
    assert_eq!(frames, 1);

    let (report, state, frames) = dispatch_with_receipts("hr", "held,dropped");
    let refused = dispatch_with_receipts("hf", "held,refused");
    assert!(
        matches!(
            refused.0,
            DispatchReport::Sent {
                state: AttemptState::OutcomeUnknown,
                ..
            }
        ),
        "{:?}",
        refused.0
    );
    assert_eq!(
        (refused.1, refused.2),
        (Some(AttemptState::OutcomeUnknown), 1)
    );
    assert!(
        matches!(
            report,
            DispatchReport::Sent {
                state: AttemptState::OutcomeUnknown,
                ..
            }
        ),
        "{report:?}"
    );
    assert_eq!(state, Some(AttemptState::OutcomeUnknown));
    assert_eq!(frames, 1);
}

/// Both hold paths (first-window `held` and a late `held` after silence) use the configured recheck horizon, not a fixed ten minutes.
#[test]
fn held_recheck_horizon_honors_the_configured_timing_on_both_paths() {
    let horizon = 3_600_000;
    let lab = Lab::new("hz");
    let address = lab.claude_address("sess-hz");
    let custody = Arc::clone(&lab.storage) as Arc<dyn Custody>;
    let timing = ClaudeTiming {
        receipt_wait: Duration::from_millis(800),
        held_recheck_ms: horizon,
        ..ClaudeTiming::default()
    };
    let mut carrier = ClaudeLaterCarrier::new(Arc::clone(&lab.registry), custody, timing).unwrap();
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    harness.cmd(json!({"cmd": "inbox", "session_id": "sess-hz", "behavior": "held"}));
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "sess-hz"),
    );
    harness.hook(&lab.socket, Harness::CLAUDE_CODE, hook("Stop", "sess-hz"));
    let near_horizon = |event: &str| {
        let recheck = lab.attempt(event).unwrap().recheck_ms.unwrap();
        recheck.abs_diff(now() + horizon) < 60_000
    };

    // First-window hold.
    lab.publish("evt-first", &address, Mode::Message, "first");
    dispatch_message(
        &lab.storage,
        &mut carrier,
        &address,
        &now,
        &DispatchTiming::default(),
    )
    .unwrap();
    assert_eq!(
        lab.attempt("evt-first").unwrap().state,
        AttemptState::NativeHeld
    );
    assert!(near_horizon("evt-first"));

    // Late hold: silence first, then the recipient reports `held`.
    let first_frames = harness.cmd(json!({"cmd": "frames"}))["frames"]
        .as_array()
        .unwrap()
        .len();
    let first_msg = harness.cmd(json!({"cmd": "frames"}))["frames"][0]["msg_id"]
        .as_str()
        .unwrap()
        .to_string();
    harness.cmd(json!({"cmd": "receipt", "msg_id": first_msg, "status": "delivered"}));
    assert!(eventually(3_000, || lab
        .attempt("evt-first")
        .unwrap()
        .state
        == AttemptState::NativeAccepted));
    harness.cmd(json!({"cmd": "inbox", "session_id": "sess-hz", "behavior": "none"}));
    lab.publish("evt-late", &address, Mode::Message, "late");
    dispatch_message(
        &lab.storage,
        &mut carrier,
        &address,
        &now,
        &DispatchTiming::default(),
    )
    .unwrap();
    assert_eq!(
        lab.attempt("evt-late").unwrap().state,
        AttemptState::WrittenNoReceipt
    );
    let late_msg = harness.cmd(json!({"cmd": "frames"}))["frames"][first_frames]["msg_id"]
        .as_str()
        .unwrap()
        .to_string();
    harness.cmd(json!({"cmd": "receipt", "msg_id": late_msg, "status": "held"}));
    assert!(eventually(3_000, || lab.attempt("evt-late").unwrap().state
        == AttemptState::NativeHeld));
    assert!(near_horizon("evt-late"));
    harness.stop();
}

/// Lifecycle and endpoint epoch of the binding at `address`.
fn binding_state(
    lab: &Lab,
    address: &bridge_core::NativeAddress,
) -> (bridge_core::dispatch::Lifecycle, u64) {
    let registry = lab.registry.lock().unwrap();
    let (attestation, _) = registry.attest_recipient(address).expect("bound recipient");
    (attestation.lifecycle(), attestation.endpoint_epoch())
}

/// Only the owner's own non-compact `SessionStart` establishes idleness and renews the binding: a Claude child's `SessionStart`, and a root `compact` restart, keep the owner's lifecycle, epoch and call records; startup, resume and clear renew with a larger epoch; a Codex child owns its separate address.
#[test]
fn only_an_own_non_compact_session_start_renews_or_idles_the_owner() {
    use bridge_core::dispatch::Lifecycle::{Active, AwaitingInput, Inactive, Unknown};
    let lab = Lab::new("ss");
    let claude = Harness::CLAUDE_CODE;
    let mut harness = Harnessed::start(claude, &lab.claude_store);
    let start = |session: &str, agent: Option<&str>, source: Option<&str>| {
        let mut payload = hook("SessionStart", session);
        if let Some(agent) = agent {
            payload["agent_id"] = json!(agent);
        }
        if let Some(source) = source {
            payload["source"] = json!(source);
        }
        payload
    };

    // A child's SessionStart that creates the binding says nothing about
    // the owner.
    let fresh = lab.claude_address("s-fresh");
    harness.hook(&lab.socket, claude, start("s-fresh", Some("agent-a"), None));
    assert_eq!(binding_state(&lab, &fresh).0, Unknown);

    // An active owner: a child SessionStart and a compact restart keep the
    // lifecycle, the epoch and the unconsumed call record.
    let owner = lab.claude_address("s-own");
    harness.hook(&lab.socket, claude, start("s-own", None, Some("startup")));
    assert_eq!(binding_state(&lab, &owner).0, Inactive);
    harness.hook(&lab.socket, claude, hook("UserPromptSubmit", "s-own"));
    let (lifecycle, epoch) = binding_state(&lab, &owner);
    assert_eq!(lifecycle, Active);
    for (step, wait) in [("child", Active), ("compact", Active)] {
        harness.hook(
            &lab.socket,
            claude,
            tool_hook("PreToolUse", "s-own", &format!("tu-{step}"), None),
        );
        let payload = match step {
            "child" => start("s-own", Some("agent-a"), None),
            _ => start("s-own", None, Some("compact")),
        };
        harness.hook(&lab.socket, claude, payload);
        assert_eq!(binding_state(&lab, &owner), (wait, epoch), "{step}");
        let caller = harness.mcp(&lab.socket, claude_meta(&format!("tu-{step}")));
        assert_eq!(caller["ok"]["role"], "root", "{step}: {caller}");
        assert_eq!(caller["ok"]["may_act_as_address"], true);
    }
    // The same while the owner awaits input.
    harness.hook(&lab.socket, claude, hook("PermissionRequest", "s-own"));
    for payload in [
        start("s-own", Some("agent-a"), None),
        start("s-own", None, Some("compact")),
    ] {
        harness.hook(&lab.socket, claude, payload);
        assert_eq!(binding_state(&lab, &owner), (AwaitingInput, epoch));
    }

    // Real owner startup, resume and clear renew with a larger epoch and
    // are idle.
    let mut previous = epoch;
    for source in ["startup", "resume", "clear"] {
        harness.hook(&lab.socket, claude, hook("UserPromptSubmit", "s-own"));
        harness.hook(&lab.socket, claude, start("s-own", None, Some(source)));
        let (lifecycle, epoch) = binding_state(&lab, &owner);
        assert_eq!(lifecycle, Inactive, "{source}");
        assert!(epoch > previous, "{source} must renew the epoch");
        previous = epoch;
    }
    harness.stop();

    // A Codex child is its own owner at its own address; the root's state
    // is unaffected.
    let mut codex = Harnessed::start(Harness::CODEX, &lab.codex_store);
    let root = lab.codex_address("thread-r");
    let child = lab.codex_address("thread-c");
    codex.hook(
        &lab.socket,
        Harness::CODEX,
        hook("SessionStart", "thread-r"),
    );
    codex.hook(
        &lab.socket,
        Harness::CODEX,
        hook("UserPromptSubmit", "thread-r"),
    );
    let root_before = binding_state(&lab, &root);
    assert_eq!(root_before.0, Active);
    let mut child_start = hook("SessionStart", "thread-r");
    child_start["agent_id"] = json!("thread-c");
    codex.hook(&lab.socket, Harness::CODEX, child_start);
    assert_eq!(binding_state(&lab, &child).0, Inactive);
    assert_eq!(binding_state(&lab, &root), root_before);
    codex.stop();
}

/// Receipts of one window: a native negative (alone or repeated) and contradictory receipts (a refusal next to a delivery or a hold) are an unknown outcome, never known-unsent; single or repeated delivery and plain holds keep their exact classification; nothing is resent.
#[test]
fn contradictory_receipts_in_one_window_are_unknown_not_known_unsent() {
    use AttemptState::{NativeAccepted, NativeHeld, OutcomeUnknown};
    let table = [
        ("refused", OutcomeUnknown),
        ("delivered", NativeAccepted),
        ("refused,refused", OutcomeUnknown),
        ("delivered,delivered", NativeAccepted),
        ("held,held", NativeHeld),
        ("refused,delivered", OutcomeUnknown),
        ("delivered,refused", OutcomeUnknown),
        ("refused,held", OutcomeUnknown),
        ("delivered,held", OutcomeUnknown),
    ];
    for (index, (behavior, expected)) in table.into_iter().enumerate() {
        let (report, state, frames) = dispatch_with_receipts(&format!("cr{index}"), behavior);
        assert!(
            matches!(report, DispatchReport::Sent { state: reported, .. } if reported == expected),
            "{behavior}: {report:?}"
        );
        assert_eq!(state, Some(expected), "{behavior}");
        assert_eq!(frames, 1, "{behavior}: a hand-off is never repeated");
    }
}

/// A native negative status after the write is not proof that nothing was handed off: the attempt is an unknown outcome, so a delivery that arrives later on another connection (after the callback closed) cannot be turned into an automatic second hand-off.
#[test]
fn native_refusal_after_the_write_is_unknown_and_never_repeats() {
    let lab = Lab::new("nr");
    let address = lab.claude_address("sess-nr");
    let custody = Arc::clone(&lab.storage) as Arc<dyn Custody>;
    let mut carrier =
        ClaudeLaterCarrier::new(Arc::clone(&lab.registry), custody, ClaudeTiming::default())
            .unwrap();
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    harness.cmd(json!({"cmd": "inbox", "session_id": "sess-nr", "behavior": "refused"}));
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "sess-nr"),
    );
    harness.hook(&lab.socket, Harness::CLAUDE_CODE, hook("Stop", "sess-nr"));
    lab.publish("evt-nr", &address, Mode::Message, "refused payload");
    let timing = DispatchTiming::default();
    let report = dispatch_message(&lab.storage, &mut carrier, &address, &now, &timing).unwrap();
    assert!(
        matches!(
            report,
            DispatchReport::Sent {
                state: AttemptState::OutcomeUnknown,
                ..
            }
        ),
        "{report:?}"
    );
    // The delivery the refusal did not exclude arrives later on another
    // connection; the attempt stays unknown and nothing is sent again.
    let frames = harness.cmd(json!({"cmd": "frames"}));
    let msg_id = frames["frames"][0]["msg_id"].as_str().unwrap().to_string();
    harness.cmd(json!({"cmd": "receipt", "msg_id": msg_id, "status": "delivered"}));
    std::thread::sleep(Duration::from_millis(500));
    for _ in 0..3 {
        let again = dispatch_message(&lab.storage, &mut carrier, &address, &now, &timing).unwrap();
        assert!(!matches!(again, DispatchReport::Sent { .. }), "{again:?}");
    }
    assert_eq!(
        lab.attempt("evt-nr").unwrap().state,
        AttemptState::OutcomeUnknown
    );
    assert_eq!(
        harness.cmd(json!({"cmd": "frames"}))["frames"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "no automatic repeat of a possible hand-off"
    );
    harness.stop();
}

/// The production signed-parent layout authenticates its inherited descriptor,
/// reaches one fixed host call, and returns its exact receipt without child auth inheritance.
#[test]
fn signed_parent_private_channel_delivers_one_message() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixListener;
    use std::process::{Command, Stdio};
    let Some(node) = std::env::var_os("BRIDGE_TEST_NODE") else {
        eprintln!("signed parent check skipped: BRIDGE_TEST_NODE missing");
        return;
    };
    let dir = TempDir::new("sp");
    let channel = dir.0.join("c.sock");
    let listener = UnixListener::bind(&channel).unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stopping = Arc::clone(&stop);
    let daemon = std::thread::spawn(move || {
        let mut peers = Vec::new();
        while !stopping.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => peers.push(stream),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Err(error) => panic!("{error}"),
            }
        }
        peers
    });
    let pipe = dir.0.join("h.sock");
    let host = UnixListener::bind(&pipe).unwrap();
    let native = std::thread::spawn(move || {
        let (mut stream, _) = host.accept().unwrap();
        for id in [1, 2] {
            let mut head = [0; 4];
            stream.read_exact(&mut head).unwrap();
            let n = u32::from_le_bytes(head) as usize;
            assert!(n < 131072);
            let mut body = vec![0; n];
            stream.read_exact(&mut body).unwrap();
            let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(request["id"], id);
            if id == 2 {
                assert_eq!(
                    request["params"]["arguments"],
                    json!({"threadId":"owned-thread","prompt":"marker"})
                );
            }
            let result = if id == 1 {
                json!({"tools":[{"name":"send_message_to_thread","namespace":"codex_app"}]})
            } else {
                json!({"success":true})
            };
            let bytes =
                serde_json::to_vec(&json!({"jsonrpc":"2.0","id":id,"result":result})).unwrap();
            stream
                .write_all(&(bytes.len() as u32).to_le_bytes())
                .unwrap();
            stream.write_all(&bytes).unwrap();
        }
    });
    let mut child = Command::new(node)
        .arg("-e")
        .arg(include_str!("../assets/desktop-client.cjs"))
        .arg("--")
        .arg(fixture_exe())
        .arg("desktop-child")
        .arg(&channel)
        .env("CODEX_APP_TOOLS_PIPE_PATH", &pipe)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    assert_eq!(ready.trim(), "ready");
    let me = bridge_adapters::os::process_facts(std::process::id()).unwrap();
    let path = bridge_adapters::desktop::frontend_for(&dir.0, (me.pid, me.start_time)).unwrap();
    // Simulate a daemon upgrade while its signed primary MCP process stays open.
    let pid = path
        .file_stem()
        .unwrap()
        .to_str()
        .unwrap()
        .rsplit('-')
        .next()
        .unwrap();
    let older = dir.0.join(format!("ui2-previous-{pid}.sock"));
    std::fs::rename(&path, &older).unwrap();
    let path = bridge_adapters::desktop::frontend_for(&dir.0, (me.pid, me.start_time)).unwrap();
    assert_eq!(path, older);
    let result = bridge_adapters::desktop::via_frontend(
        &path,
        (me.pid, me.start_time),
        "owned-thread",
        "bridge-call",
        "marker",
    );
    drop(child.stdin.take());
    let status = child.wait().unwrap();
    assert!(status.success());
    assert!(
        matches!(
            result,
            bridge_core::dispatch::Outcome::NativeAccepted { .. }
        ),
        "{result:?}"
    );
    native.join().unwrap();
    stop.store(true, Ordering::Relaxed);
    drop(daemon.join().unwrap());
}

/// The whole production Desktop chain (daemon hand-off, Rust relay child, its
/// private descriptor to the signed Node parent, the native host pipe) carries
/// every manifest core can frame: a 16 KiB body of `&` (rendered to 80 KiB),
/// and a full-bound manifest of backslashes with worst-case escaped ids, whose
/// private JSON frame doubles. Each reaches the host byte-exact as one call. A
/// manifest one byte over core's bound is refused before any byte is written,
/// and the same frontend still delivers afterwards (its child was not killed).
#[test]
fn signed_parent_carries_every_core_framed_manifest() {
    use bridge_core::framing::MAX_FRAMED_BYTES;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixListener;
    use std::process::{Command, Stdio};
    let Some(node) = std::env::var_os("BRIDGE_TEST_NODE") else {
        eprintln!("signed parent bound check skipped: BRIDGE_TEST_NODE missing");
        return;
    };
    let dir = TempDir::new("sb");
    let channel = dir.0.join("c.sock");
    let listener = UnixListener::bind(&channel).unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stopping = Arc::clone(&stop);
    let daemon = std::thread::spawn(move || {
        let mut peers = Vec::new();
        while !stopping.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => peers.push(stream),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Err(error) => panic!("{error}"),
            }
        }
        peers
    });
    let pipe = dir.0.join("h.sock");
    let host = UnixListener::bind(&pipe).unwrap();
    let prompts = Arc::new(Mutex::new(Vec::<(String, String, String)>::new()));
    let seen = Arc::clone(&prompts);
    // One native connection per delivery; every accepted one completes the
    // fixed inventory and message call and records the exact host arguments.
    let native = std::thread::spawn(move || {
        for _ in 0..3 {
            let (mut stream, _) = host.accept().unwrap();
            for id in [1, 2] {
                let mut head = [0; 4];
                stream.read_exact(&mut head).unwrap();
                let mut body = vec![0; u32::from_le_bytes(head) as usize];
                stream.read_exact(&mut body).unwrap();
                let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(request["id"], id);
                let result = if id == 1 {
                    json!({"tools":[{"name":"send_message_to_thread","namespace":"codex_app"}]})
                } else {
                    let params = &request["params"];
                    seen.lock().unwrap().push((
                        params["threadId"].as_str().unwrap().to_string(),
                        params["callId"].as_str().unwrap().to_string(),
                        params["arguments"]["prompt"].as_str().unwrap().to_string(),
                    ));
                    json!({"success":true})
                };
                let bytes =
                    serde_json::to_vec(&json!({"jsonrpc":"2.0","id":id,"result":result})).unwrap();
                stream
                    .write_all(&(bytes.len() as u32).to_le_bytes())
                    .unwrap();
                stream.write_all(&bytes).unwrap();
            }
        }
    });
    let mut child = Command::new(node)
        .arg("-e")
        .arg(include_str!("../assets/desktop-client.cjs"))
        .arg("--")
        .arg(fixture_exe())
        .arg("desktop-child")
        .arg(&channel)
        .env("CODEX_APP_TOOLS_PIPE_PATH", &pipe)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    assert_eq!(ready.trim(), "ready");
    let me = bridge_adapters::os::process_facts(std::process::id()).unwrap();
    let path = bridge_adapters::desktop::frontend_for(&dir.0, (me.pid, me.start_time)).unwrap();
    let deliver = |thread: &str, call: &str, text: &str| {
        bridge_adapters::desktop::via_frontend(&path, (me.pid, me.start_time), thread, call, text)
    };
    // An 80 KiB fixture above the former 64 KiB text cap.
    let ampersands = "&amp;".repeat(16 * 1024);
    // The largest framed manifest of backslashes with 256-byte ids of
    // backslashes: every byte doubles in the private JSON frame.
    let backslashes = "\\".repeat(MAX_FRAMED_BYTES);
    let worst_id = "\\".repeat(256);
    let cases = [
        ("owned-thread", "bridge-amp", ampersands.as_str()),
        (worst_id.as_str(), worst_id.as_str(), backslashes.as_str()),
    ];
    for (thread, call, text) in cases {
        let result = deliver(thread, call, text);
        assert!(
            matches!(result, Outcome::NativeAccepted { .. }),
            "{} bytes: {result:?}",
            text.len()
        );
    }
    let over = "a".repeat(MAX_FRAMED_BYTES + 1);
    let refused = deliver("owned-thread", "bridge-over", &over);
    assert!(
        matches!(refused, Outcome::KnownUnsent { .. }),
        "{refused:?}"
    );
    let after = deliver("owned-thread", "bridge-after", "marker");
    assert!(matches!(after, Outcome::NativeAccepted { .. }), "{after:?}");
    native.join().unwrap();
    let prompts = prompts.lock().unwrap().clone();
    let expected: Vec<(String, String, String)> = cases
        .iter()
        .chain([("owned-thread", "bridge-after", "marker")].iter())
        .map(|(thread, call, text)| (thread.to_string(), call.to_string(), text.to_string()))
        .collect();
    assert!(
        prompts == expected,
        "the host saw other calls than expected"
    );
    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());
    stop.store(true, Ordering::Relaxed);
    drop(daemon.join().unwrap());
}

/// A fresh daemon registry restores only the same verified live session, without
/// another recipient hook/MCP call; new fences reach core and caller proofs do not survive.
#[test]
fn recipient_routes_recover_after_restart_without_recipient_activity() {
    use bridge_adapters::server::private_directory;
    use bridge_adapters::{ChannelServer, Registry};
    use std::os::unix::fs::PermissionsExt;
    let mut lab = Lab::new("jr");
    let address = lab.claude_address("live-idle");
    let mut receiver = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    receiver.cmd(json!({"cmd":"inbox","session_id":"live-idle","behavior":"delivered"}));
    receiver.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "live-idle"),
    );
    receiver.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        tool_hook("PreToolUse", "live-idle", "old-call", None),
    );
    receiver.hook(&lab.socket, Harness::CLAUDE_CODE, hook("Stop", "live-idle"));
    receiver.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "waiting"),
    );
    receiver.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("PermissionRequest", "waiting"),
    );
    receiver.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "ended"),
    );
    receiver.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionEnd", "ended"),
    );
    let old_epoch = lab
        .registry
        .lock()
        .unwrap()
        .attest_recipient(&address)
        .unwrap()
        .1
        .epoch;
    lab.channel.take().unwrap().stop();
    let owner = private_directory(lab.socket.parent().unwrap()).unwrap();
    let restored = Arc::new(Mutex::new(
        Registry::new(lab.config.clone(), owner).unwrap(),
    ));
    lab.channel = Some(
        ChannelServer::start(
            &lab.socket,
            Arc::clone(&restored),
            Arc::clone(&lab.storage) as Arc<dyn Custody>,
            DispatchTiming::default(),
        )
        .unwrap(),
    );
    let attestation = restored.lock().unwrap().attest_recipient(&address).unwrap();
    assert!(attestation.1.epoch > old_epoch);
    assert_eq!(
        attestation.0.lifecycle(),
        bridge_core::dispatch::Lifecycle::Inactive
    );
    assert_eq!(
        restored
            .lock()
            .unwrap()
            .attest_recipient(&lab.claude_address("waiting"))
            .unwrap()
            .0
            .lifecycle(),
        bridge_core::dispatch::Lifecycle::AwaitingInput
    );
    assert!(
        restored
            .lock()
            .unwrap()
            .attest_recipient(&lab.claude_address("ended"))
            .is_err()
    );
    // No hook or bridge_me was emitted by the receiver after the restart.
    lab.publish("after-restart", &address, Mode::Message, "recovered route");
    let mut carrier = ClaudeLaterCarrier::new(
        Arc::clone(&restored),
        Arc::clone(&lab.storage) as Arc<dyn Custody>,
        ClaudeTiming::default(),
    )
    .unwrap();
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
    assert_eq!(
        receiver.cmd(json!({"cmd":"frames"}))["frames"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        receiver.mcp(&lab.socket, claude_meta("old-call"))["err"],
        "missing"
    );
    drop(carrier);
    lab.channel.take().unwrap().stop();
    // A harness the policy no longer serves cannot be resurrected by private
    // cached metadata.
    let mut changed = lab.config.clone();
    changed
        .harnesses
        .retain(|policy| policy.harness != Harness::CLAUDE_CODE);
    let journal = lab.socket.with_extension("bindings.json");
    let cached = std::fs::read(&journal).unwrap();
    let mut unqualified = Registry::new(changed, owner).unwrap();
    assert!(
        unqualified
            .attach_journal(&journal, now())
            .unwrap()
            .is_empty()
    );
    std::fs::write(&journal, &cached).unwrap();
    receiver.stop();
    let mut dead = Registry::new(lab.config.clone(), owner).unwrap();
    assert!(dead.attach_journal(&journal, now()).unwrap().is_empty());
    std::fs::write(&journal, &cached).unwrap();
    std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut foreign = Registry::new(lab.config.clone(), owner).unwrap();
    assert!(foreign.attach_journal(&journal, now()).is_err());
}

/// Root-end eligibility never overrides input/unknown/active state, CLI/Claude
/// retirement, missing/changed/archived/symlink transcripts, the current harness
/// process and policy,
/// exact harness frontend or operator no-wake. Every refused dispatch has zero
/// attempts and zero native connections, including legacy journal recovery.
#[test]
fn desktop_idle_end_negative_evidence_never_sends() {
    use bridge_adapters::server::private_directory;
    use bridge_adapters::{ChannelServer, Registry};
    use std::os::unix::{fs::symlink, net::UnixListener};
    let node = std::env::var("BRIDGE_TEST_NODE").expect("BRIDGE_TEST_NODE required");
    for case in [
        "active",
        "permission",
        "unknown",
        "cli",
        "claude",
        "missing",
        "moved",
        "archived",
        "symlink",
        "foreign",
        "swapped",
        "invalid_path",
        "missing_at_end",
        "build",
        "store",
        "harness",
        "other_harness",
        "absent_frontend",
        "legacy",
        "renewed",
        "no_wake",
    ] {
        let mut lab = Lab::new("idlehold");
        let harness = if case == "claude" {
            Harness::CLAUDE_CODE
        } else {
            Harness::CODEX
        };
        let store = if harness == Harness::CODEX {
            &lab.codex_store
        } else {
            &lab.claude_store
        };
        let transcript = store.join("sessions").join("held.jsonl");
        std::fs::create_dir_all(transcript.parent().unwrap()).unwrap();
        std::fs::write(&transcript, "").unwrap();
        let pipe = lab.dir.0.join("native.sock");
        let host = UnixListener::bind(&pipe).unwrap();
        host.set_nonblocking(true).unwrap();
        let mut receiver = if matches!(case, "cli" | "claude") {
            Harnessed::start(harness, store)
        } else {
            Harnessed::start_desktop(store, &pipe)
        };
        if !matches!(case, "cli" | "claude" | "absent_frontend" | "other_harness") {
            receiver.cmd(json!({"cmd":"desktop_frontend","node":node,"channel":lab.socket}));
        }
        let mut sibling = if case == "other_harness" {
            let mut sibling = Harnessed::start_desktop(store, &pipe);
            sibling.cmd(json!({"cmd":"desktop_frontend","node":node,"channel":lab.socket}));
            Some(sibling)
        } else {
            None
        };
        let address = if harness == Harness::CODEX {
            lab.codex_address("held")
        } else {
            lab.claude_address("held")
        };
        let mut start = hook(
            if case == "unknown" {
                "SubagentStop"
            } else {
                "SessionStart"
            },
            "held",
        );
        start["transcript_path"] = json!(transcript);
        if case == "invalid_path" {
            start["transcript_path"] = json!(lab.dir.0.join("outside.jsonl"));
        }
        receiver.hook(&lab.socket, harness, start);
        if case != "unknown" {
            receiver.hook(
                &lab.socket,
                harness,
                hook(
                    match case {
                        "active" => "UserPromptSubmit",
                        "permission" => "PermissionRequest",
                        _ => "Stop",
                    },
                    "held",
                ),
            );
        }
        if case == "missing_at_end" {
            std::fs::remove_file(&transcript).unwrap();
        }
        receiver.hook(&lab.socket, harness, hook("SessionEnd", "held"));
        assert!(
            lab.registry
                .lock()
                .unwrap()
                .attest_recipient(&address)
                .is_err()
        );
        match case {
            "missing_at_end" => std::fs::write(&transcript, "").unwrap(),
            "swapped" => {
                let replacement = transcript.with_extension("replacement");
                std::fs::write(&replacement, "").unwrap();
                std::fs::rename(replacement, &transcript).unwrap();
            }
            "renewed" => {
                receiver.hook(&lab.socket, harness, hook("SessionStart", "held"));
                receiver.hook(&lab.socket, harness, hook("PermissionRequest", "held"));
                let snapshot: serde_json::Value = serde_json::from_slice(
                    &std::fs::read(lab.socket.with_extension("bindings.json")).unwrap(),
                )
                .unwrap();
                assert!(
                    snapshot["bindings"][0]
                        .get("desktop_idle_message")
                        .is_none()
                );
            }
            "missing" => std::fs::remove_file(&transcript).unwrap(),
            "moved" | "archived" => {
                let destination = lab.codex_store.join("archived_sessions");
                std::fs::create_dir_all(&destination).unwrap();
                std::fs::rename(&transcript, destination.join("held.jsonl")).unwrap();
            }
            "symlink" => {
                let retained = lab.codex_store.join("sessions").join("other.jsonl");
                std::fs::rename(&transcript, &retained).unwrap();
                symlink(&retained, &transcript).unwrap();
            }
            "foreign" => {
                let outside = lab.dir.0.join("foreign.jsonl");
                std::fs::rename(&transcript, &outside).unwrap();
                symlink(&outside, &transcript).unwrap();
            }
            "no_wake" => {
                lab.storage
                    .lock()
                    .unwrap()
                    .set_no_wake(
                        &address.to_canonical_string(),
                        true,
                        Some("owner pause"),
                        "operator",
                        now(),
                    )
                    .unwrap();
            }
            _ => {}
        }
        if matches!(case, "build" | "store" | "harness" | "legacy") {
            lab.channel.take().unwrap().stop();
            let journal = lab.socket.with_extension("bindings.json");
            let mut snapshot: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&journal).unwrap()).unwrap();
            if case == "legacy" {
                snapshot["bindings"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("desktop_idle_message");
                snapshot["bindings"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("desktop_idle_transcript");
            } else if case == "harness" {
                snapshot["bindings"][0]["harness"][1] = json!(0);
            } else if case == "store" {
                snapshot["bindings"][0]["store"] = json!(lab.claude_store);
            }
            std::fs::write(&journal, serde_json::to_vec(&snapshot).unwrap()).unwrap();
            let mut config = lab.config.clone();
            if case == "build" {
                config
                    .harnesses
                    .retain(|policy| policy.harness != Harness::CODEX);
            }
            let owner = private_directory(lab.socket.parent().unwrap()).unwrap();
            lab.registry = Arc::new(Mutex::new(Registry::new(config, owner).unwrap()));
            lab.channel = Some(
                ChannelServer::start(
                    &lab.socket,
                    Arc::clone(&lab.registry),
                    Arc::clone(&lab.storage) as Arc<dyn Custody>,
                    DispatchTiming::default(),
                )
                .unwrap(),
            );
        }
        let mut carrier = CodexQueueCarrier::new(
            Arc::clone(&lab.registry),
            "/absent-helper".into(),
            Duration::from_secs(1),
        )
        .with_desktop_directory(lab.socket.parent().unwrap().into());
        lab.publish("held-event", &address, Mode::Message, "must remain held");
        let report = dispatch_message(
            &lab.storage,
            &mut carrier,
            &address,
            &now,
            &DispatchTiming::default(),
        )
        .unwrap();
        assert!(
            !matches!(report, DispatchReport::Sent { .. }),
            "{case}: {report:?}"
        );
        assert!(
            lab.attempt("held-event").is_none(),
            "{case}: consumed attempt"
        );
        assert!(
            matches!(host.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
            "{case}: native connection"
        );
        receiver.stop();
        if let Some(sibling) = sibling.take() {
            sibling.stop();
        }
    }
}

/// A symlink alias of a store is never a bindable store (only a canonical path
/// is), while the same store under its canonical path binds, stays eligible for
/// ordinary MESSAGE attestation and keeps its inject capability. This exercises
/// fresh carrier validation with the actual macOS confinement launcher available;
/// no helper is invoked and retired transcript path rules are separate.
#[test]
fn codex_live_store_alias_is_refused_and_the_canonical_store_keeps_capabilities() {
    use bridge_core::dispatch::{DispatchCarrier, Lifecycle, Selection};
    use std::os::unix::fs::symlink;
    let lab = Lab::new("storealias");
    let alias = lab.dir.0.join("codex-alias");
    symlink(&lab.codex_store, &alias).unwrap();
    let mut aliased = Harnessed::start(Harness::CODEX, &alias);
    let refused = aliased.hook(
        &lab.socket,
        Harness::CODEX,
        hook("SessionStart", "aliased-live"),
    );
    assert!(
        refused["stderr"].as_str().unwrap().contains("not_evidence"),
        "{refused}"
    );
    aliased.stop();
    let mut receiver = Harnessed::start(Harness::CODEX, &lab.codex_store);
    let address = lab.codex_address("aliased-live");
    let admitted = receiver.hook(
        &lab.socket,
        Harness::CODEX,
        hook("SessionStart", "aliased-live"),
    );
    assert_eq!(admitted["status"], 0);
    let mut carrier = CodexQueueCarrier::new(
        Arc::clone(&lab.registry),
        "/usr/bin/sandbox-exec".into(),
        Duration::from_secs(1),
    );
    #[cfg(target_os = "macos")]
    let attestation = carrier.attest(&address).unwrap();
    #[cfg(not(target_os = "macos"))]
    let attestation = {
        assert!(
            carrier.attest(&address).is_err(),
            "no macOS confinement helper on this platform"
        );
        lab.registry
            .lock()
            .unwrap()
            .attest_recipient(&address)
            .unwrap()
            .0
    };
    assert_eq!(attestation.lifecycle(), Lifecycle::Inactive);
    receiver.hook(
        &lab.socket,
        Harness::CODEX,
        hook("UserPromptSubmit", "aliased-live"),
    );
    lab.publish(
        "alias-auto",
        &address,
        Mode::Auto,
        "aliased inject capability",
    );
    #[cfg(target_os = "macos")]
    let active = carrier.attest(&address).unwrap();
    #[cfg(not(target_os = "macos"))]
    let active = lab
        .registry
        .lock()
        .unwrap()
        .attest_recipient(&address)
        .unwrap()
        .0;
    assert_eq!(active.lifecycle(), Lifecycle::Active);
    let inject = lab
        .storage
        .lock()
        .unwrap()
        .drain_inject(&active, now(), &DispatchTiming::default())
        .unwrap();
    match inject {
        Selection::Attempt(record) => assert_eq!(record.granted, "inject,message"),
        other => panic!("active auto must retain inject capability: {other:?}"),
    }
    receiver.stop();
}

/// How the mock Codex application host answers the one `send_message_to_thread`.
#[derive(Clone, Copy, PartialEq)]
enum GatewayHost {
    /// Positive success receipt.
    Accept,
    /// Read the call, then drop the connection without any receipt.
    Lose,
    /// Offer no message tool at all: the frontend answers known-unsent before any
    /// message call exists.
    Missing,
}

/// Serves one mock native host connection (inventory, then exactly one message
/// call for `thread`) and counts calls; panics on an unexpected shape. With
/// `lock`, that directory is made read-only the moment the call is read, so the
/// daemon cannot journal anything after the hand-off began. Accept and reads
/// each have a ten-second budget, so a dispatch refusal fails the test instead
/// of leaving its join blocked forever on an uncontacted mock listener.
fn gateway_host(
    host: std::os::unix::net::UnixListener,
    thread: &'static str,
    calls: Arc<AtomicUsize>,
    answer: GatewayHost,
    lock: Option<std::path::PathBuf>,
) -> std::thread::JoinHandle<()> {
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    host.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let (mut stream, _) = loop {
            match host.accept() {
                Ok(connection) => break connection,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "synthetic gateway was never contacted"
                    );
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("synthetic gateway accept failed: {error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        for id in [1, 2] {
            let mut head = [0; 4];
            stream.read_exact(&mut head).unwrap();
            let mut bytes = vec![0; u32::from_le_bytes(head) as usize];
            stream.read_exact(&mut bytes).unwrap();
            let request: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(request["id"], id);
            let result = if id == 1 {
                if answer == GatewayHost::Missing {
                    json!({"tools":[]})
                } else {
                    json!({"tools":[{"name":"send_message_to_thread","namespace":"codex_app"}]})
                }
            } else {
                assert_eq!(request["params"]["arguments"]["threadId"], thread);
                assert_eq!(request["params"]["callerSource"], "codex");
                calls.fetch_add(1, Ordering::SeqCst);
                if let Some(directory) = &lock {
                    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o500))
                        .unwrap();
                }
                if answer == GatewayHost::Lose {
                    return;
                }
                json!({"success":true})
            };
            let bytes =
                serde_json::to_vec(&json!({"jsonrpc":"2.0","id":id,"result":result})).unwrap();
            stream
                .write_all(&(bytes.len() as u32).to_le_bytes())
                .unwrap();
            stream.write_all(&bytes).unwrap();
            if answer == GatewayHost::Missing {
                return;
            }
        }
    })
}

/// Writes a native-shaped rollout for `thread` (a `session_meta` header naming
/// it, then two events) inside the Codex test store and returns its path.
fn gateway_rollout(lab: &Lab, thread: &str) -> std::path::PathBuf {
    let path = lab
        .codex_store
        .join("sessions")
        .join(format!("rollout-{thread}.jsonl"));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(
        &path,
        format!(
            "{}\n{}\n{}\n",
            json!({"type":"session_meta","payload":{"id":thread}}),
            json!({"type":"event_msg","payload":{"type":"user_message"}}),
            json!({"type":"event_msg","payload":{"type":"task_complete"}}),
        ),
    )
    .unwrap();
    path
}

/// Drives one owned Desktop stand-in through a session start and a positive owner
/// `Stop` for `thread`, the state an idle thread is left in.
fn gateway_idle(harness: &mut Harnessed, lab: &Lab, thread: &str, transcript: &std::path::Path) {
    let mut start = hook("SessionStart", thread);
    start["transcript_path"] = json!(transcript);
    harness.hook(&lab.socket, Harness::CODEX, start);
    harness.hook(&lab.socket, Harness::CODEX, hook("Stop", thread));
}

/// The first binding row of the private route journal.
fn gateway_journal(lab: &Lab) -> serde_json::Value {
    let snapshot: serde_json::Value =
        serde_json::from_slice(&std::fs::read(lab.socket.with_extension("bindings.json")).unwrap())
            .unwrap();
    snapshot["bindings"][0].clone()
}

/// A managed Linux SessionEnd enriches its saved idle proof with a full digest
/// through the real hook channel, without changing the journal's field shape.
#[cfg(target_os = "linux")]
#[test]
fn managed_idle_end_hook_persists_full_transcript_digest() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let lab = Lab::new("livehash");
    let transcript = gateway_rollout(&lab, "live-hash");
    let executable = lab.dir.0.join("bridge-fixture-private");
    std::fs::copy(fixture_exe(), &executable).unwrap();
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
    let metadata = std::fs::metadata(&executable).unwrap();
    let written = metadata.mtime().max(metadata.ctime());
    while i64::try_from(now() / 1000).unwrap() <= written.saturating_add(1) {
        std::thread::sleep(Duration::from_millis(25));
    }
    let mut harness = Harnessed::start_from(&executable, Harness::CODEX, &lab.codex_store);
    let facts = bridge_adapters::os::process_facts(harness.child.id()).unwrap();
    assert_eq!(facts.exe.as_deref(), Some(executable.as_path()));
    assert!(facts.start_time > u64::try_from(written).unwrap());
    assert_eq!(std::fs::metadata(&executable).unwrap().mode() & 0o022, 0);
    gateway_idle(&mut harness, &lab, "live-hash", &transcript);
    let result = harness.hook(&lab.socket, Harness::CODEX, hook("SessionEnd", "live-hash"));
    assert_eq!(result["status"], 0, "{result}");
    let saved = gateway_journal(&lab);
    assert_eq!(saved["retired"], true);
    let digest = saved["wake"]["tail"].as_str().expect("saved idle proof");
    let (tail, full) = digest.split_once(':').expect("complete digest");
    assert_eq!((tail.len(), full.len()), (64, 64));
    let repeated = harness.hook(&lab.socket, Harness::CODEX, hook("SessionEnd", "live-hash"));
    assert_eq!(repeated["status"], 0, "{repeated}");
    let repeated = gateway_journal(&lab);
    assert_eq!(
        repeated["epoch"], saved["epoch"],
        "duplicate end renews binding"
    );
    assert_eq!(
        repeated["wake"], saved["wake"],
        "duplicate end loses idle proof"
    );
    let mut changed = hook("SessionEnd", "live-hash");
    changed["transcript_path"] = json!(lab.codex_store.join("sessions/other.jsonl"));
    assert_eq!(
        harness.hook(&lab.socket, Harness::CODEX, changed)["status"],
        0
    );
    assert!(
        gateway_journal(&lab).get("wake").is_none(),
        "changed transcript kept idle proof"
    );
    let mut old_path = hook("SessionEnd", "live-hash");
    old_path["transcript_path"] = json!(transcript);
    assert_eq!(
        harness.hook(&lab.socket, Harness::CODEX, old_path)["status"],
        0
    );
    assert!(
        gateway_journal(&lab).get("wake").is_none(),
        "an end recreated a lost proof"
    );
    harness.stop();
}

/// A queued message to a positively idle Desktop thread is delivered exactly once
/// through the current Desktop frontend after the application restarted (a new
/// harness incarnation with no hook), without any receiver `bridge_me`, hook or
/// new source event: the old incarnation is dead, the binding gets a fresh epoch,
/// the route stays MESSAGE-only without caller authority, and the one-shot proof is
/// spent so a second event holds. It holds both for a binding that was never ended
/// and for one retired by `SessionEnd` after the same positive idle (the existing
/// narrow Desktop exception). Synthetic native-owner input only.
#[test]
fn default_config_wakes_idle_codex_thread_through_desktop_gateway_after_restart() {
    use std::os::unix::net::UnixListener;
    let node = std::env::var("BRIDGE_TEST_NODE").expect("BRIDGE_TEST_NODE required");
    for ended in [false, true] {
        let lab = Lab::new("gw");
        assert!(!lab.config.native_discovery);
        let pipe = lab.dir.0.join("native.sock");
        let calls = Arc::new(AtomicUsize::new(0));
        let native = gateway_host(
            UnixListener::bind(&pipe).unwrap(),
            "gw",
            Arc::clone(&calls),
            GatewayHost::Accept,
            None,
        );
        let transcript = gateway_rollout(&lab, "gw");
        let address = lab.codex_address("gw");
        let mut first = Harnessed::start_desktop(&lab.codex_store, &pipe);
        gateway_idle(&mut first, &lab, "gw", &transcript);
        if ended {
            first.hook(&lab.socket, Harness::CODEX, hook("SessionEnd", "gw"));
        }
        let before = gateway_journal(&lab);
        assert!(before.get("wake").is_some(), "positive idle was stamped");
        #[cfg(target_os = "linux")]
        if ended {
            leave_zombie(&mut first);
        } else {
            first.stop();
        }
        #[cfg(not(target_os = "linux"))]
        first.stop();
        // Process start times have whole-second resolution: the new harness must
        // be born in a later second than the one it replaces.
        std::thread::sleep(Duration::from_millis(1100));
        let mut second = Harnessed::start_desktop(&lab.codex_store, &pipe);
        second.cmd(json!({"cmd":"desktop_frontend","node":node,"channel":lab.socket}));
        assert!(
            lab.registry
                .lock()
                .unwrap()
                .attest_recipient(&address)
                .is_err(),
            "the ordinary route stays closed: the recorded incarnation is gone"
        );
        lab.publish("gw-msg", &address, Mode::Message, "gateway wake marker");
        let mut carrier = CodexQueueCarrier::new(
            Arc::clone(&lab.registry),
            "/absent-helper".into(),
            Duration::from_secs(1),
        )
        .with_desktop_directory(lab.socket.parent().unwrap().into());
        let timing = DispatchTiming::default();
        let report = dispatch_message(&lab.storage, &mut carrier, &address, &now, &timing).unwrap();
        assert!(
            matches!(report, DispatchReport::Sent { state, .. } if state == AttemptState::NativeAccepted),
            "ended={ended}: {report:?}"
        );
        native.join().unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let after = gateway_journal(&lab);
        assert!(after["epoch"].as_u64() > before["epoch"].as_u64());
        assert!(after.get("wake").is_none(), "the proof is spent");
        let attempt = lab.attempt("gw-msg").unwrap();
        assert_eq!(
            attempt.fence.endpoint_epoch,
            after["epoch"].as_u64().unwrap()
        );
        assert!(
            second.mcp(
                &lab.socket,
                json!({"threadId":"gw","callId":"none","x-codex-turn-metadata":{}})
            )["err"]
                .is_string(),
            "the gateway grants no caller evidence"
        );
        lab.publish("gw-msg-2", &address, Mode::Message, "second marker");
        for _ in 0..2 {
            assert!(!matches!(
                dispatch_message(&lab.storage, &mut carrier, &address, &now, &timing).unwrap(),
                DispatchReport::Sent { .. }
            ));
        }
        assert!(lab.attempt("gw-msg-2").is_none());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        second.stop();
    }
}

/// Every state that is not exactly "idle, same unchanged thread, one qualified
/// live gateway" holds with no attempt and no native connection: grown, replaced,
/// rewritten, unnamed or other-thread transcripts, active, awaiting-input and ended-while-active
/// sessions, a missing, duplicate or other-store gateway, a still-live old
/// incarnation and an operator no-wake.
#[test]
fn idle_gateway_holds_every_unproven_state_without_a_native_connection() {
    use std::os::unix::net::UnixListener;
    let node = std::env::var("BRIDGE_TEST_NODE").expect("BRIDGE_TEST_NODE required");
    for case in [
        "grown",
        "replaced",
        "rewritten",
        "no_header",
        "other_thread",
        "active",
        "permission",
        "ended_active",
        "no_frontend",
        "older_gateway",
        "duplicate",
        "other_store",
        "live_old",
        "no_wake",
    ] {
        let lab = Lab::new("gwneg");
        let pipe = lab.dir.0.join("native.sock");
        let host = UnixListener::bind(&pipe).unwrap();
        host.set_nonblocking(true).unwrap();
        let transcript = gateway_rollout(&lab, "gw");
        match case {
            "no_header" => std::fs::write(&transcript, "").unwrap(),
            "other_thread" => {
                std::fs::write(
                    &transcript,
                    format!(
                        "{}\n",
                        json!({"type":"session_meta","payload":{"id":"other"}})
                    ),
                )
                .unwrap();
            }
            _ => {}
        }
        let address = lab.codex_address("gw");
        // A live Desktop harness (with its frontend) that started BEFORE the one that
        // held the address: a gateway must be strictly newer, so it never qualifies.
        let older = (case == "older_gateway").then(|| {
            let mut older = Harnessed::start_desktop(&lab.codex_store, &pipe);
            older.cmd(json!({"cmd":"desktop_frontend","node":node,"channel":lab.socket}));
            std::thread::sleep(Duration::from_millis(1100));
            older
        });
        let mut first = Harnessed::start_desktop(&lab.codex_store, &pipe);
        gateway_idle(&mut first, &lab, "gw", &transcript);
        match case {
            "active" => {
                first.hook(&lab.socket, Harness::CODEX, hook("UserPromptSubmit", "gw"));
            }
            "permission" => {
                first.hook(&lab.socket, Harness::CODEX, hook("PermissionRequest", "gw"));
            }
            "ended_active" => {
                first.hook(&lab.socket, Harness::CODEX, hook("UserPromptSubmit", "gw"));
                first.hook(&lab.socket, Harness::CODEX, hook("SessionEnd", "gw"));
            }
            "no_wake" => lab
                .storage
                .lock()
                .unwrap()
                .set_no_wake(
                    &address.to_canonical_string(),
                    true,
                    Some("owner pause"),
                    "operator",
                    now(),
                )
                .unwrap(),
            _ => {}
        }
        let mut first = Some(first);
        if case != "live_old" {
            first.take().unwrap().stop();
        }
        match case {
            "grown" => {
                use std::io::Write;
                let mut file = std::fs::OpenOptions::new()
                    .append(true)
                    .open(&transcript)
                    .unwrap();
                writeln!(
                    file,
                    "{}",
                    json!({"type":"event_msg","payload":{"type":"x"}})
                )
                .unwrap();
            }
            "replaced" => {
                let copy = transcript.with_extension("copy");
                std::fs::copy(&transcript, &copy).unwrap();
                std::fs::rename(&copy, &transcript).unwrap();
            }
            "rewritten" => {
                let mut bytes = std::fs::read(&transcript).unwrap();
                let last = bytes.len() - 3;
                bytes[last] = b'Z';
                std::fs::write(&transcript, bytes).unwrap();
            }
            _ => {}
        }
        // Whole-second process start times: later-born gateways, so a hold below
        // is never an artifact of the same-second birth fence.
        std::thread::sleep(Duration::from_millis(1100));
        let mut gateways = Vec::new();
        let (count, store) = match case {
            "no_frontend" | "live_old" | "older_gateway" => (0, &lab.codex_store),
            "duplicate" => (2, &lab.codex_store),
            "other_store" => (1, &lab.claude_store),
            _ => (1, &lab.codex_store),
        };
        for _ in 0..count {
            let mut gateway = Harnessed::start_desktop(store, &pipe);
            gateway.cmd(json!({"cmd":"desktop_frontend","node":node,"channel":lab.socket}));
            gateways.push(gateway);
        }
        let mut carrier = CodexQueueCarrier::new(
            Arc::clone(&lab.registry),
            "/absent-helper".into(),
            Duration::from_secs(1),
        )
        .with_desktop_directory(lab.socket.parent().unwrap().into());
        lab.publish("gw-held", &address, Mode::Message, "must not send");
        let timing = DispatchTiming::default();
        for _ in 0..2 {
            let report =
                dispatch_message(&lab.storage, &mut carrier, &address, &now, &timing).unwrap();
            assert!(
                !matches!(report, DispatchReport::Sent { .. }),
                "{case}: {report:?}"
            );
        }
        assert!(lab.attempt("gw-held").is_none(), "{case}: no attempt");
        assert!(
            matches!(host.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
            "{case}: no native connection"
        );
        for gateway in gateways {
            gateway.stop();
        }
        if let Some(first) = first {
            first.stop();
        }
        drop(older);
    }
}

/// A hand-off lost after the request was written is an unknown outcome that is
/// retained and never resent; the one-shot proof was journaled as spent before the
/// write, so a daemon restart cannot revive it for a different queued message;
/// and a failed epoch commit never leaves a usable route (the first attempt
/// holds, the next one after the journal works succeeds).
#[test]
fn gateway_commit_failure_holds_and_unknown_hand_off_spends_the_proof() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    let node = std::env::var("BRIDGE_TEST_NODE").expect("BRIDGE_TEST_NODE required");
    let mut lab = Lab::new("gwlost");
    let pipe = lab.dir.0.join("native.sock");
    let calls = Arc::new(AtomicUsize::new(0));
    let native = gateway_host(
        UnixListener::bind(&pipe).unwrap(),
        "gw",
        Arc::clone(&calls),
        GatewayHost::Lose,
        Some(lab.socket.parent().unwrap().to_path_buf()),
    );
    let transcript = gateway_rollout(&lab, "gw");
    let address = lab.codex_address("gw");
    let mut first = Harnessed::start_desktop(&lab.codex_store, &pipe);
    gateway_idle(&mut first, &lab, "gw", &transcript);
    first.stop();
    std::thread::sleep(Duration::from_millis(1100));
    let mut second = Harnessed::start_desktop(&lab.codex_store, &pipe);
    second.cmd(json!({"cmd":"desktop_frontend","node":node,"channel":lab.socket}));
    let mut carrier = CodexQueueCarrier::new(
        Arc::clone(&lab.registry),
        "/absent-helper".into(),
        Duration::from_secs(1),
    )
    .with_desktop_directory(lab.socket.parent().unwrap().into());
    lab.publish("gw-lost", &address, Mode::Message, "lost marker");
    let timing = DispatchTiming::default();
    let directory = lab.socket.parent().unwrap().to_path_buf();
    let epoch = gateway_journal(&lab)["epoch"].as_u64().unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o500)).unwrap();
    let held = dispatch_message(&lab.storage, &mut carrier, &address, &now, &timing).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(matches!(held, DispatchReport::Held(_)), "{held:?}");
    assert_eq!(gateway_journal(&lab)["epoch"].as_u64().unwrap(), epoch);
    assert!(lab.attempt("gw-lost").is_none());
    let report = dispatch_message(&lab.storage, &mut carrier, &address, &now, &timing).unwrap();
    assert!(
        matches!(report, DispatchReport::Sent { state, .. } if state == AttemptState::OutcomeUnknown),
        "{report:?}"
    );
    native.join().unwrap();
    // The spend was journaled before the write; the directory went read-only when
    // the call was read, so nothing could have been written afterwards.
    lab.publish("gw-next", &address, Mode::Message, "next marker");
    for _ in 0..2 {
        assert!(!matches!(
            dispatch_message(&lab.storage, &mut carrier, &address, &now, &timing).unwrap(),
            DispatchReport::Sent { .. }
        ));
    }
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        gateway_journal(&lab).get("wake").is_none(),
        "the spend reached the journal before the hand-off"
    );
    // A restart drops the gone incarnation with its proof: nothing resurrects.
    lab.channel.take().unwrap().stop();
    let owner = bridge_adapters::server::private_directory(&directory).unwrap();
    lab.registry = Arc::new(Mutex::new(
        bridge_adapters::Registry::new(lab.config.clone(), owner).unwrap(),
    ));
    lab.channel = Some(
        bridge_adapters::ChannelServer::start(
            &lab.socket,
            Arc::clone(&lab.registry),
            Arc::clone(&lab.storage) as Arc<dyn Custody>,
            DispatchTiming::default(),
        )
        .unwrap(),
    );
    let mut carrier = CodexQueueCarrier::new(
        Arc::clone(&lab.registry),
        "/absent-helper".into(),
        Duration::from_secs(1),
    )
    .with_desktop_directory(directory.clone());
    for _ in 0..2 {
        assert!(!matches!(
            dispatch_message(&lab.storage, &mut carrier, &address, &now, &timing).unwrap(),
            DispatchReport::Sent { .. }
        ));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        lab.attempt("gw-lost").unwrap().state,
        AttemptState::OutcomeUnknown
    );
    assert!(lab.attempt("gw-next").is_none());
    second.stop();
}

/// A hand-off lost after the request was written, with the journal fully writable
/// (the read-only-directory variant above is separate coverage): the native host
/// observes exactly one effect, the outcome is unknown and retained, and the
/// durable journal holds NO wake proof afterwards (an unknown outcome never gives
/// the one-shot proof back). A different queued event is then neither handed off
/// nor re-homed, before and after a daemon restart; the host's listener stays open
/// so a wrongly resurrected route would be seen as a second connection. The journal
/// assertion is the essential one: it does not depend on core withholding a second
/// event.
#[test]
fn lost_ack_with_a_writable_journal_leaves_no_wake_proof_and_never_rehomes() {
    use std::os::unix::net::UnixListener;
    let node = std::env::var("BRIDGE_TEST_NODE").expect("BRIDGE_TEST_NODE required");
    let mut lab = Lab::with_discovery("gwack");
    let pipe = lab.dir.0.join("native.sock");
    let listener = UnixListener::bind(&pipe).unwrap();
    let probe = listener.try_clone().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let native = gateway_host(listener, "gw", Arc::clone(&calls), GatewayHost::Lose, None);
    let transcript = gateway_rollout(&lab, "gw");
    let address = lab.codex_address("gw");
    let mut first = Harnessed::start_desktop(&lab.codex_store, &pipe);
    gateway_idle(&mut first, &lab, "gw", &transcript);
    first.stop();
    std::thread::sleep(Duration::from_millis(1100));
    let mut second = Harnessed::start_desktop(&lab.codex_store, &pipe);
    second.cmd(json!({"cmd":"desktop_frontend","node":node,"channel":lab.socket}));
    let directory = lab.socket.parent().unwrap().to_path_buf();
    let mut carrier = CodexQueueCarrier::new(
        Arc::clone(&lab.registry),
        "/absent-helper".into(),
        Duration::from_secs(1),
    )
    .with_desktop_directory(directory.clone());
    lab.publish("gw-ack", &address, Mode::Message, "ack marker");
    let timing = DispatchTiming::default();
    let report = dispatch_message(&lab.storage, &mut carrier, &address, &now, &timing).unwrap();
    assert!(
        matches!(report, DispatchReport::Sent { state, .. } if state == AttemptState::OutcomeUnknown),
        "{report:?}"
    );
    native.join().unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1, "exactly one native effect");
    assert!(
        gateway_journal(&lab).get("wake").is_none(),
        "an unknown outcome never restores the spent proof in the durable journal"
    );
    // The host stays listening (non-blocking probe): any further hand-off is seen.
    probe.set_nonblocking(true).unwrap();
    lab.publish("gw-other", &address, Mode::Message, "other marker");
    for _ in 0..2 {
        assert!(!matches!(
            dispatch_message(&lab.storage, &mut carrier, &address, &now, &timing).unwrap(),
            DispatchReport::Sent { .. }
        ));
    }
    assert!(
        matches!(probe.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
        "no second native connection for a different event"
    );
    assert!(lab.attempt("gw-other").is_none());
    // After a daemon restart nothing is re-homed either.
    lab.channel.take().unwrap().stop();
    let owner = bridge_adapters::server::private_directory(&directory).unwrap();
    lab.registry = Arc::new(Mutex::new(
        bridge_adapters::Registry::new(lab.config.clone(), owner).unwrap(),
    ));
    lab.channel = Some(
        bridge_adapters::ChannelServer::start(
            &lab.socket,
            Arc::clone(&lab.registry),
            Arc::clone(&lab.storage) as Arc<dyn Custody>,
            DispatchTiming::default(),
        )
        .unwrap(),
    );
    let mut carrier = CodexQueueCarrier::new(
        Arc::clone(&lab.registry),
        "/absent-helper".into(),
        Duration::from_secs(1),
    )
    .with_desktop_directory(directory);
    for _ in 0..2 {
        assert!(!matches!(
            dispatch_message(&lab.storage, &mut carrier, &address, &now, &timing).unwrap(),
            DispatchReport::Sent { .. }
        ));
    }
    assert!(
        matches!(probe.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
        "no native connection after the restart"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        lab.attempt("gw-ack").unwrap().state,
        AttemptState::OutcomeUnknown
    );
    assert!(lab.attempt("gw-other").is_none());
    second.stop();
}

/// Concurrent attestations and sends of one idle recipient race to commit the
/// gateway: exactly one commit and one native hand-off happen.
#[test]
fn gateway_commit_and_hand_off_race_delivers_once() {
    use std::os::unix::net::UnixListener;
    let node = std::env::var("BRIDGE_TEST_NODE").expect("BRIDGE_TEST_NODE required");
    let lab = Lab::new("gwrace");
    let pipe = lab.dir.0.join("native.sock");
    let calls = Arc::new(AtomicUsize::new(0));
    let native = gateway_host(
        UnixListener::bind(&pipe).unwrap(),
        "gw",
        Arc::clone(&calls),
        GatewayHost::Accept,
        None,
    );
    let transcript = gateway_rollout(&lab, "gw");
    let address = lab.codex_address("gw");
    let mut first = Harnessed::start_desktop(&lab.codex_store, &pipe);
    gateway_idle(&mut first, &lab, "gw", &transcript);
    first.stop();
    std::thread::sleep(Duration::from_millis(1100));
    let mut second = Harnessed::start_desktop(&lab.codex_store, &pipe);
    second.cmd(json!({"cmd":"desktop_frontend","node":node,"channel":lab.socket}));
    lab.publish("gw-race", &address, Mode::Message, "race marker");
    let sent = Arc::new(AtomicUsize::new(0));
    let workers: Vec<_> = (0..4)
        .map(|_| {
            let registry = Arc::clone(&lab.registry);
            let storage = Arc::clone(&lab.storage);
            let address = address.clone();
            let directory = lab.socket.parent().unwrap().to_path_buf();
            let sent = Arc::clone(&sent);
            std::thread::spawn(move || {
                let mut carrier = CodexQueueCarrier::new(
                    registry,
                    "/absent-helper".into(),
                    Duration::from_secs(1),
                )
                .with_desktop_directory(directory);
                let timing = DispatchTiming::default();
                if let Ok(DispatchReport::Sent { .. }) =
                    dispatch_message(&storage, &mut carrier, &address, &now, &timing)
                {
                    sent.fetch_add(1, Ordering::SeqCst);
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    native.join().unwrap();
    assert_eq!(sent.load(Ordering::SeqCst), 1);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        lab.attempt("gw-race").unwrap().state,
        AttemptState::NativeAccepted
    );
    second.stop();
}

/// An unspent idle proof survives a daemon restart that happens while the
/// application is down: the journal keeps the gone incarnation as a gateway
/// candidate only because it carries the proof, and the queued message is still
/// delivered once through the new Desktop frontend. A stamp that no longer matches
/// (the transcript grew while the daemon was down) holds instead.
#[test]
fn unspent_gateway_proof_survives_a_daemon_restart() {
    use std::os::unix::net::UnixListener;
    let node = std::env::var("BRIDGE_TEST_NODE").expect("BRIDGE_TEST_NODE required");
    for grown in [false, true] {
        let mut lab = Lab::new("gwrst");
        let pipe = lab.dir.0.join("native.sock");
        let host = UnixListener::bind(&pipe).unwrap();
        host.set_nonblocking(true).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let transcript = gateway_rollout(&lab, "gw");
        let address = lab.codex_address("gw");
        let mut first = Harnessed::start_desktop(&lab.codex_store, &pipe);
        gateway_idle(&mut first, &lab, "gw", &transcript);
        first.stop();
        lab.channel.take().unwrap().stop();
        let directory = lab.socket.parent().unwrap().to_path_buf();
        let owner = bridge_adapters::server::private_directory(&directory).unwrap();
        lab.registry = Arc::new(Mutex::new(
            bridge_adapters::Registry::new(lab.config.clone(), owner).unwrap(),
        ));
        lab.channel = Some(
            bridge_adapters::ChannelServer::start(
                &lab.socket,
                Arc::clone(&lab.registry),
                Arc::clone(&lab.storage) as Arc<dyn Custody>,
                DispatchTiming::default(),
            )
            .unwrap(),
        );
        if grown {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(&transcript)
                .unwrap();
            writeln!(
                file,
                "{}",
                json!({"type":"event_msg","payload":{"type":"x"}})
            )
            .unwrap();
        }
        let native = (!grown).then(|| {
            host.set_nonblocking(false).unwrap();
            gateway_host(
                host.try_clone().unwrap(),
                "gw",
                Arc::clone(&calls),
                GatewayHost::Accept,
                None,
            )
        });
        std::thread::sleep(Duration::from_millis(1100));
        let mut second = Harnessed::start_desktop(&lab.codex_store, &pipe);
        second.cmd(json!({"cmd":"desktop_frontend","node":node,"channel":lab.socket}));
        lab.publish("gw-rst", &address, Mode::Message, "restart marker");
        let mut carrier = CodexQueueCarrier::new(
            Arc::clone(&lab.registry),
            "/absent-helper".into(),
            Duration::from_secs(1),
        )
        .with_desktop_directory(directory);
        let timing = DispatchTiming::default();
        let report = dispatch_message(&lab.storage, &mut carrier, &address, &now, &timing).unwrap();
        if grown {
            assert!(!matches!(report, DispatchReport::Sent { .. }), "{report:?}");
            assert!(lab.attempt("gw-rst").is_none());
        } else {
            assert!(
                matches!(report, DispatchReport::Sent { state, .. } if state == AttemptState::NativeAccepted),
                "{report:?}"
            );
            native.unwrap().join().unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }
        second.stop();
    }
}

/// The last pre-write fence: after the one-shot proof is journaled as spent and
/// the frontend connection is prepared, any change of the world (the thread's
/// transcript grows, or a new hook of the thread renews the binding as active or
/// awaiting input) makes the hand-off known-unsent with zero native bytes, keeps
/// the proof spent and never restores unchecked old evidence; the control with no
/// change delivers once. The pause seam runs at exactly that boundary.
#[test]
fn gateway_state_change_after_the_reservation_sends_zero_native_bytes() {
    use std::os::unix::net::UnixListener;
    let node = std::env::var("BRIDGE_TEST_NODE").expect("BRIDGE_TEST_NODE required");
    for case in ["control", "transcript", "active_hook", "permission_hook"] {
        let lab = Lab::new("gwfence");
        let pipe = lab.dir.0.join("native.sock");
        let listener = UnixListener::bind(&pipe).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let (native, host) = if case == "control" {
            (
                Some(gateway_host(
                    listener,
                    "gw",
                    Arc::clone(&calls),
                    GatewayHost::Accept,
                    None,
                )),
                None,
            )
        } else {
            listener.set_nonblocking(true).unwrap();
            (None, Some(listener))
        };
        let transcript = gateway_rollout(&lab, "gw");
        let address = lab.codex_address("gw");
        let mut first = Harnessed::start_desktop(&lab.codex_store, &pipe);
        gateway_idle(&mut first, &lab, "gw", &transcript);
        first.stop();
        std::thread::sleep(Duration::from_millis(1100));
        let mut second = Harnessed::start_desktop(&lab.codex_store, &pipe);
        second.cmd(json!({"cmd":"desktop_frontend","node":node,"channel":lab.socket}));
        let second = Arc::new(Mutex::new(second));
        let change = {
            let second = Arc::clone(&second);
            let socket = lab.socket.clone();
            let transcript = transcript.clone();
            Arc::new(move || match case {
                "transcript" => {
                    use std::io::Write;
                    let mut file = std::fs::OpenOptions::new()
                        .append(true)
                        .open(&transcript)
                        .unwrap();
                    writeln!(
                        file,
                        "{}",
                        json!({"type":"event_msg","payload":{"type":"x"}})
                    )
                    .unwrap();
                }
                "active_hook" => {
                    second.lock().unwrap().hook(
                        &socket,
                        Harness::CODEX,
                        hook("UserPromptSubmit", "gw"),
                    );
                }
                "permission_hook" => {
                    second.lock().unwrap().hook(
                        &socket,
                        Harness::CODEX,
                        hook("PermissionRequest", "gw"),
                    );
                }
                _ => {}
            })
        };
        let mut carrier = CodexQueueCarrier::new(
            Arc::clone(&lab.registry),
            "/absent-helper".into(),
            Duration::from_secs(1),
        )
        .with_desktop_directory(lab.socket.parent().unwrap().into())
        .with_gateway_pause(change);
        lab.publish("gw-fence", &address, Mode::Message, "fence marker");
        let timing = DispatchTiming::default();
        let report = dispatch_message(&lab.storage, &mut carrier, &address, &now, &timing).unwrap();
        if case == "control" {
            assert!(
                matches!(report, DispatchReport::Sent { state, .. } if state == AttemptState::NativeAccepted),
                "{report:?}"
            );
            native.unwrap().join().unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        } else {
            assert!(
                matches!(report, DispatchReport::Sent { state, .. } if state == AttemptState::KnownUnsent),
                "{case}: {report:?}"
            );
            assert!(
                matches!(host.unwrap().accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
                "{case}: zero native connection"
            );
            assert!(
                gateway_journal(&lab).get("wake").is_none(),
                "{case}: the spent proof is not restored over changed evidence"
            );
        }
        // The carrier's pause seam shares the harness handle: release it first.
        drop(carrier);
        Arc::try_unwrap(second)
            .ok()
            .unwrap()
            .into_inner()
            .unwrap()
            .stop();
    }
}

/// A hand-off refused before any native write (the host offers no message tool)
/// gives the one-shot proof back only because the fence passes again and the
/// binding is exactly the one that stood after the spend: the journal holds the
/// proof again with the same committed gateway, no native call was made, and the
/// attempt is a known-unsent one.
#[test]
fn known_unsent_gateway_hand_off_restores_the_unchanged_proof() {
    use std::os::unix::net::UnixListener;
    let node = std::env::var("BRIDGE_TEST_NODE").expect("BRIDGE_TEST_NODE required");
    let lab = Lab::new("gwrs");
    let pipe = lab.dir.0.join("native.sock");
    let calls = Arc::new(AtomicUsize::new(0));
    let native = gateway_host(
        UnixListener::bind(&pipe).unwrap(),
        "gw",
        Arc::clone(&calls),
        GatewayHost::Missing,
        None,
    );
    let transcript = gateway_rollout(&lab, "gw");
    let address = lab.codex_address("gw");
    let mut first = Harnessed::start_desktop(&lab.codex_store, &pipe);
    gateway_idle(&mut first, &lab, "gw", &transcript);
    first.stop();
    std::thread::sleep(Duration::from_millis(1100));
    let mut second = Harnessed::start_desktop(&lab.codex_store, &pipe);
    second.cmd(json!({"cmd":"desktop_frontend","node":node,"channel":lab.socket}));
    lab.publish("gw-unsent", &address, Mode::Message, "unsent marker");
    let mut carrier = CodexQueueCarrier::new(
        Arc::clone(&lab.registry),
        "/absent-helper".into(),
        Duration::from_secs(1),
    )
    .with_desktop_directory(lab.socket.parent().unwrap().into());
    let timing = DispatchTiming::default();
    let report = dispatch_message(&lab.storage, &mut carrier, &address, &now, &timing).unwrap();
    assert!(
        matches!(report, DispatchReport::Sent { state, .. } if state == AttemptState::KnownUnsent),
        "{report:?}"
    );
    native.join().unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 0, "no message call was made");
    let row = gateway_journal(&lab);
    assert!(
        row.get("wake").is_some(),
        "the unchanged proof was given back: {row}"
    );
    assert_eq!(
        row["wake"]["gateway"].as_array().map(Vec::len),
        Some(2),
        "with its committed gateway: {row}"
    );
    second.stop();
}

/// A fresh session in an arbitrary runtime store that no configuration names
/// registers from its own lifecycle hook with no pre-enrollment, is journaled and
/// survives a daemon restart, and every unsound shape is refused before any state
/// changes: a store closed to writers is required (group-writable refused), the
/// store must be a canonical path (a symlink and a non-canonical spelling are
/// refused), the ancestor must carry a product marker (an unmarked process is not
/// a harness), the session id must be a bounded identifier without controls, the
/// event must be a supported lifecycle event, and an equal session id from a
/// second live store is a conflict that leaves the first binding untouched.
#[test]
fn a_fresh_session_in_an_unlisted_runtime_store_registers_from_its_hook() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let lab = Lab::new("dyn");
    let mkdir = |name: &str, mode: u32| {
        let path = lab.dir.0.join(name);
        std::fs::create_dir_all(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path.canonicalize().unwrap()
    };
    let bound = |session: &str| {
        lab.registry
            .lock()
            .unwrap()
            .attest_recipient(&lab.claude_address(session))
            .is_ok()
    };
    let refused = |reply: &serde_json::Value, class: &str| {
        assert!(
            reply["stderr"].as_str().unwrap().contains(class),
            "{class}: {reply}"
        );
    };

    // The positive path: an unlisted, ordinary 0755 store.
    let store = mkdir("dyn-store", 0o755);
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &store);
    let reply = harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "dyn-1"),
    );
    assert_eq!(reply["status"], 0, "{reply}");
    assert!(bound("dyn-1"));
    let journal = lab.socket.with_extension("bindings.json");
    let saved = std::fs::read_to_string(&journal).unwrap();
    assert!(saved.contains("dyn-1") && saved.contains(store.to_str().unwrap()));

    // A cold daemon restart restores the live route from the journal alone.
    let owner = bridge_adapters::server::private_directory(lab.socket.parent().unwrap()).unwrap();
    let mut restarted = bridge_adapters::Registry::new(lab.config.clone(), owner).unwrap();
    let restored = restarted.attach_journal(&journal, now()).unwrap();
    assert!(
        restored
            .iter()
            .any(|a| a.address().native_session_id == "dyn-1"),
        "the live dynamic-store route survives a restart"
    );

    // An equal session id from a second live store is a conflict.
    let second_store = mkdir("dyn-second", 0o755);
    let mut second = Harnessed::start(Harness::CLAUDE_CODE, &second_store);
    refused(
        &second.hook(
            &lab.socket,
            Harness::CLAUDE_CODE,
            hook("SessionStart", "dyn-1"),
        ),
        "conflicting",
    );
    second.stop();

    // Unsound stores and processes.
    let writable = mkdir("dyn-writable", 0o775);
    let mut h = Harnessed::start(Harness::CLAUDE_CODE, &writable);
    refused(
        &h.hook(
            &lab.socket,
            Harness::CLAUDE_CODE,
            hook("SessionStart", "w-1"),
        ),
        "not_evidence",
    );
    h.stop();
    let link = lab.dir.0.join("dyn-link");
    symlink(&store, &link).unwrap();
    let mut h = Harnessed::start(Harness::CLAUDE_CODE, &link);
    refused(
        &h.hook(
            &lab.socket,
            Harness::CLAUDE_CODE,
            hook("SessionStart", "l-1"),
        ),
        "not_evidence",
    );
    h.stop();
    let dotted = store.join("..").join("dyn-store");
    let mut h = Harnessed::start(Harness::CLAUDE_CODE, &dotted);
    refused(
        &h.hook(
            &lab.socket,
            Harness::CLAUDE_CODE,
            hook("SessionStart", "d-1"),
        ),
        "not_evidence",
    );
    h.stop();
    let mut unmarked = Harnessed::start_unmarked(&lab.dir.0.join("plain-tool"), &store);
    refused(
        &unmarked.hook(
            &lab.socket,
            Harness::CLAUDE_CODE,
            hook("SessionStart", "u-1"),
        ),
        "not_evidence",
    );
    unmarked.stop();

    // Bad session ids and unsupported lifecycle events on a good store.
    for session in ["", "a\nb", &"x".repeat(300)] {
        refused(
            &harness.hook(
                &lab.socket,
                Harness::CLAUDE_CODE,
                hook("SessionStart", session),
            ),
            "not_evidence",
        );
    }
    refused(
        &harness.hook(&lab.socket, Harness::CLAUDE_CODE, hook("Bogus", "dyn-2")),
        "not_evidence",
    );
    for session in ["w-1", "l-1", "d-1", "u-1", "dyn-2"] {
        assert!(!bound(session), "{session:?} must not be bound");
    }
    assert!(bound("dyn-1"), "the first binding is untouched");
    harness.stop();
}

/// A configuration that still carries the removed `[[adapters.owner_relays]]`
/// table starts the daemon normally, grants nothing for it and reports it in the
/// daemon log as one explicit `legacy_owner_relays_ignored` migration warning, a legacy profile keeps its established `legacy_profile_migrated` event, and a
/// current configuration logs no such event.
#[test]
fn daemon_logs_legacy_owner_relays_as_ignored_and_a_current_config_does_not() {
    use std::io::Read;
    // `mode`: "owner" (legacy owner_relays), "profile" (legacy profile) or "current".
    let run = |mode: &str| -> String {
        let dir = TempDir::new(mode);
        let channel_dir = dir.0.join("ch");
        bridge_adapters::server::private_directory(&channel_dir).unwrap();
        let channel = channel_dir.join("c.sock");
        let core = dir.0.join("core.sock");
        let config = format!(
            r#"database = "{db}"
socket = "{core}"
[limits]
max_admitted_events = 100
[[grant]]
token = "legacy-log-token-0123456789abcdef"
publisher = "probe-pub"
recipients = ["*"]
kinds = ["bridge.probe"]
modes = ["message"]
policies = ["keep_all"]
[adapters]
channel = "{channel}"
host_id = "{HOST}"
{policy}{owner}"#,
            db = dir.0.join("b.db").display(),
            core = core.display(),
            channel = channel.display(),
            policy = if mode == "profile" {
                "[[adapters.profiles]]\nnamespace = \"claude-lab\"\nharness = \"ClaudeCode\"\nstore = \"/old/store\"\n[[adapters.profiles.executables]]\npath = \"/old/claude\"\nsha256 = \"00\"\nversion = \"1\"\ninject = true\nmessage = true\n"
            } else {
                "[[adapters.harnesses]]\nharness = \"ClaudeCode\"\nnamespace = \"claude-lab\"\ninject = true\nmessage = true\n"
            },
            owner = if mode == "owner" {
                "[[adapters.owner_relays]]\npath = \"/old/native-owner\"\nsha256 = \"00\"\n"
            } else {
                ""
            },
        );
        let config_path = dir.0.join("bridge.toml");
        std::fs::write(&config_path, config).unwrap();
        let mut daemon = spawn_native_daemon(&config_path, std::process::Stdio::piped());
        assert!(eventually(10_000, || channel.exists() && core.exists()));
        daemon.kill().unwrap();
        let mut log = String::new();
        daemon
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut log)
            .unwrap();
        let _ = daemon.wait();
        log
    };
    let legacy = run("owner");
    assert!(
        legacy.contains("\"event\":\"legacy_owner_relays_ignored\""),
        "{legacy}"
    );
    assert!(legacy.contains("1 [[adapters.owner_relays]] entry ignored"));
    assert!(!legacy.contains("legacy_profile_migrated"), "{legacy}");
    // A legacy profile keeps its established event name and does not look like owner_relays.
    let profile = run("profile");
    assert!(
        profile.contains("\"event\":\"legacy_profile_migrated\""),
        "{profile}"
    );
    assert!(
        !profile.contains("legacy_owner_relays_ignored"),
        "{profile}"
    );
    let current = run("current");
    assert!(
        !current.contains("legacy_owner_relays_ignored") && !current.contains("legacy_profile"),
        "{current}"
    );
}

/// Owned subprocess control seeds foreign synthetic owner/store locators without
/// mutating this multithreaded runner's environment. Ordinary and unmarked
/// fixtures must discard ambient capabilities; explicit synthetic owner injection
/// remains exact. No live owner/store path is used or printed.
#[test]
fn fixture_harness_environment_is_isolated() {
    if std::env::var_os("BRIDGE_FIXTURE_ENV_CONTROL").is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                exact_test("fixture_harness_environment_is_isolated").as_str(),
                "--nocapture",
            ])
            .env("BRIDGE_FIXTURE_ENV_CONTROL", "child")
            .env(
                "BRIDGE_NATIVE_OWNER_SOCKET",
                "/ABS/synthetic-foreign-owner.sock",
            )
            .env("CODEX_HOME", "/ABS/synthetic-foreign-codex")
            .env("CLAUDE_CONFIG_DIR", "/ABS/synthetic-foreign-claude")
            .env("OPENCODE_DB", "/ABS/synthetic-foreign-opencode.db")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        return;
    }
    let lab = Lab::new("env");
    for (harness, store, selected) in [
        (Harness::CODEX, &lab.codex_store, "CODEX_HOME"),
        (Harness::CLAUDE_CODE, &lab.claude_store, "CLAUDE_CONFIG_DIR"),
        (Harness::OPENCODE, &lab.opencode_store, "OPENCODE_DB"),
    ] {
        let fixture = Harnessed::start(harness, store);
        let pid = fixture.child.id();
        assert!(
            bridge_adapters::os::process_env_checked(pid, "BRIDGE_NATIVE_OWNER_SOCKET")
                .unwrap()
                .is_none()
        );
        for key in ["CODEX_HOME", "CLAUDE_CONFIG_DIR", "OPENCODE_DB"] {
            let value = bridge_adapters::os::process_env_checked(pid, key).unwrap();
            if key == selected {
                assert!(value.is_some());
            } else {
                assert!(value.is_none(), "foreign product store inherited");
            }
        }
        fixture.stop();
    }
    let unmarked = Harnessed::start_unmarked(&lab.dir.0.join("plain-fixture"), &lab.claude_store);
    assert!(
        bridge_adapters::os::process_env_checked(unmarked.child.id(), "BRIDGE_NATIVE_OWNER_SOCKET")
            .unwrap()
            .is_none()
    );
    assert!(
        bridge_adapters::os::process_env_checked(unmarked.child.id(), "OPENCODE_DB")
            .unwrap()
            .is_none()
    );
    unmarked.stop();
    let explicit = Harnessed::start_with_locator(
        Harness::CODEX,
        &lab.codex_store,
        b"/ABS/synthetic-explicit-owner.sock",
    );
    assert!(
        bridge_adapters::os::process_env_checked(explicit.child.id(), "BRIDGE_NATIVE_OWNER_SOCKET")
            .unwrap()
            .is_some_and(|value| value == "/ABS/synthetic-explicit-owner.sock")
    );
    explicit.stop();
}

/// Exact libtest name of a test defined in this module: integration tests run as
/// modules of the crate's single `it` binary, so the name carries the module path.
fn exact_test(name: &str) -> String {
    match module_path!().split_once("::") {
        Some((_, module)) => format!("{module}::{name}"),
        None => name.to_owned(),
    }
}

/// Claude and Codex fixtures inject urgent work only from their own PostToolUse hooks.
#[test]
fn urgent_messages_reach_claude_and_codex_at_post_tool_use() {
    let lab = Lab::new("urg");
    for (kind, store, address, id) in [
        (
            Harness::CLAUDE_CODE,
            &lab.claude_store,
            lab.claude_address("urgent-claude"),
            "claude",
        ),
        (
            Harness::CODEX,
            &lab.codex_store,
            lab.codex_address("urgent-codex"),
            "codex",
        ),
    ] {
        let session = &address.native_session_id;
        let mut harness = Harnessed::start(kind, store);
        assert_eq!(
            harness.hook(&lab.socket, kind, hook("SessionStart", session))["status"],
            0
        );
        let normal_id = format!("normal-{id}");
        let urgent_id = format!("urgent-{id}");
        lab.publish(&normal_id, &address, Mode::Message, "normal backlog");
        lab.publish_class(
            &urgent_id,
            &address,
            Mode::Message,
            "urgent correction",
            true,
        );
        for event in [
            hook("UserPromptSubmit", session),
            tool_hook("PreToolUse", session, "urgent-call", None),
        ] {
            let reply = harness.hook(&lab.socket, kind, event);
            assert_eq!(reply["stdout"], "", "{reply}");
            assert!(lab.attempt(&urgent_id).is_none());
        }
        let reply = harness.hook(
            &lab.socket,
            kind,
            tool_hook("PostToolUse", session, "urgent-call", None),
        );
        assert!(
            reply["stdout"]
                .as_str()
                .unwrap()
                .contains("urgent correction"),
            "{reply}"
        );
        assert!(
            !reply["stdout"].as_str().unwrap().contains("normal backlog"),
            "{reply}"
        );
        assert!(lab.attempt(&normal_id).is_none());
        assert!(eventually(10_000, || lab.attempt(&urgent_id).is_some_and(
            |attempt| attempt.state == AttemptState::HookSubmitted
        )));
        let again = harness.hook(
            &lab.socket,
            kind,
            tool_hook("PostToolUse", session, "next-call", None),
        );
        assert_eq!(again["stdout"], "");
        harness.stop();
    }
}

/// Starts the real native daemon with one trusted Pull configuration for
/// `harness` under `dir`, returning its guard, channel socket and daemon log.
fn start_real_pull_daemon(
    dir: &TempDir,
    harness: Harness,
    pull_text: &str,
) -> (ChildGuard, std::path::PathBuf, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt;

    let pull_config = dir.0.join("pull.toml");
    std::fs::write(&pull_config, pull_text).unwrap();
    std::fs::set_permissions(&pull_config, std::fs::Permissions::from_mode(0o600)).unwrap();
    let channel_dir = dir.0.join("ch");
    bridge_adapters::server::private_directory(&channel_dir).unwrap();
    let channel = channel_dir.join("c.sock");
    let core = dir.0.join("core.sock");
    let config_path = dir.0.join("bridge.toml");
    let (harness_name, namespace) = if harness == Harness::CODEX {
        ("Codex", "codex-lab")
    } else {
        ("ClaudeCode", "claude-lab")
    };
    let config = format!(
        r#"database = "{db}"
socket = "{core}"
[limits]
max_admitted_events = 10
[pull]
config = "{pull_config}"
[adapters]
channel = "{channel}"
host_id = "{HOST}"
[[adapters.harnesses]]
harness = "{harness_name}"
namespace = "{namespace}"
inject = true
message = true
executable_markers = ["bridge-fixture"]
"#,
        db = dir.0.join("b.db").display(),
        core = core.display(),
        channel = channel.display(),
        pull_config = pull_config.display(),
    );
    std::fs::write(&config_path, config).unwrap();
    let daemon_log = dir.0.join("daemon.log");
    let daemon = spawn_native_daemon(
        &config_path,
        std::process::Stdio::from(std::fs::File::create(&daemon_log).unwrap()),
    );
    let log = || std::fs::read_to_string(&daemon_log).unwrap_or_default();
    assert!(
        eventually(10_000, || {
            log().contains("native_daemon_started") && channel.exists() && core.exists()
        }),
        "{}",
        log()
    );
    (daemon, channel, daemon_log)
}

/// Writes the owned hook wrapper that clears `unset` variables, selects the
/// synthetic HOME/state and runs real `bridge-hook` with Pull generation 12.
fn write_pull_hook_wrapper(
    root: &std::path::Path,
    home: &std::path::Path,
    state: &std::path::Path,
    unset: &[&str],
) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;

    let quote = |text: &str| format!("'{}'", text.replace('\'', "'\\''"));
    let hook_pull = root.join("hook-pull");
    let variables: String = unset.iter().map(|key| format!("{key} ")).collect();
    let script = format!(
        "#!/bin/sh\nunset {variables}\nexport HOME={} XDG_STATE_HOME={}\nexec {} \"$1\" \"$2\" --pull-gen 12\n",
        quote(&home.to_string_lossy()),
        quote(&state.to_string_lossy()),
        quote(&hook_exe().to_string_lossy()),
    );
    std::fs::write(&hook_pull, script).unwrap();
    std::fs::set_permissions(&hook_pull, std::fs::Permissions::from_mode(0o700)).unwrap();
    hook_pull
}

/// Runs the owned real `bridge-hook` wrapper through the fixture harness.
fn run_pull_hook(
    harness: &mut Harnessed,
    hook_pull: &std::path::Path,
    channel: &std::path::Path,
    harness_kind: Harness,
    payload: serde_json::Value,
) -> serde_json::Value {
    harness.cmd(json!({
        "cmd": "hook",
        "bin": hook_pull,
        "socket": channel,
        "harness": harness_kind.as_str(),
        "payload": payload
    }))
}

/// Replaces the lab's real channel with one that serves raw legacy hooks,
/// optionally configured with opt-in Pull; retries the endpoint lock briefly
/// while a concurrently forked fixture child still holds an inherited copy.
fn start_pull_channel(lab: &mut Lab, config: Option<&str>) {
    let custody = Arc::clone(&lab.storage) as Arc<dyn Custody>;
    start_pull_channel_over(lab, config, custody);
}

/// [`start_pull_channel`] with the channel's custody replaced by `custody`.
fn start_pull_channel_over(lab: &mut Lab, config: Option<&str>, custody: Arc<dyn Custody>) {
    lab.channel.take().unwrap().stop();
    let pull = config.map(|text| {
        let uid = bridge_adapters::os::process_facts(std::process::id())
            .and_then(|facts| facts.uid)
            .expect("own uid");
        bridge_adapters::server::pull::PullConfig::parse(text, uid).expect("valid pull config")
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let channel = loop {
        match bridge_adapters::server::ChannelServer::start_with_pull(
            &lab.socket,
            Arc::clone(&lab.registry),
            Arc::clone(&custody),
            DispatchTiming::default(),
            pull.clone(),
        ) {
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            other => break other.expect("channel starts"),
        }
    };
    lab.channel = Some(channel);
}

/// Trusted Pull configuration for the raw channel peer regressions: generation
/// 12 delivers, generation 11 shadows, and one synthetic `memory` producer runs
/// the given executable.
fn pull_peer_config(producer_exe: &str) -> String {
    format!(
        r#"version = 1
deliver_generations = [12]
shadow_generations = [11]
budget_bytes = 8192
[harness.claude-code]
events = ["SessionStart", "UserPromptSubmit"]
host_timeout_ms = {{ SessionStart = 4000, UserPromptSubmit = 4000 }}
[[producer]]
name = "memory"
order = 10
events = ["SessionStart", "UserPromptSubmit"]
fields = ["session_id", "hook_event_name"]
deadline_ms = 1000
max_bytes = 4096
argv.claude-code = ["{producer_exe}", "memory"]
"#
    )
}

/// Copies the current test binary as the marked raw peer executable and writes
/// the shell wrapper the fixture harness runs to re-execute
/// [`pull_raw_channel_peer`] against the test's channel socket.
fn pull_peer_hook(dir: &std::path::Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;

    let peer_bin = dir.join("bridge-fixture-pull-peer");
    std::fs::copy(std::env::current_exe().unwrap(), &peer_bin).unwrap();
    std::fs::set_permissions(&peer_bin, std::fs::Permissions::from_mode(0o700)).unwrap();
    let peer_hook = dir.join("bridge-fixture-pull-hook");
    let shell_quote = |text: &str| format!("'{}'", text.replace('\'', "'\\''"));
    std::fs::write(
        &peer_hook,
        format!(
            "#!/bin/sh\nBRIDGE_TEST_PULL_SOCKET=\"$1\" BRIDGE_TEST_PULL_HARNESS=\"$2\" exec {} --exact {} --nocapture\n",
            shell_quote(peer_bin.to_string_lossy().as_ref()),
            shell_quote(&exact_test("pull_raw_channel_peer")),
        ),
    )
    .unwrap();
    std::fs::set_permissions(&peer_hook, std::fs::Permissions::from_mode(0o700)).unwrap();
    peer_hook
}

/// Runs the owned marked harness's raw channel peer once for `scenario` and
/// returns its recorded first/second replies and flush confirmation.
fn pull_exchange(
    harness: &mut Harnessed,
    lab: &Lab,
    peer_hook: &std::path::Path,
    scenario: serde_json::Value,
) -> serde_json::Value {
    let scenario_path = lab.socket.with_extension("pull-scenario");
    let result_path = lab.socket.with_extension("pull-result");
    std::fs::write(&scenario_path, scenario.to_string()).unwrap();
    let _ = std::fs::remove_file(&result_path);
    let reply = harness.cmd(json!({
        "cmd": "hook",
        "bin": peer_hook,
        "socket": &lab.socket,
        "harness": Harness::CLAUDE_CODE,
        "payload": {},
    }));
    assert_eq!(reply["status"], 0, "{reply}");
    assert!(
        eventually(10_000, || lab
            .channel
            .as_ref()
            .is_some_and(|channel| channel.load() == (0, 0))),
        "the channel exchange did not finish: {reply}"
    );
    serde_json::from_slice(&std::fs::read(&result_path).expect("raw pull peer wrote its result"))
        .expect("raw pull peer result JSON")
}

/// Owned raw wire peer for the pull regression tests: inert in ordinary test
/// runs, and when re-executed by the marked fixture harness under the test's
/// scenario file it drives one hook/plan/complete/flushed exchange, optionally
/// sending byte-identical completion repeats or a conflicting completion in the
/// confirmation slot before the matching flush, and records the exact replies
/// without a model or native session.
#[test]
fn pull_raw_channel_peer() {
    let Some(socket) = std::env::var_os("BRIDGE_TEST_PULL_SOCKET") else {
        return;
    };
    let socket = std::path::PathBuf::from(socket);
    let harness = std::env::var("BRIDGE_TEST_PULL_HARNESS").expect("harness name");
    let scenario: serde_json::Value = serde_json::from_slice(
        &std::fs::read(socket.with_extension("pull-scenario")).expect("scenario file"),
    )
    .expect("scenario JSON");
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;

    let mut stream = UnixStream::connect(&socket).expect("connect channel");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut request = json!({
        "op": "hook",
        "harness": harness,
        "payload": scenario["payload"],
    });
    if let Some(generation) = scenario.get("offer").and_then(serde_json::Value::as_u64) {
        request["pull"] = json!({"v": 1, "gen": generation});
    }
    writeln!(stream, "{request}").expect("request write");
    stream.flush().expect("request flush");
    let mut reader = BufReader::new(stream.try_clone().expect("reader clone"));
    let mut line = String::new();
    reader.read_line(&mut line).expect("response read");
    let first: serde_json::Value = serde_json::from_str(&line).expect("response JSON");
    let mut second = serde_json::Value::Null;
    let mut flushed = false;
    let mut extra = Vec::new();
    if first["result"] == "pull_plan" && scenario["complete"].as_bool().unwrap_or(true) {
        let pulls = first["pulls"].as_array().expect("plan pulls");
        assert_eq!(pulls.len(), 1, "expected one synthetic producer: {first}");
        let pull = &pulls[0];
        let items: Vec<serde_json::Value> = scenario["items"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|text| json!({"kind": "memory.brief", "text": text}))
            .collect();
        let mut reply = json!({
            "protocol": "bridge.pull.v1",
            "request_id": pull["request"]["request_id"],
            "status": scenario["status"].as_str().unwrap_or("ok"),
            "items": items,
            "diag": {"code": "ok", "ms": 1},
        });
        if let Some(cookie) = scenario.get("cookie") {
            reply["cookie"] = cookie.clone();
        }
        let complete = json!({
            "op": "pull_complete",
            "event_key": first["event_key"],
            "results": [{"producer": pull["producer"], "ms": 1, "reply": reply}],
        });
        let complete_line = complete.to_string();
        writeln!(stream, "{complete_line}").expect("complete write");
        stream.flush().expect("complete flush");
        line.clear();
        reader.read_line(&mut line).expect("reply read");
        second = serde_json::from_str(&line).expect("reply JSON");
        if scenario["hold"].as_bool().unwrap_or(false) {
            std::fs::write(socket.with_extension("pull-held"), second.to_string())
                .expect("held marker");
            line.clear();
            let _ = reader.read_line(&mut line);
        }
        if second["result"] == "inject" && scenario["flush"].as_bool().unwrap_or(false) {
            // Byte-identical repeats on the same connection occupy the
            // confirmation slot before the hook's matching `flushed`.
            for _ in 0..scenario["repeats"].as_u64().unwrap_or(0) {
                let _ = writeln!(stream, "{complete_line}").and_then(|()| stream.flush());
            }
            // A conflicting completion changes the reply bytes while naming the
            // same event and producer.
            if scenario["conflict"].as_bool().unwrap_or(false) {
                let mut conflict = complete.clone();
                conflict["results"][0]["reply"]["cookie"] = json!("conflicting-cookie");
                let _ = writeln!(stream, "{conflict}").and_then(|()| stream.flush());
            }
            let sent = writeln!(
                stream,
                "{}",
                json!({"op": "flushed", "digest": second["digest"]})
            )
            .and_then(|()| stream.flush());
            flushed = sent.is_ok();
            // The server closes only after recording the outcome and cookie,
            // and sends no reply to repeated or conflicting completions.
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if !line.trim().is_empty() {
                            extra.push(line.trim().to_string());
                        }
                    }
                }
            }
        }
    }
    // A daemon without Pull replies at once; confirm that push reply.
    if first["result"] == "inject" && scenario["flush"].as_bool().unwrap_or(false) {
        writeln!(
            stream,
            "{}",
            json!({"op": "flushed", "digest": first["digest"]})
        )
        .and_then(|()| stream.flush())
        .expect("flushed write");
        flushed = true;
        line.clear();
        let _ = reader.read_line(&mut line);
    }
    let result = json!({
        "first": first,
        "second": second,
        "flushed": flushed,
        "extra": extra,
    });
    std::fs::write(socket.with_extension("pull-result"), result.to_string()).expect("result write");
}

/// Real channel Pull regression: a synthetic SessionStart memory item and its
/// cookie become visible after a verified flush and report `same_context` on
/// the next prompt; shadow plans omit `last_delivered`, unconfirmed replies and
/// abandoned plans leave the stored cookie untouched; a pull item and a real
/// push frame share one flushed envelope with the exact separator; a no-offer
/// hook and a daemon without Pull stay on the ordinary channel reply.
#[test]
fn pull_channel_commits_session_start_cookie_only_after_verified_flush() {
    let mut lab = Lab::new("pull");
    let producer_exe = std::fs::canonicalize("/usr/bin/env")
        .unwrap()
        .to_string_lossy()
        .into_owned();
    start_pull_channel(&mut lab, Some(&pull_peer_config(&producer_exe)));
    let peer_hook = pull_peer_hook(&lab.dir.0);
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    let session = "ses-pull";
    let address = lab.claude_address(session).to_canonical_string();
    let payload =
        |event: &str| json!({"hook_event_name": event, "session_id": session, "cwd": "/ignored"});
    let mut exchange =
        |scenario: serde_json::Value| pull_exchange(&mut harness, &lab, &peer_hook, scenario);

    // SessionStart delivery: the memory item is printed and only the matching
    // flushed confirmation commits its cookie.
    let delivered = exchange(json!({
        "payload": payload("SessionStart"),
        "offer": 12,
        "complete": true,
        "status": "ok",
        "items": ["remembered brief"],
        "cookie": "m1",
        "flush": true,
    }));
    assert_eq!(delivered["first"]["result"], "pull_plan", "{delivered}");
    let pulls = delivered["first"]["pulls"].as_array().unwrap();
    assert_eq!(pulls.len(), 1, "{delivered}");
    assert_eq!(pulls[0]["producer"], "memory");
    assert_eq!(pulls[0]["fields"], json!(["session_id", "hook_event_name"]));
    assert_eq!(pulls[0]["argv"], json!([producer_exe.as_str(), "memory"]));
    let request = &pulls[0]["request"];
    assert_eq!(request["protocol"], "bridge.pull.v1");
    assert_eq!(request["mode"], "deliver");
    assert_eq!(request["event"]["name"], "SessionStart");
    assert_eq!(request["actor"]["address"], address);
    assert_eq!(request["actor"]["harness"], "claude-code");
    assert_eq!(request["actor"]["role"], "root");
    assert!(request.get("last_delivered").is_none(), "{request}");
    let generation = request["actor"]["context_gen"].clone();
    assert_eq!(delivered["second"]["result"], "inject", "{delivered}");
    assert_eq!(delivered["flushed"], true, "{delivered}");
    let stdout: serde_json::Value =
        serde_json::from_str(delivered["second"]["stdout"].as_str().unwrap()).unwrap();
    assert_eq!(
        stdout["hookSpecificOutput"]["hookEventName"],
        "SessionStart"
    );
    assert_eq!(
        stdout["hookSpecificOutput"]["additionalContext"],
        "remembered brief"
    );

    // The next prompt reports the committed cookie in the same context.
    let same = exchange(json!({
        "payload": payload("UserPromptSubmit"),
        "offer": 12,
        "complete": true,
        "status": "empty",
    }));
    assert_eq!(same["first"]["result"], "pull_plan", "{same}");
    let request = &same["first"]["pulls"][0]["request"];
    assert_eq!(request["event"]["name"], "UserPromptSubmit");
    assert_eq!(request["mode"], "deliver");
    assert_eq!(request["actor"]["context_gen"], generation);
    assert_eq!(request["last_delivered"]["cookie"], "m1");
    assert_eq!(request["last_delivered"]["same_context"], true);
    assert_eq!(same["second"]["result"], "ok", "{same}");
    assert_eq!(same["flushed"], false);

    // A shadow plan uses its separate history: it discloses no deliver
    // `last_delivered`, delivers nothing and cannot replace the stored cookie.
    let shadow = exchange(json!({
        "payload": payload("UserPromptSubmit"),
        "offer": 11,
        "complete": true,
        "status": "ok",
        "items": ["shadow text"],
        "cookie": "shadow-cookie",
    }));
    assert_eq!(shadow["first"]["result"], "pull_plan", "{shadow}");
    let request = &shadow["first"]["pulls"][0]["request"];
    assert_eq!(request["mode"], "shadow");
    assert!(
        request.get("last_delivered").is_none(),
        "shadow plan must omit the deliver last_delivered: {request}"
    );
    assert_eq!(shadow["second"]["result"], "ok", "{shadow}");
    assert_eq!(shadow["flushed"], false);
    // The deliver probe independently confirms the cookie survived the shadow
    // exchange in the same context.
    let probe = exchange(json!({
        "payload": payload("UserPromptSubmit"),
        "offer": 12,
        "complete": true,
        "status": "empty",
    }));
    assert_eq!(probe["first"]["result"], "pull_plan", "{probe}");
    assert_eq!(probe["first"]["pulls"][0]["request"]["mode"], "deliver");
    assert_eq!(
        probe["first"]["pulls"][0]["request"]["last_delivered"]["cookie"],
        "m1"
    );
    assert_eq!(
        probe["first"]["pulls"][0]["request"]["last_delivered"]["same_context"],
        true
    );

    // An item delivered without the matching flush stores nothing.
    let unflushed = exchange(json!({
        "payload": payload("UserPromptSubmit"),
        "offer": 12,
        "complete": true,
        "status": "ok",
        "items": ["unflushed text"],
        "cookie": "unflushed-cookie",
        "flush": false,
    }));
    assert_eq!(unflushed["first"]["result"], "pull_plan", "{unflushed}");
    assert_eq!(unflushed["second"]["result"], "inject", "{unflushed}");
    assert_eq!(unflushed["flushed"], false);
    let stdout: serde_json::Value =
        serde_json::from_str(unflushed["second"]["stdout"].as_str().unwrap()).unwrap();
    assert_eq!(
        stdout["hookSpecificOutput"]["additionalContext"],
        "unflushed text"
    );
    let probe = exchange(json!({
        "payload": payload("UserPromptSubmit"),
        "offer": 12,
        "complete": true,
        "status": "empty",
    }));
    assert_eq!(probe["first"]["result"], "pull_plan", "{probe}");
    assert_eq!(
        probe["first"]["pulls"][0]["request"]["last_delivered"]["cookie"],
        "m1"
    );
    assert_eq!(
        probe["first"]["pulls"][0]["request"]["last_delivered"]["same_context"],
        true
    );

    // A plan the hook never completes is abandoned and stores nothing.
    let abandoned = exchange(json!({
        "payload": payload("UserPromptSubmit"),
        "offer": 12,
        "complete": false,
    }));
    assert_eq!(abandoned["first"]["result"], "pull_plan", "{abandoned}");
    assert_eq!(
        abandoned["first"]["pulls"][0]["request"]["last_delivered"]["cookie"],
        "m1"
    );
    assert_eq!(abandoned["second"], serde_json::Value::Null);
    assert_eq!(abandoned["flushed"], false);
    let probe = exchange(json!({
        "payload": payload("UserPromptSubmit"),
        "offer": 12,
        "complete": true,
        "status": "empty",
    }));
    assert_eq!(probe["first"]["result"], "pull_plan", "{probe}");
    assert_eq!(
        probe["first"]["pulls"][0]["request"]["last_delivered"]["cookie"],
        "m1"
    );
    assert_eq!(
        probe["first"]["pulls"][0]["request"]["last_delivered"]["same_context"],
        true
    );

    // Positive no-offer control: the same hook without an offer keeps the
    // ordinary channel reply and leaves the cookie in place.
    let plain = exchange(json!({
        "payload": payload("UserPromptSubmit"),
    }));
    assert_eq!(plain["first"]["result"], "ok", "{plain}");
    assert_eq!(plain["second"], serde_json::Value::Null);
    assert_eq!(plain["flushed"], false);
    let probe = exchange(json!({
        "payload": payload("UserPromptSubmit"),
        "offer": 12,
        "complete": true,
        "status": "empty",
    }));
    assert_eq!(probe["first"]["result"], "pull_plan", "{probe}");
    assert_eq!(
        probe["first"]["pulls"][0]["request"]["last_delivered"]["cookie"],
        "m1"
    );
    assert_eq!(
        probe["first"]["pulls"][0]["request"]["last_delivered"]["same_context"],
        true
    );

    // Positive combined control: one hook reply carries the pull item ahead of
    // a real push frame in one envelope, with the exact blank-line separator;
    // its matching flush settles the push attempt and commits the new cookie.
    let event = "evt-combined";
    let target = lab.claude_address(session);
    lab.publish(event, &target, Mode::Inject, "combined push payload");
    assert!(lab.attempt(event).is_none());
    let combined = exchange(json!({
        "payload": payload("UserPromptSubmit"),
        "offer": 12,
        "complete": true,
        "status": "ok",
        "items": ["combined pull item"],
        "cookie": "combined-cookie",
        "flush": true,
    }));
    assert_eq!(combined["first"]["result"], "pull_plan", "{combined}");
    assert_eq!(
        combined["first"]["pulls"][0]["request"]["last_delivered"]["cookie"],
        "m1"
    );
    assert_eq!(combined["second"]["result"], "inject", "{combined}");
    assert_eq!(combined["flushed"], true, "{combined}");
    let raw = combined["second"]["stdout"].as_str().unwrap();
    assert!(!raw.contains('\n'), "one JSON envelope line: {raw}");
    let stdout: serde_json::Value = serde_json::from_str(raw).unwrap();
    assert_eq!(stdout.as_object().unwrap().len(), 1, "{stdout}");
    assert_eq!(
        stdout["hookSpecificOutput"].as_object().unwrap().len(),
        2,
        "{stdout}"
    );
    assert_eq!(
        stdout["hookSpecificOutput"]["hookEventName"],
        "UserPromptSubmit"
    );
    let attempt = lab.attempt(event).expect("push frame attempt");
    let push = attempt.recipient_text();
    assert!(push.contains("combined push payload"), "{push}");
    let expected = format!("combined pull item\n\n{push}");
    assert_eq!(
        stdout["hookSpecificOutput"]["additionalContext"],
        expected.as_str()
    );
    assert_eq!(attempt.state, AttemptState::HookSubmitted);
    let probe = exchange(json!({
        "payload": payload("UserPromptSubmit"),
        "offer": 12,
        "complete": true,
        "status": "empty",
    }));
    assert_eq!(probe["first"]["result"], "pull_plan", "{probe}");
    assert_eq!(
        probe["first"]["pulls"][0]["request"]["last_delivered"]["cookie"],
        "combined-cookie"
    );
    assert_eq!(
        probe["first"]["pulls"][0]["request"]["last_delivered"]["same_context"],
        true
    );
    assert_eq!(probe["second"]["result"], "ok", "{probe}");

    // Positive old-daemon control: without a Pull configuration the same
    // offered hook is served as an ordinary hook and receives no plan.
    start_pull_channel(&mut lab, None);
    let old = pull_exchange(
        &mut harness,
        &lab,
        &peer_hook,
        json!({
            "payload": payload("UserPromptSubmit"),
            "offer": 12,
            "complete": true,
            "status": "ok",
            "items": ["never delivered"],
            "cookie": "old-cookie",
        }),
    );
    assert_eq!(old["first"]["result"], "ok", "{old}");
    assert_eq!(old["second"], serde_json::Value::Null);
    assert_eq!(old["flushed"], false);
    harness.stop();
}

/// Same-connection Pull completion replay: after one accepted completion, two
/// byte-identical repeats before the matching flush are consumed with no second
/// reply, Push drain, or cookie effect; a conflicting completion or a third
/// repeat is rejected as an unknown hand-off, leaves the previous cookie, and
/// is never retried.
#[test]
fn pull_complete_repeats_do_not_repeat_effects_and_conflicts_are_rejected() {
    let mut lab = Lab::new("pr");
    let producer_exe = std::fs::canonicalize("/usr/bin/env")
        .unwrap()
        .to_string_lossy()
        .into_owned();
    start_pull_channel(&mut lab, Some(&pull_peer_config(&producer_exe)));
    let peer_hook = pull_peer_hook(&lab.dir.0);
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    let session = "ses-pull-replay";
    let address = lab.claude_address(session).to_canonical_string();
    let payload =
        |event: &str| json!({"hook_event_name": event, "session_id": session, "cwd": "/ignored"});
    let mut exchange =
        |scenario: serde_json::Value| pull_exchange(&mut harness, &lab, &peer_hook, scenario);

    // Establish the session binding and the first committed cookie.
    let started = exchange(json!({
        "payload": payload("SessionStart"),
        "offer": 12,
        "complete": true,
        "status": "ok",
        "items": ["initial brief"],
        "cookie": "m1",
        "flush": true,
    }));
    assert_eq!(started["first"]["result"], "pull_plan", "{started}");
    assert_eq!(
        started["first"]["pulls"][0]["request"]["actor"]["address"],
        address
    );
    assert_eq!(started["second"]["result"], "inject", "{started}");
    assert_eq!(started["flushed"], true, "{started}");

    // Positive: the accepted completion is followed by two byte-identical
    // repeats on the same connection before the matching flush.
    let event = "evt-replay";
    let target = lab.claude_address(session);
    lab.publish(event, &target, Mode::Inject, "replay push payload");
    assert!(lab.attempt(event).is_none());
    let replay = exchange(json!({
        "payload": payload("UserPromptSubmit"),
        "offer": 12,
        "complete": true,
        "status": "ok",
        "items": ["replay pull item"],
        "cookie": "replay-cookie",
        "repeats": 2,
        "flush": true,
    }));
    assert_eq!(replay["first"]["result"], "pull_plan", "{replay}");
    assert_eq!(
        replay["first"]["pulls"][0]["request"]["last_delivered"]["cookie"],
        "m1"
    );
    assert_eq!(replay["second"]["result"], "inject", "{replay}");
    assert_eq!(replay["flushed"], true, "{replay}");
    assert_eq!(replay["extra"], json!([]), "{replay}");
    let raw = replay["second"]["stdout"].as_str().unwrap();
    assert!(!raw.contains('\n'), "one JSON envelope line: {raw}");
    let stdout: serde_json::Value = serde_json::from_str(raw).unwrap();
    assert_eq!(stdout.as_object().unwrap().len(), 1, "{stdout}");
    assert_eq!(
        stdout["hookSpecificOutput"].as_object().unwrap().len(),
        2,
        "{stdout}"
    );
    assert_eq!(
        stdout["hookSpecificOutput"]["hookEventName"],
        "UserPromptSubmit"
    );
    let attempt = lab.attempt(event).expect("push frame attempt");
    let push = attempt.recipient_text();
    assert!(push.contains("replay push payload"), "{push}");
    let expected = format!("replay pull item\n\n{push}");
    let context = stdout["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert_eq!(context, expected.as_str());
    assert_eq!(context.matches("replay push payload").count(), 1);
    assert_eq!(attempt.state, AttemptState::HookSubmitted);
    let evidence = lab
        .storage
        .lock()
        .unwrap()
        .delivery_evidence(PUBLISHER, event)
        .unwrap()
        .unwrap();
    assert_eq!(
        evidence.delivery,
        bridge_core::recovery::DeliveryState::HookSubmitted
    );
    assert_eq!(evidence.attempts_made, 1);
    let emitted: Vec<_> = evidence
        .tiers
        .iter()
        .filter(|entry| entry.tier == bridge_core::recovery::EvidenceTier::HookEmitted)
        .map(|entry| entry.attempt_seq)
        .collect();
    assert_eq!(emitted, [attempt.fence.attempt_seq]);

    // The next prompt reports the cookie committed by that one matching flush.
    let probe = exchange(json!({
        "payload": payload("UserPromptSubmit"),
        "offer": 12,
        "complete": true,
        "status": "empty",
    }));
    assert_eq!(probe["first"]["result"], "pull_plan", "{probe}");
    assert_eq!(
        probe["first"]["pulls"][0]["request"]["last_delivered"]["cookie"],
        "replay-cookie"
    );
    assert_eq!(
        probe["first"]["pulls"][0]["request"]["last_delivered"]["same_context"],
        true
    );
    assert_eq!(probe["second"]["result"], "ok", "{probe}");
    assert_eq!(probe["flushed"], false);
    assert_eq!(lab.attempt(event).unwrap().fence, attempt.fence);
    assert_eq!(
        lab.storage
            .lock()
            .unwrap()
            .delivery_evidence(PUBLISHER, event)
            .unwrap()
            .unwrap()
            .attempts_made,
        1
    );

    // Negative: a conflicting completion and a third byte-identical repeat are
    // both rejected as confirmations: one envelope, unknown hand-off, no cookie
    // commit, and no retry of the uncertain Push effect.
    for (event, conflict, repeats, cookie, push_payload) in [
        (
            "evt-conflict",
            true,
            0,
            "conflict-cookie",
            "conflict push payload",
        ),
        (
            "evt-third-repeat",
            false,
            3,
            "third-cookie",
            "third push payload",
        ),
    ] {
        lab.publish(event, &target, Mode::Inject, push_payload);
        assert!(lab.attempt(event).is_none());
        let rejected = exchange(json!({
            "payload": payload("UserPromptSubmit"),
            "offer": 12,
            "complete": true,
            "status": "ok",
            "items": ["rejected pull item"],
            "cookie": cookie,
            "conflict": conflict,
            "repeats": repeats,
            "flush": true,
        }));
        assert_eq!(rejected["first"]["result"], "pull_plan", "{rejected}");
        assert_eq!(
            rejected["first"]["pulls"][0]["request"]["last_delivered"]["cookie"],
            "replay-cookie"
        );
        assert_eq!(rejected["second"]["result"], "inject", "{rejected}");
        assert_eq!(rejected["extra"], json!([]), "{rejected}");
        let raw = rejected["second"]["stdout"].as_str().unwrap();
        assert!(!raw.contains('\n'), "one JSON envelope line: {raw}");
        let stdout: serde_json::Value = serde_json::from_str(raw).unwrap();
        assert_eq!(stdout.as_object().unwrap().len(), 1, "{stdout}");
        let attempt = lab.attempt(event).expect("push frame attempt");
        let push = attempt.recipient_text();
        let expected = format!("rejected pull item\n\n{push}");
        let context = stdout["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap();
        assert_eq!(context, expected.as_str());
        assert_eq!(context.matches(push_payload).count(), 1);
        assert!(eventually(10_000, || lab.attempt(event).is_some_and(
            |attempt| attempt.state == AttemptState::OutcomeUnknown
        )));
        let evidence = lab
            .storage
            .lock()
            .unwrap()
            .delivery_evidence(PUBLISHER, event)
            .unwrap()
            .unwrap();
        assert_eq!(
            evidence.delivery,
            bridge_core::recovery::DeliveryState::Review
        );
        assert_eq!(evidence.attempts_made, 1);
        let probe = exchange(json!({
            "payload": payload("UserPromptSubmit"),
            "offer": 12,
            "complete": true,
            "status": "empty",
        }));
        assert_eq!(probe["first"]["result"], "pull_plan", "{probe}");
        assert_eq!(
            probe["first"]["pulls"][0]["request"]["last_delivered"]["cookie"],
            "replay-cookie"
        );
        assert_eq!(probe["second"]["result"], "ok", "{probe}");
        assert_eq!(lab.attempt(event).unwrap().fence, attempt.fence);
        assert_eq!(
            lab.attempt(event).unwrap().state,
            AttemptState::OutcomeUnknown
        );
    }
    harness.stop();
}

/// Real `bridge-hook --pull-gen` with a real daemon and synthetic executable
/// producer: the first hook receives the producer item in a combined flushed
/// reply and the next hook deduplicates through `same_context`; a plain hook
/// keeps ordinary push behavior, a disabled producer and a daemon without Pull
/// never run the producer.
#[test]
fn real_daemon_pull_gen_runs_synthetic_producer_and_dedups_after_flush() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("pd");
    std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    let store = dir.0.join("store");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&store)
        .unwrap();
    let shell_quote = |text: &str| format!("'{}'", text.replace('\'', "'\\''"));
    let write_exec = |path: &std::path::Path, text: &str| {
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    };
    let producer_log = dir.0.join("producer.log");
    let disabled_marker = dir.0.join("disabled-ran");
    let producer = dir.0.join("synthetic-producer");
    write_exec(
        &producer,
        &r#"#!/bin/sh
IFS= read -r line || exit 1
printf '%s\n' "$line" >> @LOG@
rest=${line#*'"request_id":"'}
id=${rest%%'"'*}
case "$line" in
  *'"last_delivered":'*'"same_context":true'*)
    printf '{"protocol":"bridge.pull.v1","request_id":"%s","status":"empty","diag":{"code":"ok","ms":1}}\n' "$id"
    ;;
  *)
    printf '{"protocol":"bridge.pull.v1","request_id":"%s","status":"ok","items":[{"kind":"memory.brief","text":"synthetic memory context"}],"cookie":"synthetic-cookie","diag":{"code":"ok","ms":1}}\n' "$id"
    ;;
esac
"#
        .replace("@LOG@", &shell_quote(&producer_log.to_string_lossy())),
    );
    let disabled = dir.0.join("synthetic-disabled");
    write_exec(
        &disabled,
        &format!(
            "#!/bin/sh\nprintf 'ran\\n' > {}\n",
            shell_quote(&disabled_marker.to_string_lossy())
        ),
    );
    let pull_config = dir.0.join("pull.toml");
    let pull_text = format!(
        r#"version = 1
deliver_generations = [12]
budget_bytes = 8192
[harness.claude-code]
events = ["UserPromptSubmit"]
host_timeout_ms = {{ UserPromptSubmit = 4000 }}
[[producer]]
name = "memory"
order = 10
events = ["UserPromptSubmit"]
fields = ["session_id", "hook_event_name"]
deadline_ms = 1000
max_bytes = 4096
argv.claude-code = ["{producer}"]
[[producer]]
name = "disabled-memory"
order = 20
events = ["UserPromptSubmit"]
fields = ["session_id"]
deadline_ms = 1000
max_bytes = 4096
enabled = false
argv.claude-code = ["{disabled}"]
"#,
        producer = producer.display(),
        disabled = disabled.display(),
    );
    std::fs::write(&pull_config, pull_text).unwrap();
    std::fs::set_permissions(&pull_config, std::fs::Permissions::from_mode(0o600)).unwrap();
    let session = "ses-real-pull";
    let address = NativeAddress::new(HOST, Harness::CLAUDE_CODE, "claude-lab", session)
        .unwrap()
        .to_canonical_string();
    let token = "synthetic-pull-daemon-token-0001";
    let token_file = dir.0.join("publisher.token");
    std::fs::write(&token_file, token).unwrap();
    std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let channel_dir = dir.0.join("ch");
    bridge_adapters::server::private_directory(&channel_dir).unwrap();
    let channel = channel_dir.join("c.sock");
    let core = dir.0.join("core.sock");
    let config_path = dir.0.join("bridge.toml");
    let config = format!(
        r#"database = "{db}"
socket = "{core}"
[limits]
max_admitted_events = 100
[[grant]]
token = "{token}"
publisher = "synthetic-pull"
recipients = ["{address}"]
kinds = ["bridge.probe"]
modes = ["inject"]
policies = ["keep_all"]
[pull]
config = "{pull_config}"
[adapters]
channel = "{channel}"
host_id = "{HOST}"
[[adapters.harnesses]]
harness = "ClaudeCode"
namespace = "claude-lab"
inject = true
message = true
executable_markers = ["bridge-fixture"]
"#,
        db = dir.0.join("b.db").display(),
        core = core.display(),
        channel = channel.display(),
        pull_config = pull_config.display(),
    );
    std::fs::write(&config_path, config).unwrap();
    let daemon_log = dir.0.join("daemon.log");
    let mut daemon = spawn_native_daemon(
        &config_path,
        std::process::Stdio::from(std::fs::File::create(&daemon_log).unwrap()),
    );
    let log = || std::fs::read_to_string(&daemon_log).unwrap_or_default();
    assert!(
        eventually(10_000, || {
            log().contains("native_daemon_started") && channel.exists() && core.exists()
        }),
        "{}",
        log()
    );
    let hook_pull = dir.0.join("hook-pull");
    write_exec(
        &hook_pull,
        &format!(
            "#!/bin/sh\nexec {} \"$1\" \"$2\" --pull-gen 12\n",
            shell_quote(&hook_exe().to_string_lossy())
        ),
    );
    let publish = |event_id: &str, payload: &str| {
        let output = std::process::Command::new(fixture_exe())
            .args([
                "publish",
                core.to_str().unwrap(),
                token_file.to_str().unwrap(),
                &address,
                "inject",
                event_id,
                payload,
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "publish failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(response.get("Published").is_some(), "{response}");
    };
    let push_submitted = |event_id: &str| {
        let output = std::process::Command::new(fixture_exe())
            .args([
                "status",
                core.to_str().unwrap(),
                token_file.to_str().unwrap(),
                event_id,
            ])
            .output()
            .unwrap();
        output.status.success()
            && serde_json::from_slice::<serde_json::Value>(&output.stdout)
                .ok()
                .is_some_and(|value| value["Status"]["delivery"]["delivery"] == "hook_submitted")
    };
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &store);
    let started = harness.hook(
        &channel,
        Harness::CLAUDE_CODE,
        hook("SessionStart", session),
    );
    assert_eq!(started["status"], 0, "{started}");
    assert_eq!(started["stdout"], "", "{started}");

    publish("evt-real-push", "synthetic push payload");
    let first = harness.cmd(json!({
        "cmd": "hook",
        "bin": hook_pull,
        "socket": &channel,
        "harness": Harness::CLAUDE_CODE.as_str(),
        "payload": hook("UserPromptSubmit", session),
    }));
    assert_eq!(first["status"], 0, "{first}");
    let first_out: serde_json::Value =
        serde_json::from_str(first["stdout"].as_str().unwrap().trim()).unwrap();
    let context = first_out["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(
        context.starts_with("synthetic memory context\n\n"),
        "{context}"
    );
    assert!(context.contains("synthetic push payload"), "{context}");
    assert!(!context.contains("disabled"), "{context}");
    assert!(
        eventually(10_000, || push_submitted("evt-real-push")),
        "{}",
        log()
    );
    std::thread::sleep(Duration::from_millis(50));
    let second = harness.cmd(json!({
        "cmd": "hook",
        "bin": hook_pull,
        "socket": &channel,
        "harness": Harness::CLAUDE_CODE.as_str(),
        "payload": hook("UserPromptSubmit", session),
    }));
    assert_eq!(second["status"], 0, "{second}");
    assert_eq!(second["stdout"], "", "deduplicated after flush: {second}");
    let requests: Vec<serde_json::Value> = std::fs::read_to_string(&producer_log)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(requests.len(), 2, "{requests:?}");
    for request in &requests {
        assert_eq!(request["protocol"], "bridge.pull.v1");
        assert_eq!(request["mode"], "deliver");
        assert_eq!(request["event"]["name"], "UserPromptSubmit");
        assert_eq!(request["actor"]["address"], address);
        assert_eq!(request["actor"]["harness"], "claude-code");
        assert_eq!(request["actor"]["role"], "root");
        assert_eq!(request["native"]["session_id"], session);
        assert_eq!(request["native"]["hook_event_name"], "UserPromptSubmit");
    }
    assert!(requests[0].get("last_delivered").is_none(), "{requests:?}");
    assert_eq!(requests[1]["last_delivered"]["cookie"], "synthetic-cookie");
    assert_eq!(requests[1]["last_delivered"]["same_context"], true);
    assert_eq!(
        requests[0]["actor"]["context_gen"],
        requests[1]["actor"]["context_gen"]
    );

    publish("evt-plain-push", "plain push payload");
    let plain = harness.hook(
        &channel,
        Harness::CLAUDE_CODE,
        hook("UserPromptSubmit", session),
    );
    assert_eq!(plain["status"], 0, "{plain}");
    let plain_out: serde_json::Value =
        serde_json::from_str(plain["stdout"].as_str().unwrap().trim()).unwrap();
    let plain_context = plain_out["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(
        plain_context.contains("plain push payload"),
        "{plain_context}"
    );
    assert!(
        !plain_context.contains("synthetic memory context"),
        "{plain_context}"
    );
    assert_eq!(
        std::fs::read_to_string(&producer_log)
            .unwrap()
            .lines()
            .count(),
        2
    );
    assert!(
        eventually(10_000, || push_submitted("evt-plain-push")),
        "{}",
        log()
    );
    assert!(!disabled_marker.exists(), "a disabled producer ran");

    std::process::Command::new("kill")
        .args(["-TERM", &daemon.id().to_string()])
        .status()
        .unwrap();
    assert!(daemon.wait().unwrap().success(), "{}", log());

    let channel_dir2 = dir.0.join("ch2");
    bridge_adapters::server::private_directory(&channel_dir2).unwrap();
    let channel2 = channel_dir2.join("c.sock");
    let core2 = dir.0.join("core2.sock");
    let config_path2 = dir.0.join("bridge2.toml");
    let config2 = format!(
        r#"database = "{db}"
socket = "{core}"
[limits]
max_admitted_events = 10
[adapters]
channel = "{channel}"
host_id = "{HOST}"
[[adapters.harnesses]]
harness = "ClaudeCode"
namespace = "claude-lab"
inject = true
message = true
executable_markers = ["bridge-fixture"]
"#,
        db = dir.0.join("b2.db").display(),
        core = core2.display(),
        channel = channel2.display(),
    );
    std::fs::write(&config_path2, config2).unwrap();
    let daemon_log2 = dir.0.join("daemon2.log");
    let mut daemon2 = spawn_native_daemon(
        &config_path2,
        std::process::Stdio::from(std::fs::File::create(&daemon_log2).unwrap()),
    );
    let log2 = || std::fs::read_to_string(&daemon_log2).unwrap_or_default();
    assert!(
        eventually(10_000, || {
            log2().contains("native_daemon_started") && channel2.exists() && core2.exists()
        }),
        "{}",
        log2()
    );
    let started2 = harness.hook(
        &channel2,
        Harness::CLAUDE_CODE,
        hook("SessionStart", session),
    );
    assert_eq!(started2["status"], 0, "{started2}");
    let disabled_path = harness.cmd(json!({
        "cmd": "hook",
        "bin": hook_pull,
        "socket": &channel2,
        "harness": Harness::CLAUDE_CODE.as_str(),
        "payload": hook("UserPromptSubmit", session),
    }));
    assert_eq!(disabled_path["status"], 0, "{disabled_path}");
    assert_eq!(disabled_path["stdout"], "", "{disabled_path}");
    assert_eq!(
        std::fs::read_to_string(&producer_log)
            .unwrap()
            .lines()
            .count(),
        2
    );
    assert!(!disabled_marker.exists(), "a disabled producer ran");
    std::process::Command::new("kill")
        .args(["-TERM", &daemon2.id().to_string()])
        .status()
        .unwrap();
    assert!(daemon2.wait().unwrap().success(), "{}", log2());
    harness.stop();
}

/// Opt-in cross-binary acceptance: the real Memory CLI answers a primary
/// `SessionStart` through Bridge Pull, its synthetic task marker matches the
/// legacy isolated brief exactly, and neither a plain hook nor a request without
/// `native.cwd` falls back to direct or producer-directory context.
#[test]
#[ignore = "requires explicit BRIDGE_TEST_MEMORY absolute candidate path"]
fn real_memory_cli_primary_session_start_matches_legacy_brief() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};

    const IDENTITY: [&str; 8] = [
        "AGENT_RUN_LAUNCH_ID",
        "AGENT_RUN_AGENT_ID",
        "AGENT_RUN_EXECUTION_ID",
        "AGENT_BRIDGE_SESSION_ID",
        "BRIDGE_SESSION_ID",
        "CLAUDE_CODE_SESSION_ID",
        "CLAUDE_SESSION_ID",
        "AGENT_MEMORY_CONFIG",
    ];
    const TASK_MARKER: &str = "Synthetic Bridge pull acceptance task";

    let memory = std::env::var_os("BRIDGE_TEST_MEMORY")
        .expect("BRIDGE_TEST_MEMORY absolute candidate path required for ignored test");
    let memory = std::path::PathBuf::from(memory);
    assert!(memory.is_absolute(), "BRIDGE_TEST_MEMORY must be absolute");
    let memory = memory.canonicalize().expect("BRIDGE_TEST_MEMORY exists");

    let dir = TempDir::new("pm");
    std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    let private = |name: &str| {
        let path = dir.0.join(name);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        path
    };
    let synthetic_home = private("home");
    let setup_state = private("setup-state");
    let bridge_state = private("bridge-state");
    let legacy_state = private("legacy-state");
    let legacy_search_state = private("legacy-search-state");
    let legacy_grep_state = private("legacy-grep-state");
    let socket_dir = private("memory-socket");
    let store = private("store");
    let workspace = private("atlas");
    let service = dir.0.join("service.toml");
    std::fs::write(&service, "").unwrap();
    let git = |args: &[&str]| {
        let status = Command::new("git")
            .current_dir(&workspace)
            .args([
                "-c",
                "user.name=Memory Test",
                "-c",
                "user.email=memory@example.test",
                "-c",
                "core.hooksPath=/dev/null",
            ])
            .args(args)
            .status()
            .expect("git starts");
        assert!(status.success(), "git {args:?} must succeed");
    };
    git(&["init", "-q", "-b", "main"]);
    let shell_quote = |text: &str| format!("'{}'", text.replace('\'', "'\\''"));
    let memory_cmd = |cwd: &std::path::Path, state: &std::path::Path| {
        let mut command = Command::new(&memory);
        command
            .current_dir(cwd)
            .arg("--service-config")
            .arg(&service)
            .env("HOME", &synthetic_home)
            .env("XDG_STATE_HOME", state)
            .env("AGENT_MEMORY_HERMETIC", "1");
        for key in IDENTITY {
            command.env_remove(key);
        }
        command
    };
    let memory_hook =
        |state: &std::path::Path, args: &[&str], input: &serde_json::Value| -> serde_json::Value {
            let mut command = memory_cmd(&workspace, state);
            command
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = command.spawn().expect("legacy Memory hook starts");
            child
                .stdin
                .take()
                .unwrap()
                .write_all(input.to_string().as_bytes())
                .unwrap();
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "legacy Memory hook failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(output.stderr.is_empty());
            serde_json::from_slice(&output.stdout).expect("legacy Memory hook JSON")
        };

    let init = memory_cmd(&workspace, &setup_state)
        .arg("init")
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "memory init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    std::fs::create_dir(workspace.join("src")).unwrap();
    std::fs::write(
        workspace.join("src/lib.rs"),
        "pub fn evaluate() {}\npub const LIMIT: u32 = 8;\n",
    )
    .unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "Add fixture"]);
    git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    let build = memory_cmd(&workspace, &setup_state)
        .args(["build", "--bm25"])
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "memory build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    let socket = socket_dir.join("s");
    let mut resident_command = memory_cmd(&workspace, &setup_state);
    resident_command
        .args(["serve", "--refresh-seconds", "1", "--socket"])
        .arg(&socket)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let resident = ChildGuard::spawn(resident_command);
    assert!(
        eventually(10_000, || socket.exists()),
        "Memory resident socket did not appear"
    );
    let mut mcp_command = memory_cmd(&workspace, &setup_state);
    mcp_command
        .args(["mcp", "--structured", "--socket"])
        .arg(&socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut mcp = ChildGuard::spawn(mcp_command);
    let added = {
        let mut input = mcp.stdin.take().expect("MCP stdin");
        let mut output = BufReader::new(mcp.stdout.take().expect("MCP stdout"));
        let mut id = 0_u64;
        let mut send =
            |method: &str, params: serde_json::Value, reply: bool| -> serde_json::Value {
                let request = if reply {
                    id += 1;
                    json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
                } else {
                    json!({"jsonrpc":"2.0","method":method,"params":params})
                };
                writeln!(input, "{request}").unwrap();
                input.flush().unwrap();
                if !reply {
                    return serde_json::Value::Null;
                }
                let mut line = String::new();
                output.read_line(&mut line).unwrap();
                let response: serde_json::Value =
                    serde_json::from_str(&line).expect("MCP response JSON");
                assert_eq!(response["id"], id, "{response}");
                response
            };
        let initialized = send(
            "initialize",
            json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "bridge-pull-acceptance", "version": "1"}
            }),
            true,
        );
        assert!(initialized.get("result").is_some(), "{initialized}");
        send("notifications/initialized", json!({}), false);
        send(
            "tools/call",
            json!({
                "name": "memory_note_add",
                "arguments": {
                    "category": "task",
                    "title": TASK_MARKER,
                    "body": "Synthetic task marker for the Bridge Pull acceptance.",
                    "fields": {"status": "in_progress"}
                }
            }),
            true,
        )
    };
    assert_ne!(added["result"]["isError"], true, "{added}");
    assert_eq!(
        added["result"]["structuredContent"]["action"], "added",
        "{added}"
    );
    drop(mcp);
    drop(resident);

    let session = "ses-memory-pull";
    let grep_session = "ses-memory-grep-first";
    let cwd = workspace.to_string_lossy().into_owned();
    let legacy_envelope = memory_hook(
        &legacy_state,
        &["hook", "context", "--host", "claude"],
        &json!({
            "cwd": cwd,
            "session_id": session,
            "hook_event_name": "SessionStart",
            "source": "startup",
            "prompt": "synthetic prompt with no model"
        }),
    );
    assert_eq!(
        legacy_envelope["hookSpecificOutput"]["hookEventName"],
        "SessionStart"
    );
    let legacy_context = legacy_envelope["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("legacy brief context");
    assert!(legacy_context.contains(TASK_MARKER), "{legacy_context}");
    let legacy_search_envelope = memory_hook(
        &legacy_search_state,
        &["hook", "search", "--host", "claude"],
        &json!({
            "cwd": cwd,
            "session_id": session,
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "rg -n 'fn evaluate' src"}
        }),
    );
    assert_eq!(
        legacy_search_envelope["hookSpecificOutput"]["hookEventName"],
        "PreToolUse"
    );
    let legacy_hint = legacy_search_envelope["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("legacy search hint")
        .to_owned();
    assert!(legacy_hint.starts_with("Memory · atlas:"), "{legacy_hint}");
    assert!(legacy_hint.contains("memory_search"), "{legacy_hint}");
    let legacy_grep_envelope = memory_hook(
        &legacy_grep_state,
        &["hook", "search", "--host", "claude"],
        &json!({
            "cwd": cwd,
            "session_id": grep_session,
            "hook_event_name": "PreToolUse",
            "tool_name": "Grep",
            "tool_input": {"pattern": "LIMIT", "path": "src/lib.rs", "output_mode": "content"}
        }),
    );
    assert_eq!(
        legacy_grep_envelope["hookSpecificOutput"]["hookEventName"],
        "PreToolUse"
    );
    let legacy_grep_hint = legacy_grep_envelope["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("legacy Grep search hint")
        .to_owned();
    assert!(
        legacy_grep_hint.starts_with("Memory · atlas:"),
        "{legacy_grep_hint}"
    );
    assert!(
        legacy_grep_hint.contains("memory_search"),
        "{legacy_grep_hint}"
    );
    assert!(
        legacy_grep_hint.contains("memory_show"),
        "{legacy_grep_hint}"
    );

    let pull_config = dir.0.join("pull.toml");
    let pull_text = format!(
        r#"version = 1
deliver_generations = [12]
budget_bytes = 16384
[harness.claude-code]
events = ["SessionStart", "PreToolUse"]
host_timeout_ms = {{ SessionStart = 6500, PreToolUse = 6500 }}
[[producer]]
name = "memory"
order = 10
events = ["SessionStart"]
fields = ["session_id", "hook_event_name", "cwd", "source"]
deadline_ms = 2500
max_bytes = 16384
argv.claude-code = ["{memory}", "--service-config", "{service}", "hook", "bridge-pull", "--host", "claude"]
[[producer]]
name = "search"
order = 20
events = ["PreToolUse"]
roles = ["root"]
tool_projection = "search_v1"
tools.claude-code = ["Bash", "Grep"]
fields = ["session_id", "hook_event_name", "cwd", "tool_name", "agent_id", "agent_transcript_path"]
deadline_ms = 2500
max_bytes = 16384
argv.claude-code = ["{memory}", "--service-config", "{service}", "hook", "bridge-pull", "--host", "claude"]
"#,
        memory = memory.display(),
        service = service.display(),
    );
    std::fs::write(&pull_config, pull_text).unwrap();
    std::fs::set_permissions(&pull_config, std::fs::Permissions::from_mode(0o600)).unwrap();
    let channel_dir = dir.0.join("ch");
    bridge_adapters::server::private_directory(&channel_dir).unwrap();
    let channel = channel_dir.join("c.sock");
    let core = dir.0.join("core.sock");
    let config_path = dir.0.join("bridge.toml");
    let config = format!(
        r#"database = "{db}"
socket = "{core}"
[limits]
max_admitted_events = 10
[pull]
config = "{pull_config}"
[adapters]
channel = "{channel}"
host_id = "{HOST}"
[[adapters.harnesses]]
harness = "ClaudeCode"
namespace = "claude-lab"
inject = true
message = true
executable_markers = ["bridge-fixture"]
"#,
        db = dir.0.join("b.db").display(),
        core = core.display(),
        channel = channel.display(),
        pull_config = pull_config.display(),
    );
    std::fs::write(&config_path, config).unwrap();
    let daemon_log = dir.0.join("daemon.log");
    let mut daemon = spawn_native_daemon(
        &config_path,
        Stdio::from(std::fs::File::create(&daemon_log).unwrap()),
    );
    let log = || std::fs::read_to_string(&daemon_log).unwrap_or_default();
    assert!(
        eventually(10_000, || {
            log().contains("native_daemon_started") && channel.exists() && core.exists()
        }),
        "{}",
        log()
    );
    let hook_pull = dir.0.join("hook-pull");
    let unset: String = IDENTITY
        .iter()
        .map(|key| format!("{key} "))
        .collect::<String>();
    let script = format!(
        "#!/bin/sh\nunset {unset}\nexport HOME={} XDG_STATE_HOME={} AGENT_MEMORY_HERMETIC=1\nexec {} \"$1\" \"$2\" --pull-gen 12\n",
        shell_quote(&synthetic_home.to_string_lossy()),
        shell_quote(&bridge_state.to_string_lossy()),
        shell_quote(&hook_exe().to_string_lossy()),
    );
    std::fs::write(&hook_pull, script).unwrap();
    std::fs::set_permissions(&hook_pull, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &store);
    let first = harness.cmd(json!({
        "cmd": "hook",
        "bin": &hook_pull,
        "socket": &channel,
        "harness": Harness::CLAUDE_CODE.as_str(),
        "payload": {
            "hook_event_name": "SessionStart",
            "session_id": session,
            "cwd": cwd,
            "source": "startup"
        }
    }));
    assert_eq!(first["status"], 0, "{first}");
    let first_stdout = first["stdout"].as_str().unwrap().trim_end();
    assert!(!first_stdout.contains('\n'), "one envelope: {first_stdout}");
    let primary: serde_json::Value = serde_json::from_str(first_stdout).unwrap();
    assert_eq!(primary.as_object().unwrap().len(), 1, "{primary}");
    assert_eq!(
        primary["hookSpecificOutput"]["hookEventName"], "SessionStart",
        "{primary}"
    );
    let context = primary["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("primary brief context");
    assert!(context.contains(TASK_MARKER), "{context}");
    assert!(
        context.contains("Project memory brief — atlas"),
        "{context}"
    );
    assert_eq!(context, legacy_context, "primary pull differs from legacy");

    let plain = harness.hook(
        &channel,
        Harness::CLAUDE_CODE,
        json!({
            "hook_event_name": "SessionStart",
            "session_id": "ses-plain-no-fallback",
            "cwd": cwd,
            "source": "startup"
        }),
    );
    assert_eq!(plain["status"], 0, "{plain}");
    assert_eq!(plain["stdout"], "", "no direct fallback: {plain}");

    let no_cwd = harness.cmd(json!({
        "cmd": "hook",
        "bin": &hook_pull,
        "socket": &channel,
        "harness": Harness::CLAUDE_CODE.as_str(),
        "payload": {
            "hook_event_name": "SessionStart",
            "session_id": "ses-no-cwd-fallback",
            "source": "startup"
        }
    }));
    assert_eq!(no_cwd["status"], 0, "{no_cwd}");
    assert_eq!(no_cwd["stdout"], "", "no cwd fallback: {no_cwd}");
    assert!(
        eventually(5_000, || log().contains("\"code\":\"unavailable\"")),
        "{}",
        log()
    );

    let nudge_payload = |tool: &str, call: &str, input: serde_json::Value| {
        json!({
            "hook_event_name": "PreToolUse",
            "session_id": session,
            "cwd": cwd,
            "tool_use_id": call,
            "tool_name": tool,
            "tool_input": input
        })
    };
    let grep_command = json!({"command": "rg -n 'fn evaluate' src"});
    let first_nudge = harness.cmd(json!({
        "cmd": "hook",
        "bin": &hook_pull,
        "socket": &channel,
        "harness": Harness::CLAUDE_CODE.as_str(),
        "payload": nudge_payload("Bash", "call-bash-nudge", grep_command.clone())
    }));
    assert_eq!(first_nudge["status"], 0, "{first_nudge}");
    let nudge_stdout = first_nudge["stdout"].as_str().unwrap().trim_end();
    assert!(!nudge_stdout.contains('\n'), "one envelope: {nudge_stdout}");
    let nudge_envelope: serde_json::Value = serde_json::from_str(nudge_stdout).unwrap();
    assert_eq!(
        nudge_envelope.as_object().unwrap().len(),
        1,
        "{nudge_envelope}"
    );
    assert_eq!(
        nudge_envelope["hookSpecificOutput"]["hookEventName"], "PreToolUse",
        "{nudge_envelope}"
    );
    let hint = nudge_envelope["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("projected hint");
    assert!(hint.contains("Memory · atlas:"), "{hint}");
    assert!(hint.contains("memory_search"), "{hint}");
    assert_eq!(
        hint, legacy_hint,
        "projected hint differs from legacy search"
    );
    std::thread::sleep(Duration::from_millis(100));
    let repeat = harness.cmd(json!({
        "cmd": "hook",
        "bin": &hook_pull,
        "socket": &channel,
        "harness": Harness::CLAUDE_CODE.as_str(),
        "payload": nudge_payload(
            "Grep",
            "call-grep-nudge",
            json!({"pattern": "LIMIT", "path": "src/lib.rs", "output_mode": "content"})
        )
    }));
    assert_eq!(repeat["status"], 0, "{repeat}");
    assert_eq!(
        repeat["stdout"], "",
        "other tool must stay suppressed: {repeat}"
    );
    let pull_codes = || -> Vec<String> {
        log()
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|value| {
                value["event"] == "PreToolUse"
                    && value["producer"] == "search"
                    && value.get("code").is_some()
            })
            .filter_map(|value| value["code"].as_str().map(str::to_owned))
            .collect()
    };
    assert!(
        eventually(5_000, || {
            pull_codes().iter().map(String::as_str).collect::<Vec<_>>() == ["ok", "empty"]
        }),
        "{}",
        log()
    );

    let grep_bound = harness.hook(
        &channel,
        Harness::CLAUDE_CODE,
        json!({
            "hook_event_name": "SessionStart",
            "session_id": grep_session,
            "cwd": cwd,
            "source": "startup"
        }),
    );
    assert_eq!(grep_bound["status"], 0, "{grep_bound}");
    assert_eq!(grep_bound["stdout"], "", "{grep_bound}");
    let first_grep = harness.cmd(json!({
        "cmd": "hook",
        "bin": &hook_pull,
        "socket": &channel,
        "harness": Harness::CLAUDE_CODE.as_str(),
        "payload": {
            "hook_event_name": "PreToolUse",
            "session_id": grep_session,
            "cwd": cwd,
            "tool_use_id": "call-grep-first",
            "tool_name": "Grep",
            "tool_input": {"pattern": "LIMIT", "path": "src/lib.rs", "output_mode": "content"}
        }
    }));
    assert_eq!(first_grep["status"], 0, "{first_grep}");
    let grep_stdout = first_grep["stdout"].as_str().unwrap().trim_end();
    assert!(!grep_stdout.contains('\n'), "one envelope: {grep_stdout}");
    let grep_envelope: serde_json::Value = serde_json::from_str(grep_stdout).unwrap();
    assert_eq!(
        grep_envelope.as_object().unwrap().len(),
        1,
        "{grep_envelope}"
    );
    assert_eq!(
        grep_envelope["hookSpecificOutput"]["hookEventName"], "PreToolUse",
        "{grep_envelope}"
    );
    let grep_hint = grep_envelope["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("projected Grep hint");
    assert!(grep_hint.contains("Memory · atlas:"), "{grep_hint}");
    assert!(grep_hint.contains("memory_search"), "{grep_hint}");
    assert_eq!(
        grep_hint, legacy_grep_hint,
        "projected Grep hint differs from legacy search"
    );
    std::thread::sleep(Duration::from_millis(100));
    let grep_repeat = harness.cmd(json!({
        "cmd": "hook",
        "bin": &hook_pull,
        "socket": &channel,
        "harness": Harness::CLAUDE_CODE.as_str(),
        "payload": {
            "hook_event_name": "PreToolUse",
            "session_id": grep_session,
            "cwd": cwd,
            "tool_use_id": "call-bash-after-grep",
            "tool_name": "Bash",
            "tool_input": grep_command.clone()
        }
    }));
    assert_eq!(grep_repeat["status"], 0, "{grep_repeat}");
    assert_eq!(
        grep_repeat["stdout"], "",
        "Bash must stay suppressed after Grep: {grep_repeat}"
    );
    assert!(
        eventually(5_000, || {
            pull_codes().iter().map(String::as_str).collect::<Vec<_>>()
                == ["ok", "empty", "ok", "empty"]
        }),
        "{}",
        log()
    );

    let negative_session = "ses-memory-negative";
    let bound = harness.hook(
        &channel,
        Harness::CLAUDE_CODE,
        json!({
            "hook_event_name": "SessionStart",
            "session_id": negative_session,
            "cwd": cwd,
            "source": "startup"
        }),
    );
    assert_eq!(bound["status"], 0, "{bound}");
    assert_eq!(bound["stdout"], "", "{bound}");
    let negative_payload = |extra: serde_json::Value| {
        let mut payload = json!({
            "hook_event_name": "PreToolUse",
            "session_id": negative_session,
            "cwd": cwd,
            "tool_use_id": "call-negative",
            "tool_name": "Bash",
            "tool_input": grep_command.clone()
        });
        for (key, value) in extra.as_object().unwrap() {
            payload[key] = value.clone();
        }
        payload
    };
    for extra in [
        json!({"tool_use_id": "call-missing", "tool_input": {}}),
        json!({"tool_use_id": "call-invalid", "tool_input": {"command": 7}}),
        json!({"tool_use_id": "   "}),
        json!({"tool_use_id": "call-child", "agent_id": "child-1"}),
        json!({"tool_use_id": "call-child-transcript", "agent_transcript_path": "/synthetic/child.jsonl"}),
    ] {
        let reply = harness.cmd(json!({
            "cmd": "hook",
            "bin": &hook_pull,
            "socket": &channel,
            "harness": Harness::CLAUDE_CODE.as_str(),
            "payload": negative_payload(extra)
        }));
        assert_eq!(reply["status"], 0, "{reply}");
        let stdout = reply["stdout"].as_str().unwrap_or_default().trim();
        if !stdout.is_empty() {
            let value: serde_json::Value =
                serde_json::from_str(stdout).unwrap_or(serde_json::Value::Null);
            assert!(
                value.get("hookSpecificOutput").is_none(),
                "unexpected hook output: {reply}"
            );
        }
        assert!(!stdout.contains("Memory · atlas:"), "{reply}");
        assert!(!stdout.contains("memory_search"), "{reply}");
    }

    std::process::Command::new("kill")
        .args(["-TERM", &daemon.id().to_string()])
        .status()
        .unwrap();
    assert!(daemon.wait().unwrap().success(), "{}", log());
    harness.stop();
}

/// Opt-in cross-binary acceptance: the real agent-quota hook bridge-pull
/// answers primary `UserPromptSubmit` through real Bridge Pull with an isolated
/// synthetic quota socket, then proves flushed suppression, changed-quota
/// delivery, one outage notice, and recovery.
#[test]
#[ignore = "requires explicit BRIDGE_TEST_QUOTA absolute candidate path"]
fn real_quota_cli_prompt_submit_delivers_suppresses_outage_and_recovers() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::os::unix::net::UnixListener;

    const IDENTITY: [&str; 9] = [
        "AGENT_RUN_LAUNCH_ID",
        "AGENT_RUN_AGENT_ID",
        "AGENT_RUN_EXECUTION_ID",
        "AGENT_BRIDGE_SESSION_ID",
        "BRIDGE_SESSION_ID",
        "CLAUDE_CODE_SESSION_ID",
        "CLAUDE_SESSION_ID",
        "AGENT_QUOTA_SOCKET",
        "AGENT_QUOTA_HOME",
    ];
    const SESSION: &str = "ses-quota-pull";

    let quota = std::env::var_os("BRIDGE_TEST_QUOTA")
        .expect("BRIDGE_TEST_QUOTA absolute candidate path required for ignored test");
    let quota = std::path::PathBuf::from(quota);
    assert!(quota.is_absolute(), "BRIDGE_TEST_QUOTA must be absolute");
    let quota = quota.canonicalize().expect("BRIDGE_TEST_QUOTA exists");

    let dir = TempDir::new("pq");
    std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    let private = |name: &str| {
        let path = dir.0.join(name);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        path
    };
    let synthetic_home = private("home");
    let quota_state = private("quota-state");
    let store = private("store");
    let socket = dir.0.join("q.sock");
    let pace_reply = |remaining: f64| {
        let window = json!({
            "window": "five_hour", "label": "5h", "scope": "shared",
            "pace_state": "steady", "reason_code": "on_pace",
            "remaining_percent": remaining, "effective_remaining_percent": remaining,
            "reserve_adjusted": false, "last_remaining_percent": remaining,
            "reset_at": 2000.0, "observed_at": 990.0, "valid_until": 1900.0,
            "period_seconds": 18000.0, "period_basis": "standard", "time_share": 0.1,
            "even_remaining_percent": 10.0, "pace_ratio": remaining / 10.0,
            "surplus_pp": remaining - 10.0, "burn_percent_per_hour": null,
            "projected_left_pp": null, "projection_status": "insufficient_history",
            "decision_basis": "balance_only", "runout_at": null, "base_score": 1.0
        });
        json!({
            "version": 1,
            "result": {
                "schema_version": 1, "pace_policy_version": 1,
                "source_epoch": "e", "revision": 1, "config_revision": "c",
                "priority_revision": 0, "evaluated_at": 1000.0, "reevaluate_at": 1300.0,
                "coverage": {"state": "complete", "incomplete": false},
                "providers": [{
                    "provider": "codex", "score": 1.0, "pace_state": "steady",
                    "eligibility": "eligible",
                    "models": [{
                        "model": "gpt", "native_model": "gpt", "pace_state": "steady",
                        "eligibility": "eligible", "reason_code": "on_pace",
                        "base_score": 1.0, "effective_multiplier": 1.0,
                        "effective_score": 1.0, "binding_window": window.clone(),
                        "valid_until": 1300.0, "reserve": null, "priority_expires_at": null,
                        "evidence": "fresh", "newest_observed_at": 990.0,
                        "windows": [window]
                    }]
                }]
            }
        })
    };
    let bind_quota = || {
        let listener = UnixListener::bind(&socket).expect("synthetic quota bind");
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        listener
    };
    let serve_quota = |listener: UnixListener, replies: Vec<serde_json::Value>| {
        std::thread::spawn(move || {
            for reply in replies {
                let (mut stream, _) = listener.accept().expect("synthetic quota accept");
                let mut line = String::new();
                BufReader::new(stream.try_clone().expect("quota stream clone"))
                    .read_line(&mut line)
                    .expect("synthetic quota request read");
                let request: serde_json::Value =
                    serde_json::from_str(&line).expect("synthetic quota request JSON");
                assert_eq!(request["version"], 1, "{request}");
                assert_eq!(request["method"], "pace_capacity", "{request}");
                writeln!(stream, "{reply}").expect("synthetic quota reply write");
                stream.flush().expect("synthetic quota reply flush");
            }
        })
    };
    let join_quota = |handle: std::thread::JoinHandle<()>| {
        if let Err(panic) = handle.join() {
            std::panic::resume_unwind(panic);
        }
    };
    let pull_text = format!(
        r#"version = 1
deliver_generations = [12]
budget_bytes = 8192
[harness.claude-code]
events = ["UserPromptSubmit"]
host_timeout_ms = {{ UserPromptSubmit = 4000 }}
[[producer]]
name = "quota"
order = 10
events = ["UserPromptSubmit"]
roles = ["root"]
fields = ["session_id", "hook_event_name"]
deadline_ms = 1000
max_bytes = 4096
argv.claude-code = ["{quota}", "hook", "bridge-pull", "--host", "claude", "--socket", "{socket}"]
"#,
        quota = quota.display(),
        socket = socket.display(),
    );
    let (mut daemon, channel, daemon_log) =
        start_real_pull_daemon(&dir, Harness::CLAUDE_CODE, &pull_text);
    let log = || std::fs::read_to_string(&daemon_log).unwrap_or_default();
    let hook_pull = write_pull_hook_wrapper(&dir.0, &synthetic_home, &quota_state, &IDENTITY);
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &store);
    let bound = harness.hook(
        &channel,
        Harness::CLAUDE_CODE,
        hook("SessionStart", SESSION),
    );
    assert_eq!(bound["status"], 0, "{bound}");
    assert_eq!(bound["stdout"], "", "{bound}");
    let mut pull = |payload: serde_json::Value| {
        harness.cmd(json!({
            "cmd": "hook",
            "bin": &hook_pull,
            "socket": &channel,
            "harness": Harness::CLAUDE_CODE.as_str(),
            "payload": payload
        }))
    };
    let context = |reply: &serde_json::Value| -> String {
        assert_eq!(reply["status"], 0, "{reply}");
        let stdout = reply["stdout"].as_str().unwrap_or_default().trim_end();
        assert!(!stdout.contains('\n'), "one envelope: {stdout}");
        let envelope: serde_json::Value =
            serde_json::from_str(stdout).expect("quota hook envelope JSON");
        assert_eq!(envelope.as_object().unwrap().len(), 1, "{envelope}");
        assert_eq!(
            envelope["hookSpecificOutput"]["hookEventName"], "UserPromptSubmit",
            "{envelope}"
        );
        envelope["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .expect("quota context")
            .to_owned()
    };

    let server = serve_quota(
        bind_quota(),
        vec![
            pace_reply(63.0),
            pace_reply(63.0),
            pace_reply(70.0),
            pace_reply(70.0),
        ],
    );
    let first = pull(hook("UserPromptSubmit", SESSION));
    let first_context = context(&first);
    assert!(first_context.contains("steady 5h 63%"), "{first_context}");
    std::thread::sleep(Duration::from_millis(100));
    let suppressed = pull(hook("UserPromptSubmit", SESSION));
    assert_eq!(suppressed["status"], 0, "{suppressed}");
    assert_eq!(
        suppressed["stdout"], "",
        "suppressed after verified flush: {suppressed}"
    );
    let changed = pull(hook("UserPromptSubmit", SESSION));
    let changed_context = context(&changed);
    assert!(
        changed_context.contains("steady 5h 70%"),
        "{changed_context}"
    );
    std::thread::sleep(Duration::from_millis(100));
    let changed_suppressed = pull(hook("UserPromptSubmit", SESSION));
    assert_eq!(changed_suppressed["status"], 0, "{changed_suppressed}");
    assert_eq!(
        changed_suppressed["stdout"], "",
        "changed quota repeats suppressed: {changed_suppressed}"
    );
    join_quota(server);
    std::fs::remove_file(&socket).unwrap();

    let outage = pull(hook("UserPromptSubmit", SESSION));
    let outage_context = context(&outage);
    assert!(
        outage_context.starts_with("Quota unavailable since "),
        "{outage_context}"
    );
    assert!(
        outage_context.ends_with('Z') && !outage_context.contains('\n'),
        "{outage_context}"
    );
    std::thread::sleep(Duration::from_millis(100));
    let outage_suppressed = pull(hook("UserPromptSubmit", SESSION));
    assert_eq!(outage_suppressed["status"], 0, "{outage_suppressed}");
    assert_eq!(
        outage_suppressed["stdout"], "",
        "outage repeats suppressed: {outage_suppressed}"
    );

    let server = serve_quota(bind_quota(), vec![pace_reply(70.0)]);
    let recovered = pull(hook("UserPromptSubmit", SESSION));
    let recovered_context = context(&recovered);
    assert!(
        recovered_context.contains("steady 5h 70%"),
        "{recovered_context}"
    );
    join_quota(server);
    let pull_codes = || -> Vec<String> {
        log()
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|value| {
                value["event"] == "UserPromptSubmit"
                    && value["producer"] == "quota"
                    && value.get("code").is_some()
            })
            .filter_map(|value| value["code"].as_str().map(str::to_owned))
            .collect()
    };
    assert!(
        eventually(5_000, || {
            pull_codes().iter().map(String::as_str).collect::<Vec<_>>()
                == ["ok", "empty", "ok", "empty", "ok", "empty", "ok"]
        }),
        "{}",
        log()
    );
    std::process::Command::new("kill")
        .args(["-TERM", &daemon.id().to_string()])
        .status()
        .unwrap();
    assert!(daemon.wait().unwrap().success(), "{}", log());
    harness.stop();
}

/// Run-owned opt-in cross-binary acceptance: real `agent-run --home` answers
/// active root `UserPromptSubmit` context through real Bridge Pull, the first
/// context names the active agent and is suppressed after verified flush, a
/// root context reset re-emits it, and the pass marker prints only on success.
#[test]
#[ignore = "requires Run-owned BRIDGE_TEST_RUN synthetic active-agent fixture"]
fn real_run_cli_context_via_pull() {
    use std::os::unix::fs::PermissionsExt;

    const IDENTITY: [&str; 12] = [
        "AGENT_RUN_HOME",
        "AGENT_RUN_CONTEXT_TEST_BINARY",
        "AGENT_RUN_LAUNCH_ID",
        "AGENT_RUN_AGENT_ID",
        "AGENT_RUN_EXECUTION_ID",
        "AGENT_RUN_WORKER_TOKEN",
        "AGENT_RUN_SYSTEM_WRITER_SOCKET",
        "AGENT_RUN_SYSTEM_OPERATOR_SOCKET",
        "AGENT_BRIDGE_SESSION_ID",
        "BRIDGE_SESSION_ID",
        "CLAUDE_CODE_SESSION_ID",
        "CLAUDE_SESSION_ID",
    ];
    let run = std::env::var_os("BRIDGE_TEST_RUN")
        .expect("BRIDGE_TEST_RUN absolute candidate path required for ignored test");
    let run = std::path::PathBuf::from(run);
    assert!(run.is_absolute(), "BRIDGE_TEST_RUN must be absolute");
    let run = run.canonicalize().expect("BRIDGE_TEST_RUN exists");
    let run_home = std::env::var_os("BRIDGE_TEST_RUN_HOME")
        .expect("BRIDGE_TEST_RUN_HOME absolute synthetic home required");
    let run_home = std::path::PathBuf::from(run_home);
    assert!(
        run_home.is_absolute(),
        "BRIDGE_TEST_RUN_HOME must be absolute"
    );
    let run_home = run_home
        .canonicalize()
        .expect("BRIDGE_TEST_RUN_HOME exists");
    assert!(
        run_home.is_dir(),
        "BRIDGE_TEST_RUN_HOME must be a directory"
    );
    let session =
        std::env::var("BRIDGE_TEST_RUN_SESSION").expect("BRIDGE_TEST_RUN_SESSION required");
    assert!(
        !session.trim().is_empty(),
        "BRIDGE_TEST_RUN_SESSION must be nonempty"
    );
    let agent = std::env::var("BRIDGE_TEST_RUN_AGENT").expect("BRIDGE_TEST_RUN_AGENT required");
    assert!(
        !agent.trim().is_empty(),
        "BRIDGE_TEST_RUN_AGENT must be nonempty"
    );
    let harness_name =
        std::env::var("BRIDGE_TEST_RUN_HARNESS").expect("BRIDGE_TEST_RUN_HARNESS required");
    let (harness_kind, transport) = match harness_name.as_str() {
        "claude-code" => (Harness::CLAUDE_CODE, "claude_uds"),
        "codex" => (Harness::CODEX, "codex_queue"),
        other => panic!("BRIDGE_TEST_RUN_HARNESS must be claude-code or codex, got {other}"),
    };

    let dir = TempDir::new("pr");
    std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    let private = |name: &str| {
        let path = dir.0.join(name);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        path
    };
    let synthetic_home = private("home");
    let run_state = private("run-state");
    let store = private("store");
    let harness_key = harness_kind.as_str();
    let pull_text = format!(
        r#"version = 1
deliver_generations = [12]
budget_bytes = 16384
[harness.{harness_key}]
events = ["UserPromptSubmit"]
host_timeout_ms = {{ UserPromptSubmit = 6500 }}
[[producer]]
name = "run"
order = 10
events = ["UserPromptSubmit"]
roles = ["root"]
fields = ["session_id", "hook_event_name"]
deadline_ms = 2500
max_bytes = 16384
argv.{harness_key} = ["{run}", "--home", "{home}", "hook", "bridge-pull", "--transport", "{transport}"]
"#,
        run = run.display(),
        home = run_home.display(),
    );
    let (mut daemon, channel, daemon_log) = start_real_pull_daemon(&dir, harness_kind, &pull_text);
    let log = || std::fs::read_to_string(&daemon_log).unwrap_or_default();
    let hook_pull = write_pull_hook_wrapper(&dir.0, &synthetic_home, &run_state, &IDENTITY);
    let mut harness = Harnessed::start(harness_kind, &store);
    let bound = harness.hook(
        &channel,
        harness_kind,
        hook("SessionStart", session.as_str()),
    );
    assert_eq!(bound["status"], 0, "{bound}");
    assert_eq!(bound["stdout"], "", "{bound}");
    let context = |reply: &serde_json::Value| -> String {
        assert_eq!(reply["status"], 0, "{reply}");
        let stdout = reply["stdout"].as_str().unwrap_or_default().trim_end();
        assert!(!stdout.contains('\n'), "one envelope: {stdout}");
        let envelope: serde_json::Value =
            serde_json::from_str(stdout).expect("Run hook envelope JSON");
        assert_eq!(envelope.as_object().unwrap().len(), 1, "{envelope}");
        assert_eq!(
            envelope["hookSpecificOutput"]["hookEventName"], "UserPromptSubmit",
            "{envelope}"
        );
        envelope["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .expect("Run context")
            .to_owned()
    };

    let first = run_pull_hook(
        &mut harness,
        &hook_pull,
        &channel,
        harness_kind,
        hook("UserPromptSubmit", session.as_str()),
    );
    let first_context = context(&first);
    assert!(
        first_context.contains("Active agents (1)"),
        "{first_context}"
    );
    assert!(first_context.contains(&agent), "{first_context}");
    std::thread::sleep(Duration::from_millis(100));
    let suppressed = run_pull_hook(
        &mut harness,
        &hook_pull,
        &channel,
        harness_kind,
        hook("UserPromptSubmit", session.as_str()),
    );
    assert_eq!(suppressed["status"], 0, "{suppressed}");
    assert_eq!(
        suppressed["stdout"], "",
        "unchanged context suppressed after verified flush: {suppressed}"
    );
    let reset = harness.hook(
        &channel,
        harness_kind,
        hook("SessionStart", session.as_str()),
    );
    assert_eq!(reset["status"], 0, "{reset}");
    assert_eq!(reset["stdout"], "", "{reset}");
    let reemitted = run_pull_hook(
        &mut harness,
        &hook_pull,
        &channel,
        harness_kind,
        hook("UserPromptSubmit", session.as_str()),
    );
    let reemitted_context = context(&reemitted);
    assert!(
        reemitted_context.contains("Active agents (1)"),
        "{reemitted_context}"
    );
    assert!(reemitted_context.contains(&agent), "{reemitted_context}");
    let pull_codes = || -> Vec<String> {
        log()
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|value| {
                value["event"] == "UserPromptSubmit"
                    && value["producer"] == "run"
                    && value.get("code").is_some()
            })
            .filter_map(|value| value["code"].as_str().map(str::to_owned))
            .collect()
    };
    assert!(
        eventually(5_000, || {
            pull_codes().iter().map(String::as_str).collect::<Vec<_>>() == ["ok", "empty", "ok"]
        }),
        "{}",
        log()
    );
    std::process::Command::new("kill")
        .args(["-TERM", &daemon.id().to_string()])
        .status()
        .unwrap();
    assert!(daemon.wait().unwrap().success(), "{}", log());
    harness.stop();
    println!("BRIDGE_RUN_CONTEXT_PASS");
}

/// Run-owned opt-in cross-binary bind acceptance: a failed/uncertain receipt
/// naming a different unbound agent only in `tool_input` does not bind or
/// confirm, an ambiguous `BatchOutcomeUnknown` batch receipt with a
/// contradictory text mirror does not confirm, and a large exact
/// `mcp__agent-run__start` `structuredContent` `{agent_id,sequence}` receipt
/// binds the expected unbound agent through PostToolUse without echoing raw
/// task input, its large marker, or unrelated values.
#[test]
#[ignore = "requires Run-owned BRIDGE_TEST_RUN synthetic unbound-agent fixture"]
fn real_run_bind_via_pull() {
    use std::os::unix::fs::PermissionsExt;

    const IDENTITY: [&str; 12] = [
        "AGENT_RUN_HOME",
        "AGENT_RUN_CONTEXT_TEST_BINARY",
        "AGENT_RUN_LAUNCH_ID",
        "AGENT_RUN_AGENT_ID",
        "AGENT_RUN_EXECUTION_ID",
        "AGENT_RUN_WORKER_TOKEN",
        "AGENT_RUN_SYSTEM_WRITER_SOCKET",
        "AGENT_RUN_SYSTEM_OPERATOR_SOCKET",
        "AGENT_BRIDGE_SESSION_ID",
        "BRIDGE_SESSION_ID",
        "CLAUDE_CODE_SESSION_ID",
        "CLAUDE_SESSION_ID",
    ];
    const ORIGINAL_TASK: &str = "SYNTHETIC_ORIGINAL_TASK_INPUT_SENTINEL_71";
    const UNRELATED: &str = "SYNTHETIC_UNRELATED_TOOL_RESPONSE_SENTINEL_72";
    const LARGE_TASK_MARKER: &str = "SYNTHETIC_LARGE_TASK_MARKER_73";

    let absolute_path = |name: &str| -> std::path::PathBuf {
        let value = std::env::var_os(name)
            .unwrap_or_else(|| panic!("{name} absolute path required for ignored test"));
        let path = std::path::PathBuf::from(value);
        assert!(path.is_absolute(), "{name} must be absolute");
        path.canonicalize()
            .unwrap_or_else(|_| panic!("{name} exists"))
    };
    let text = |name: &str| -> String {
        let value = std::env::var(name).unwrap_or_else(|_| panic!("{name} required"));
        assert!(!value.trim().is_empty(), "{name} must be nonempty");
        value
    };
    let run = absolute_path("BRIDGE_TEST_RUN");
    let run_home = absolute_path("BRIDGE_TEST_RUN_HOME");
    assert!(
        run_home.is_dir(),
        "BRIDGE_TEST_RUN_HOME must be a directory"
    );
    let session = text("BRIDGE_TEST_RUN_SESSION");
    let agent = text("BRIDGE_TEST_RUN_AGENT");
    let uncertain_agent = text("BRIDGE_TEST_RUN_UNCERTAIN_AGENT");
    assert_ne!(
        agent, uncertain_agent,
        "uncertain and expected agents must differ"
    );
    let harness_name = text("BRIDGE_TEST_RUN_HARNESS");
    let (harness_kind, transport) = match harness_name.as_str() {
        "claude-code" => (Harness::CLAUDE_CODE, "claude_uds"),
        "codex" => (Harness::CODEX, "codex_queue"),
        other => panic!("BRIDGE_TEST_RUN_HARNESS must be claude-code or codex, got {other}"),
    };
    let sequence: u64 = text("BRIDGE_TEST_RUN_SEQUENCE")
        .parse()
        .expect("BRIDGE_TEST_RUN_SEQUENCE must be decimal");
    assert!(sequence > 0, "BRIDGE_TEST_RUN_SEQUENCE must be positive");

    let dir = TempDir::new("rb");
    std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    let private = |name: &str| {
        let path = dir.0.join(name);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        path
    };
    let synthetic_home = private("home");
    let run_state = private("run-state");
    let store = private("store");
    let harness_key = harness_kind.as_str();
    let pull_text = format!(
        r#"version = 1
deliver_generations = [12]
budget_bytes = 16384
[harness.{harness_key}]
events = ["PostToolUse"]
host_timeout_ms = {{ PostToolUse = 6500 }}
[[producer]]
name = "run-bind"
order = 10
events = ["PostToolUse"]
roles = ["root"]
tool_projection = "run_bind_v1"
tools.{harness_key} = ["mcp__agent-run__start", "mcp__agent-run__start_batch"]
fields = ["session_id", "hook_event_name", "tool_name", "tool_use_id", "turn_id"]
deadline_ms = 2500
max_bytes = 16384
argv.{harness_key} = ["{run}", "--home", "{home}", "hook", "bridge-pull", "--transport", "{transport}"]
"#,
        run = run.display(),
        home = run_home.display(),
    );
    let (mut daemon, channel, daemon_log) = start_real_pull_daemon(&dir, harness_kind, &pull_text);
    let log = || std::fs::read_to_string(&daemon_log).unwrap_or_default();
    let hook_pull = write_pull_hook_wrapper(&dir.0, &synthetic_home, &run_state, &IDENTITY);
    let mut harness = Harnessed::start(harness_kind, &store);
    let bound = harness.hook(
        &channel,
        harness_kind,
        hook("SessionStart", session.as_str()),
    );
    assert_eq!(bound["status"], 0, "{bound}");
    assert_eq!(bound["stdout"], "", "{bound}");

    let no_leaks = |label: &str, reply: &serde_json::Value| {
        let stdout = reply["stdout"].as_str().unwrap_or_default();
        let stderr = reply["stderr"].as_str().unwrap_or_default();
        for value in [
            ORIGINAL_TASK,
            UNRELATED,
            LARGE_TASK_MARKER,
            uncertain_agent.as_str(),
        ] {
            assert!(
                !stdout.contains(value),
                "{label} stdout leaked {value}: {reply}"
            );
            assert!(
                !stderr.contains(value),
                "{label} stderr leaked {value}: {reply}"
            );
        }
    };

    let uncertain_payload = json!({
        "hook_event_name": "PostToolUse",
        "session_id": session,
        "turn_id": "turn-bind-uncertain",
        "tool_use_id": "call-bind-uncertain",
        "tool_name": "mcp__agent-run__start",
        "tool_input": {
            "task": ORIGINAL_TASK,
            "agent_id": uncertain_agent,
            "sequence": 1,
            "unrelated": UNRELATED
        },
        "tool_response": {
            "content": [{"type": "text", "text": UNRELATED}],
            "isError": true
        }
    });
    let uncertain = run_pull_hook(
        &mut harness,
        &hook_pull,
        &channel,
        harness_kind,
        uncertain_payload,
    );
    assert_eq!(uncertain["status"], 0, "{uncertain}");
    no_leaks("uncertain", &uncertain);
    let uncertain_stdout = uncertain["stdout"].as_str().unwrap_or_default().trim_end();
    assert!(
        !uncertain_stdout.contains("is bound"),
        "uncertain receipt must not confirm: {uncertain}"
    );
    if !uncertain_stdout.is_empty() {
        let envelope: serde_json::Value =
            serde_json::from_str(uncertain_stdout).expect("uncertain bind output envelope");
        assert_eq!(envelope.as_object().unwrap().len(), 1, "{envelope}");
        assert_eq!(
            envelope["hookSpecificOutput"]["hookEventName"], "PostToolUse",
            "{envelope}"
        );
        let text = envelope["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .expect("value-free bind_error text");
        assert!(!text.is_empty(), "{envelope}");
        assert!(!text.contains("is bound"), "{text}");
    }

    let mirrored_jobs = json!({
        "jobs": [{"agent_id": uncertain_agent, "sequence": 1}]
    })
    .to_string();
    let ambiguous_payload = json!({
        "hook_event_name": "PostToolUse",
        "session_id": session,
        "turn_id": "turn-bind-ambiguous",
        "tool_use_id": "call-bind-ambiguous",
        "tool_name": "mcp__agent-run__start_batch",
        "tool_input": {
            "task": ORIGINAL_TASK,
            "unrelated": UNRELATED
        },
        "tool_response": {
            "content": [{"type": "text", "text": mirrored_jobs}],
            "structuredContent": {"code": "BatchOutcomeUnknown"}
        }
    });
    let ambiguous = run_pull_hook(
        &mut harness,
        &hook_pull,
        &channel,
        harness_kind,
        ambiguous_payload,
    );
    assert_eq!(ambiguous["status"], 0, "{ambiguous}");
    no_leaks("ambiguous", &ambiguous);
    let ambiguous_stdout = ambiguous["stdout"].as_str().unwrap_or_default();
    assert!(
        !ambiguous_stdout.contains("is bound")
            && !ambiguous_stdout.contains("will be delivered to this chat"),
        "ambiguous batch receipt must not confirm: {ambiguous}"
    );

    let large_task = format!(
        "{ORIGINAL_TASK} {LARGE_TASK_MARKER} {}",
        "x".repeat(80 * 1024)
    );
    assert!(large_task.len() > 64 * 1024);
    let valid_payload = json!({
        "hook_event_name": "PostToolUse",
        "session_id": session,
        "turn_id": "turn-bind-valid",
        "tool_use_id": "call-bind-valid",
        "tool_name": "mcp__agent-run__start",
        "tool_input": {
            "task": large_task,
            "unrelated": UNRELATED
        },
        "tool_response": {
            "content": [{"type": "text", "text": UNRELATED}],
            "structuredContent": {"agent_id": agent, "sequence": sequence},
            "isError": false
        }
    });
    assert!(valid_payload.to_string().len() > 64 * 1024);
    let valid = run_pull_hook(
        &mut harness,
        &hook_pull,
        &channel,
        harness_kind,
        valid_payload,
    );
    assert_eq!(valid["status"], 0, "{valid}");
    no_leaks("valid", &valid);
    let valid_stdout = valid["stdout"].as_str().unwrap_or_default().trim_end();
    assert!(
        !valid_stdout.is_empty(),
        "valid binding must be delivered via PostToolUse: {valid}"
    );
    assert!(!valid_stdout.contains('\n'), "one envelope: {valid_stdout}");
    let envelope: serde_json::Value =
        serde_json::from_str(valid_stdout).expect("PostToolUse binding envelope");
    assert_eq!(envelope.as_object().unwrap().len(), 1, "{envelope}");
    assert_eq!(
        envelope["hookSpecificOutput"]["hookEventName"], "PostToolUse",
        "{envelope}"
    );
    let context = envelope["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("binding confirmation text");
    assert!(!context.is_empty(), "{envelope}");
    assert!(
        context.contains("agent-run:") && context.contains("is bound"),
        "valid binding must confirm: {context}"
    );

    let daemon_text = log();
    for value in [
        ORIGINAL_TASK,
        UNRELATED,
        LARGE_TASK_MARKER,
        uncertain_agent.as_str(),
    ] {
        assert!(
            !daemon_text.contains(value),
            "daemon log leaked {value}: {daemon_text}"
        );
    }
    daemon.kill_and_wait();
    harness.stop();
    println!("BRIDGE_RUN_BIND_PASS");
}

/// Custody that can be made unavailable, as a store that refuses a write.
struct Refusable {
    /// The lab's store.
    storage: Arc<Mutex<Storage>>,
    /// While set, no call runs.
    refuse: std::sync::atomic::AtomicBool,
}

impl Custody for Refusable {
    /// Runs on the store unless refusing.
    fn run(&self, action: &mut dyn FnMut(&mut Storage)) -> bool {
        !self.refuse.load(Ordering::SeqCst) && self.storage.run(action)
    }
}

/// A root `SessionStart` whose binding cannot be recorded is refused its pull,
/// and still replaces the context generation.
#[test]
fn a_refused_session_start_still_replaces_the_pull_context() {
    let mut lab = Lab::new("pull-fence");
    let custody = Arc::new(Refusable {
        storage: Arc::clone(&lab.storage),
        refuse: false.into(),
    });
    let producer_exe = std::fs::canonicalize("/usr/bin/env")
        .unwrap()
        .to_string_lossy()
        .into_owned();
    start_pull_channel_over(
        &mut lab,
        Some(&pull_peer_config(&producer_exe)),
        Arc::clone(&custody) as Arc<dyn Custody>,
    );
    let peer_hook = pull_peer_hook(&lab.dir.0);
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    let session = "ses-fence";
    let mut exchange = |event: &str, status: &str| {
        pull_exchange(
            &mut harness,
            &lab,
            &peer_hook,
            json!({
                "payload": {"hook_event_name": event, "session_id": session, "source": "resume"},
                "offer": 12,
                "complete": true,
                "status": status,
                "cookie": "m1",
            }),
        )
    };
    let first = exchange("UserPromptSubmit", "empty");
    let request = &first["first"]["pulls"][0]["request"];
    let generation = request["actor"]["context_gen"].as_u64().unwrap();

    custody.refuse.store(true, Ordering::SeqCst);
    let refused = exchange("SessionStart", "empty");
    assert_eq!(refused["first"]["result"], "ok", "{refused}");
    custody.refuse.store(false, Ordering::SeqCst);

    let after = exchange("UserPromptSubmit", "empty");
    let request = &after["first"]["pulls"][0]["request"];
    assert!(
        request["actor"]["context_gen"].as_u64().unwrap() > generation,
        "{after}"
    );
    assert_eq!(request["last_delivered"]["same_context"], false, "{after}");
}

/// A real pull daemon over its own directory that can be killed and started
/// again on the same database and channel.
struct RestartLab {
    /// Root of the daemon's files (removed on drop).
    dir: TempDir,
    /// The harness' native store.
    store: std::path::PathBuf,
    /// The channel socket.
    channel: std::path::PathBuf,
    /// The running daemon.
    daemon: Option<ChildGuard>,
}

impl RestartLab {
    /// Starts the daemon with the Pull configuration `pull_text`.
    fn start(pull_text: &str) -> RestartLab {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new("pr");
        std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o700)).unwrap();
        let store = dir.0.join("store");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&store)
            .unwrap();
        let (daemon, channel, _) = start_real_pull_daemon(&dir, Harness::CLAUDE_CODE, pull_text);
        RestartLab {
            dir,
            store,
            channel,
            daemon: Some(daemon),
        }
    }

    /// SIGKILLs the daemon and reaps it.
    fn kill(&mut self) {
        self.daemon.take().expect("running daemon").kill_and_wait();
    }

    /// Starts the daemon again over the same files.
    fn restart(&mut self) {
        let log = self.dir.0.join("restart.log");
        let daemon = spawn_native_daemon(
            &self.dir.0.join("bridge.toml"),
            std::process::Stdio::from(std::fs::File::create(&log).unwrap()),
        );
        let read = || std::fs::read_to_string(&log).unwrap_or_default();
        assert!(
            eventually(10_000, || read().contains("native_daemon_started")),
            "{}",
            read()
        );
        self.daemon = Some(daemon);
    }

    /// The stored `memory` cookie of root `session`.
    fn cookie(&self, session: &str) -> Option<String> {
        let address = NativeAddress::new(HOST, Harness::CLAUDE_CODE, "claude-lab", session)
            .unwrap()
            .to_canonical_string();
        Storage::open(self.dir.0.join("b.db"), bridge_core::Limits::new(10))
            .unwrap()
            .pull_cookies(&address, session)
            .unwrap()
            .into_iter()
            .find(|row| row.producer == "memory")
            .and_then(|row| row.cookie)
    }

    /// Writes an executable synthetic producer that logs each request to the
    /// returned log and answers `ok` with `item` and `cookie`, or `empty` when
    /// the request reports the same context.
    fn producer(dir: &std::path::Path, item: &str, cookie: &str) -> [std::path::PathBuf; 2] {
        use std::os::unix::fs::PermissionsExt;

        let log = dir.join("producer.log");
        let producer = dir.join("synthetic-producer");
        let script = r#"#!/bin/sh
IFS= read -r line || exit 1
printf '%s\n' "$line" >> '@LOG@'
rest=${line#*'"request_id":"'}
id=${rest%%'"'*}
case "$line" in
  *'"same_context":true'*)
    printf '{"protocol":"bridge.pull.v1","request_id":"%s","status":"empty","diag":{"code":"ok","ms":1}}\n' "$id"
    ;;
  *)
    printf '{"protocol":"bridge.pull.v1","request_id":"%s","status":"ok","items":[{"kind":"memory.brief","text":"@ITEM@"}],"cookie":"@COOKIE@","diag":{"code":"ok","ms":1}}\n' "$id"
    ;;
esac
"#
        .replace("@LOG@", &log.to_string_lossy())
        .replace("@ITEM@", item)
        .replace("@COOKIE@", cookie);
        std::fs::write(&producer, script).unwrap();
        std::fs::set_permissions(&producer, std::fs::Permissions::from_mode(0o700)).unwrap();
        [producer, log]
    }
}

/// A Pull configuration delivering `producer_exe` as `memory` at
/// `SessionStart` and `UserPromptSubmit` and as `search` at `PreToolUse`.
fn restart_pull_config(producer_exe: &str) -> String {
    let search = format!(
        r#"[[producer]]
name = "search"
order = 20
events = ["PreToolUse"]
roles = ["root"]
tool_projection = "search_v1"
tools.claude-code = ["Bash"]
fields = ["session_id", "tool_name", "cwd", "agent_id", "agent_transcript_path"]
deadline_ms = 1000
max_bytes = 4096
argv.claude-code = ["{producer_exe}", "search"]
"#
    );
    let base = pull_peer_config(producer_exe)
        .replace(
            r#"events = ["SessionStart", "UserPromptSubmit"]
host_timeout_ms = { SessionStart = 4000, UserPromptSubmit = 4000 }"#,
            r#"events = ["SessionStart", "UserPromptSubmit", "PreToolUse"]
host_timeout_ms = { SessionStart = 4000, UserPromptSubmit = 4000, PreToolUse = 4000 }"#,
        )
        .replace(
            r#"fields = ["session_id", "hook_event_name"]"#,
            r#"fields = ["session_id", "hook_event_name", "cwd"]"#,
        );
    format!("{base}{search}")
}

/// The producer requests logged so far.
fn producer_requests(log: &std::path::Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// A cookie delivered before a restart never reads back as the same context:
/// a compaction while the daemon is down leaves no trace.
#[test]
fn a_restarted_daemon_delivers_again_after_a_compaction_it_missed() {
    let scripts = TempDir::new("pr-bin");
    let [producer, log] = RestartLab::producer(&scripts.0, "synthetic memory", "kept-cookie");
    let mut lab = RestartLab::start(&restart_pull_config(&producer.to_string_lossy()));
    let state = lab.dir.0.join("state");
    let home = lab.dir.0.join("home");
    let hook_pull = write_pull_hook_wrapper(&lab.dir.0, &home, &state, &[]);
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.store);
    let session = "ses-restart";
    let channel = lab.channel.clone();
    let mut run = |payload: serde_json::Value| {
        run_pull_hook(
            &mut harness,
            &hook_pull,
            &channel,
            Harness::CLAUDE_CODE,
            payload,
        )
    };
    let prompt = || json!({"hook_event_name": "UserPromptSubmit", "session_id": session});

    let first = run(prompt());
    assert!(
        first["stdout"]
            .as_str()
            .unwrap()
            .contains("synthetic memory"),
        "{first}"
    );
    assert!(eventually(10_000, || lab.cookie(session).as_deref()
        == Some("kept-cookie")));

    lab.kill();
    let compact = run(json!({
        "hook_event_name": "SessionStart",
        "session_id": session,
        "source": "compact"
    }));
    // The hook only tells the user it failed; no context leaves it.
    assert!(
        compact["stdout"]
            .as_str()
            .unwrap()
            .contains("Bridge channel exchange failed"),
        "{compact}"
    );
    lab.restart();

    let after = run(prompt());
    let requests = producer_requests(&log);
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert_eq!(requests[1]["last_delivered"]["cookie"], "kept-cookie");
    assert_eq!(requests[1]["last_delivered"]["same_context"], false);
    assert!(
        requests[1]["actor"]["context_gen"].as_u64() > requests[0]["actor"]["context_gen"].as_u64()
    );
    assert!(
        after["stdout"]
            .as_str()
            .unwrap()
            .contains("synthetic memory"),
        "{after}"
    );
}

/// A producer that answers every tool result, run by the real `bridge-hook`,
/// holds a message above the reply limit back for three calls. The fourth call
/// runs no producer and gets the message alone; the fifth runs it again with
/// the cookie of the third.
#[test]
fn a_real_hook_gets_a_long_message_between_the_items_of_every_tool_call() {
    let scripts = TempDir::new("pt-bin");
    let [producer, log] = RestartLab::producer(&scripts.0, "lint finding", "seen");
    // This producer has something new at every call.
    let script = std::fs::read_to_string(&producer).unwrap();
    std::fs::write(&producer, script.replace("same_context", "never")).unwrap();
    let shell = std::fs::canonicalize("/bin/sh").unwrap();
    let config = pull_peer_config(&shell.to_string_lossy())
        .replace(r#""memory"]"#, &format!("{producer:?}]"))
        .replace(r#""UserPromptSubmit"]"#, r#""PostToolUse"]"#)
        .replace("UserPromptSubmit = 4000", "PostToolUse = 4000")
        .replace(
            "max_bytes = 4096",
            "max_bytes = 4096\nrepeats = true\ntools.claude-code = [\"*\"]",
        );
    let mut lab = Lab::new("pull-turn");
    start_pull_channel(&mut lab, Some(&config));
    let [home, state] = ["home", "state"].map(|name| lab.dir.0.join(name));
    let hook_pull = write_pull_hook_wrapper(&lab.dir.0, &home, &state, &[]);
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    let session = "ses-turn";
    let long = "long message ".repeat(1_000);
    let channel = lab.socket.clone();
    let opened = run_pull_hook(
        &mut harness,
        &hook_pull,
        &channel,
        Harness::CLAUDE_CODE,
        json!({"hook_event_name": "UserPromptSubmit", "session_id": session}),
    );
    assert_eq!(opened["stdout"], "", "{opened}");
    let address = lab.claude_address(session);
    lab.publish("evt-long", &address, Mode::Inject, &long);
    let contexts: Vec<String> = (0..5)
        .map(|call| {
            let reply = run_pull_hook(
                &mut harness,
                &hook_pull,
                &channel,
                Harness::CLAUDE_CODE,
                json!({
                    "hook_event_name": "PostToolUse",
                    "session_id": session,
                    "tool_name": "Edit",
                    "tool_use_id": format!("call-{call}"),
                }),
            );
            let stdout: serde_json::Value =
                serde_json::from_str(reply["stdout"].as_str().unwrap()).unwrap();
            let context = &stdout["hookSpecificOutput"]["additionalContext"];
            context
                .as_str()
                .unwrap_or_else(|| panic!("{reply}"))
                .to_owned()
        })
        .collect();
    for (call, context) in contexts.iter().enumerate() {
        assert_eq!(context.contains("lint finding"), call != 3, "call {call}");
        assert_eq!(context.contains(long.trim_end()), call == 3, "call {call}");
    }
    let requests = producer_requests(&log);
    assert_eq!(requests.len(), 4);
    assert_eq!(requests[3]["last_delivered"]["cookie"], "seen");
    assert_eq!(requests[3]["last_delivered"]["same_context"], true);
    let submitted = |attempt: AttemptRecord| attempt.state == AttemptState::HookSubmitted;
    assert!(eventually(10_000, || lab
        .attempt("evt-long")
        .is_some_and(submitted)));
}

/// Starts one raw peer exchange in the background and returns the thread that
/// yields its recorded result.
fn raw_exchange(
    mut harness: Harnessed,
    channel: &std::path::Path,
    peer_hook: &std::path::Path,
    scenario: serde_json::Value,
) -> std::thread::JoinHandle<(Harnessed, serde_json::Value)> {
    let result_path = channel.with_extension("pull-result");
    let _ = std::fs::remove_file(&result_path);
    std::fs::write(
        channel.with_extension("pull-scenario"),
        scenario.to_string(),
    )
    .unwrap();
    let (channel, peer_hook) = (channel.to_path_buf(), peer_hook.to_path_buf());
    std::thread::spawn(move || {
        let reply = harness.cmd(json!({
            "cmd": "hook",
            "bin": peer_hook,
            "socket": channel,
            "harness": Harness::CLAUDE_CODE,
            "payload": {},
        }));
        assert_eq!(reply["status"], 0, "{reply}");
        let result = std::fs::read(result_path).expect("raw pull peer wrote its result");
        (harness, serde_json::from_slice(&result).unwrap())
    })
}

/// A daemon killed after it wrote a reply but before the hook's `flushed`
/// keeps the earlier cookie.
#[test]
fn a_kill_before_flushed_keeps_the_stored_cookie() {
    let mut lab = RestartLab::start(&pull_peer_config("/usr/bin/env"));
    let peer_hook = pull_peer_hook(&lab.dir.0);
    let harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.store);
    let session = "ses-unflushed";
    let scenario = |cookie: &str, hold: bool| {
        json!({
            "payload": {"hook_event_name": "UserPromptSubmit", "session_id": session},
            "offer": 12,
            "complete": true,
            "status": "ok",
            "items": ["item"],
            "cookie": cookie,
            "flush": !hold,
            "hold": hold,
        })
    };
    let (harness, delivered) =
        raw_exchange(harness, &lab.channel, &peer_hook, scenario("old", false))
            .join()
            .unwrap();
    assert_eq!(delivered["flushed"], true, "{delivered}");
    assert!(eventually(10_000, || lab.cookie(session).as_deref() == Some("old")));

    let held = raw_exchange(harness, &lab.channel, &peer_hook, scenario("new", true));
    assert!(eventually(10_000, || lab
        .channel
        .with_extension("pull-held")
        .exists()));
    lab.kill();
    let (_harness, result) = held.join().unwrap();
    assert_eq!(result["second"]["result"], "inject", "{result}");
    assert_eq!(lab.cookie(session).as_deref(), Some("old"));
}

/// A completion of a plan the killed daemon made is refused by the next one and
/// changes nothing.
#[test]
fn a_completion_from_before_a_restart_is_refused() {
    use std::io::{BufRead, BufReader, Write};

    let mut lab = RestartLab::start(&pull_peer_config("/usr/bin/env"));
    let peer_hook = pull_peer_hook(&lab.dir.0);
    let harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.store);
    let session = "ses-stale";
    let scenario = json!({
        "payload": {"hook_event_name": "UserPromptSubmit", "session_id": session},
        "offer": 12,
        "complete": false,
    });
    let (_harness, planned) = raw_exchange(harness, &lab.channel, &peer_hook, scenario)
        .join()
        .unwrap();
    assert_eq!(planned["first"]["result"], "pull_plan", "{planned}");
    lab.kill();
    lab.restart();

    let pull = &planned["first"]["pulls"][0];
    let complete = json!({
        "op": "pull_complete",
        "event_key": planned["first"]["event_key"],
        "results": [{"producer": pull["producer"], "ms": 1, "reply": {
            "protocol": "bridge.pull.v1",
            "request_id": pull["request"]["request_id"],
            "status": "empty",
            "cookie": "stale",
            "diag": {"code": "ok", "ms": 1},
        }}],
    });
    let mut stream = std::os::unix::net::UnixStream::connect(&lab.channel).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    writeln!(stream, "{complete}").unwrap();
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).unwrap();
    assert!(line.contains("pull_complete without a plan"), "{line}");
    assert_eq!(lab.cookie(session), None);
}

/// Neither the database nor its WAL holds a prompt, item text, working
/// directory or tool input; a producer's own cookie is the only producer text
/// stored (content a producer puts there is outside Bridge's control).
#[test]
fn the_database_stores_no_prompt_item_cwd_or_tool_input() {
    const PROMPT: &str = "sentinel-prompt-7f3a";
    const ITEM: &str = "sentinel-item-91bc";
    const CWD: &str = "/sentinel-cwd-44de";
    const INPUT: &str = "sentinel-input-c820";
    const COOKIE: &str = "opaque-cookie-5521";
    let scripts = TempDir::new("pr-bin");
    let [producer, log] = RestartLab::producer(&scripts.0, ITEM, COOKIE);
    let mut lab = RestartLab::start(&restart_pull_config(&producer.to_string_lossy()));
    let state = lab.dir.0.join("state");
    let home = lab.dir.0.join("home");
    let hook_pull = write_pull_hook_wrapper(&lab.dir.0, &home, &state, &[]);
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.store);
    let session = "ses-content";
    for payload in [
        json!({
            "hook_event_name": "UserPromptSubmit",
            "session_id": session,
            "cwd": CWD,
            "prompt": PROMPT
        }),
        json!({
            "hook_event_name": "PreToolUse",
            "session_id": session,
            "cwd": CWD,
            "tool_use_id": "call-content",
            "tool_name": "Bash",
            "tool_input": {"command": INPUT}
        }),
    ] {
        let reply = run_pull_hook(
            &mut harness,
            &hook_pull,
            &lab.channel,
            Harness::CLAUDE_CODE,
            payload,
        );
        assert!(reply["stdout"].as_str().unwrap().contains(ITEM), "{reply}");
    }
    assert!(eventually(10_000, || lab.cookie(session).as_deref() == Some(COOKIE)));
    // The producers did receive the content that must not be stored.
    let requests = std::fs::read_to_string(&log).unwrap();
    assert!(requests.contains(CWD) && requests.contains(INPUT));
    lab.kill();

    let mut stored = Vec::new();
    for name in ["b.db", "b.db-wal"] {
        stored.extend(std::fs::read(lab.dir.0.join(name)).unwrap_or_default());
    }
    let has = |text: &str| {
        stored
            .windows(text.len())
            .any(|window| window == text.as_bytes())
    };
    assert!(has(COOKIE), "the search reads the stored cookie");
    for content in [PROMPT, ITEM, CWD, INPUT] {
        assert!(!has(content), "{content} is stored");
    }
}

/// Custody that cannot run its first call: the pull run is not recorded.
struct NoFirstRun {
    /// The lab's store.
    storage: Arc<Mutex<Storage>>,
    /// Set once a call was refused.
    refused: std::sync::atomic::AtomicBool,
}

impl Custody for NoFirstRun {
    /// Refuses the first call and runs every later one on the store.
    fn run(&self, action: &mut dyn FnMut(&mut Storage)) -> bool {
        self.refused.swap(true, Ordering::SeqCst) && self.storage.run(action)
    }
}

/// A pull run that cannot be recorded leaves the channel serving Push, with
/// Pull off and one value-free log line. The scenario runs in a child process
/// so that log can be read.
#[test]
fn an_unrecorded_pull_run_turns_pull_off_and_keeps_push() {
    const CHILD: &str = "BRIDGE_TEST_PULL_NO_RUN_CHILD";
    if std::env::var_os(CHILD).is_some() {
        return serve_push_without_a_pull_run();
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &exact_test("an_unrecorded_pull_run_turns_pull_off_and_keeps_push"),
            "--nocapture",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{log}");
    let lines: Vec<serde_json::Value> = log
        .lines()
        .filter(|line| line.contains("\"event\":\"pull_"))
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 1, "{log}");
    assert_eq!(lines[0]["event"], "pull_store_unavailable");
    assert_eq!(lines[0]["code"], "run");
    let keys: Vec<&String> = lines[0].as_object().unwrap().keys().collect();
    assert_eq!(keys, ["code", "event", "level", "ts_ms"]);
}

/// Starts a pull channel whose run cannot be recorded and delivers one push
/// frame to a hook that offers a deliver generation, then offers shadow.
fn serve_push_without_a_pull_run() {
    let mut lab = Lab::new("pull-norun");
    let custody = Arc::new(NoFirstRun {
        storage: Arc::clone(&lab.storage),
        refused: false.into(),
    });
    start_pull_channel_over(
        &mut lab,
        Some(&pull_peer_config("/usr/bin/env")),
        custody as Arc<dyn Custody>,
    );
    let peer_hook = pull_peer_hook(&lab.dir.0);
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    let session = "ses-no-run";
    lab.publish(
        "evt-no-run",
        &lab.claude_address(session),
        Mode::Inject,
        "queued push payload",
    );
    let mut exchange = |generation: u64| {
        pull_exchange(
            &mut harness,
            &lab,
            &peer_hook,
            json!({
                "payload": {"hook_event_name": "UserPromptSubmit", "session_id": session},
                "offer": generation,
                "flush": true,
            }),
        )
    };
    let delivered = exchange(12);
    assert_eq!(delivered["first"]["result"], "inject", "{delivered}");
    assert!(
        delivered["first"]["stdout"]
            .as_str()
            .unwrap()
            .contains("queued push payload"),
        "{delivered}"
    );
    assert!(eventually(10_000, || lab
        .attempt("evt-no-run")
        .is_some_and(
            |attempt| attempt.state == AttemptState::HookSubmitted
        )));
    let shadow = exchange(11);
    assert_eq!(shadow["first"]["result"], "ok", "{shadow}");
}
