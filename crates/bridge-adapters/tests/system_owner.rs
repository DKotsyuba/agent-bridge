//! Native owner delivery through the real system coordinator and workers.
//!
//! Each account has its own product worker process and its own scripted native
//! owner, which records every request it receives. Messages cross accounts, so
//! the publishing account's store holds the custody while only the recipient's
//! worker may contact the owner. Every process has the test's UID; separation
//! by the kernel belongs to the root lab `scripts/test-system-shadow.py`.

#![cfg(target_os = "linux")]

use std::time::{Duration, Instant};

use bridge_core::Harness;
use bridge_protocol::{Destination, Metadata, Mode, Payload, Policy, PublishParams, Secret};
use bridge_sdk::{Client, ClientError, Config};
use serde_json::{Value, json};

use crate::common::{Harnessed, eventually, hook};
use crate::system_deliver::{Account, SESSION, Unit};

/// One account per owner contract: a `written` receipt and an `accepted` one.
const HARNESSES: [Harness; 2] = [Harness::CLAUDE_CODE, Harness::CODEX];

/// Starts the native session of `account` under an owner with `features`,
/// inside a running turn.
fn running(account: &Account, features: Option<&str>) -> Harnessed {
    let directory = account.home.join("owner");
    let store = account.store();
    let mut native = match features {
        Some(features) => {
            Harnessed::start_owned_with_features(account.harness, &store, &directory, features)
        }
        None => Harnessed::start_owned(account.harness, &store, &directory),
    };
    for event in ["SessionStart", "UserPromptSubmit"] {
        lifecycle(&mut native, account, event);
    }
    native
}

/// Reports one lifecycle event to the account's own worker.
fn lifecycle(native: &mut Harnessed, account: &Account, event: &str) -> Value {
    let reply = native.hook(&account.channel(), account.harness, hook(event, SESSION));
    assert_eq!(reply["status"], 0, "{event}: {reply}");
    reply
}

/// Sets the receipt mode of the next owner requests.
fn script(native: &mut Harnessed, mode: &str) {
    native.cmd(json!({"cmd": "owner_script", "mode": mode}));
}

/// The receipt mode with which an owner takes input during a turn, and the
/// attempt state it leads to.
fn active_receipt(account: &Account) -> (&'static str, &'static str) {
    match account.harness {
        Harness::CLAUDE_CODE => ("claude_written", "hook_submitted"),
        _ => ("codex_accept", "native_accepted"),
    }
}

/// Every request the owner received.
fn frames(native: &mut Harnessed) -> Vec<Value> {
    let log = native.cmd(json!({"cmd": "owner_log"}));
    log["frames"].as_array().unwrap().clone()
}

/// How many requests with the text of `event` the owner received.
fn copies(native: &mut Harnessed, event: &str) -> usize {
    let text = format!("TEXT_{event}");
    let holds = |frame: &Value| frame["text"].as_str().unwrap().contains(&text);
    frames(native).iter().filter(|frame| holds(frame)).count()
}

/// The number of owner liveness probes so far; each attestation makes one.
fn probes(native: &mut Harnessed) -> u64 {
    native.cmd(json!({"cmd": "owner_log"}))["probes"]
        .as_u64()
        .unwrap()
}

/// Waits until the recipient's worker has looked at its owner twice more, so
/// that at least one whole selection happened after the call.
fn looked_at(native: &mut Harnessed) {
    let before = probes(native);
    assert!(eventually(10_000, || probes(native) >= before + 2));
}

/// Publishes one message from the account `from` to the session of `to`.
fn publish(from: &Account, to: &Account, event: &str, urgent: bool, scope: Option<&str>) {
    offer(from, to, event, urgent, scope).unwrap();
}

/// Like [`publish`], with Bridge's refusal as the error.
fn offer(
    from: &Account,
    to: &Account,
    event: &str,
    urgent: bool,
    scope: Option<&str>,
) -> Result<(), ClientError> {
    let socket = from.state().join("core.sock");
    let config = Config::new(
        &socket,
        &socket,
        Secret::new(from.token()),
        Duration::from_secs(10),
    );
    let params = PublishParams {
        destination: Destination::Address {
            address: to.address(),
        },
        event_id: event.into(),
        kind: "bridge.probe".into(),
        payload: Payload::new(format!("TEXT_{event}")).unwrap(),
        mode: Mode::Message,
        urgent,
        policy: Policy::KeepAll,
        metadata: Metadata::new(),
        expires_at_ms: None,
        ttl_ms: None,
        delivery_scope_key: scope.map(str::to_owned),
    };
    Client::new(config.unwrap())
        .unwrap()
        .publish(event, params)
        .map(drop)
}

/// Waits until the publishing account stores `state` after one attempt.
fn settled(unit: &Unit, from: &Account, event: &str, state: &str) {
    assert!(
        eventually(20_000, || from.push_state(event) == (state.to_owned(), 1)),
        "{event}: {:?}\n{}",
        from.push_state(event),
        unit.log()
    );
}

/// The sorted keys of one owner request.
fn keys(frame: &Value) -> Vec<&str> {
    let mut keys: Vec<_> = frame.as_object().unwrap().keys().collect();
    keys.sort_unstable();
    keys.into_iter().map(String::as_str).collect()
}

/// During a running turn of another account, that account's owner receives an
/// urgent message once, named with its publisher, event and delivery scope, and
/// the publisher stores the tier the receipt proves. A normal message waits for
/// the end of the turn. No other owner is contacted.
#[test]
fn an_urgent_message_enters_a_running_turn_of_another_account_once() {
    let unit = Unit::start_messaging(HARNESSES);
    let mut natives = [0, 1].map(|index| running(&unit.accounts[index], Some("active_v1")));
    for (target, source) in [(0, 1), (1, 0)] {
        let (to, from) = (&unit.accounts[target], &unit.accounts[source]);
        let other = frames(&mut natives[source]).len();
        let native = &mut natives[target];
        let (receipt, state) = active_receipt(to);
        script(native, receipt);
        publish(from, to, "normal", false, None);
        looked_at(native);
        assert_eq!(frames(native).len(), 0, "a normal message entered the turn");

        publish(from, to, "steer", true, Some("life-1"));
        settled(&unit, from, "steer", state);
        looked_at(native);
        assert_eq!(from.push_state("normal").1, 0);

        let idle = if to.harness == Harness::CLAUDE_CODE {
            "claude_accept"
        } else {
            receipt
        };
        script(native, idle);
        lifecycle(native, to, "Stop");
        settled(&unit, from, "normal", "native_accepted");
        let received = frames(native);
        assert_eq!(received.len(), 2, "{received:?}");
        for (frame, wake_only, event, scope) in [
            (&received[0], false, "steer", json!("life-1")),
            (&received[1], true, "normal", Value::Null),
        ] {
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
            assert_eq!(frame["thread_id"], SESSION);
            assert_eq!(
                frame["source"],
                json!({"producer": from.name, "event_id": event, "scope": scope})
            );
            let text = frame["text"].as_str().unwrap();
            assert!(text.contains(&format!("TEXT_{event}")), "{text}");
            let call = frame["call_id"].as_str().unwrap();
            let account = format!("agent-bridge-{}-", from.uid);
            assert!(call.starts_with(&account), "{call}");
        }
        assert_eq!(frames(&mut natives[source]).len(), other);
    }
}

/// Registers the hookless session of `to` in a running turn for one publisher of
/// the account `uid`.
fn register(unit: &Unit, native: &mut Harnessed, to: &Account, uid: u32, publisher: &str) {
    let pid = native.cmd(json!({"cmd": "owner_log"}))["harness_pid"].clone();
    let pid = u32::try_from(pid.as_u64().unwrap()).unwrap();
    let line = json!({
        "op": "session_register", "v": 1, "harness": to.harness,
        "session_id": SESSION, "store": to.store(), "native_pid": pid,
        "native_start_time": bridge_adapters::os::process_facts(pid).unwrap().start_time,
        "owner_socket": to.home.join("owner/o.sock"), "features": ["active_v1"],
        "producer_uid": uid, "producers": [publisher], "turn": "running",
    });
    let open = json!({"cmd": "session_open", "channel": to.channel(), "line": line});
    assert_eq!(native.cmd(open), json!({"result": "ok"}), "{}", unit.log());
}

/// Checks that Bridge takes no event of `from` for the restricted session of `to`.
fn refused(from: &Account, to: &Account) {
    let refused = offer(from, to, "refused", true, None).unwrap_err();
    assert!(
        format!("{refused:?}").contains("recipient_restricted"),
        "{refused:?}"
    );
}

/// The owner of a harness without hooks registers its session with its own
/// account's worker and names one publisher of the other account. Only that
/// publisher reaches the session: neither one of the session's own account nor one
/// of the same name in another account does.
#[test]
fn a_registered_session_takes_only_the_named_accounts_producer() {
    let unit = Unit::start_messaging(HARNESSES);
    let [from, to] = &unit.accounts;
    let mut native = Harnessed::start_hidden(to.harness, &to.store(), &to.home.join("owner"));
    script(&mut native, active_receipt(to).0);
    register(&unit, &mut native, to, from.uid, from.name);
    publish(from, to, "own", true, None);
    settled(&unit, from, "own", active_receipt(to).1);
    refused(to, to);

    // The name of a publisher in the wrong account grants nothing.
    native.cmd(json!({"cmd": "session_close"}));
    register(&unit, &mut native, to, from.uid, to.name);
    refused(to, to);
    refused(from, to);
    assert_eq!(copies(&mut native, "refused"), 0);
    assert_eq!(copies(&mut native, "own"), 1);
}

/// An owner that does not advertise the feature is treated as before: nothing
/// enters its running turn, and at idle it gets the plain six-key request.
#[test]
fn an_owner_without_the_feature_waits_for_idle() {
    let unit = Unit::start_messaging(HARNESSES);
    for (target, source) in [(0, 1), (1, 0)] {
        let (to, from) = (&unit.accounts[target], &unit.accounts[source]);
        let mut native = running(to, None);
        let receipt = match to.harness {
            Harness::CLAUDE_CODE => "claude_accept",
            _ => "codex_accept",
        };
        script(&mut native, receipt);
        publish(from, to, "steer", true, Some("life-1"));
        looked_at(&mut native);
        assert_eq!(frames(&mut native).len(), 0);
        assert_eq!(from.push_state("steer").1, 0);
        lifecycle(&mut native, to, "Stop");
        settled(&unit, from, "steer", "native_accepted");
        let received = frames(&mut native);
        assert_eq!(received.len(), 1, "{received:?}");
        assert_eq!(
            keys(&received[0]),
            [
                "call_id",
                "native_pid",
                "native_start_time",
                "text",
                "thread_id",
                "wake_only"
            ]
        );
        assert_eq!(received[0]["wake_only"], true);
    }
}

/// Ends the unit while the owner of account `a` holds a request.
type Cut = fn(&mut Unit);

/// A unit that dies, or an account whose link is lost, while the owner holds an
/// active request leaves an uncertain attempt: neither the next worker,
/// a later tool boundary nor the end of the turn sends the message again.
#[test]
fn a_cut_during_an_active_hand_off_never_repeats_it() {
    let mut unit = Unit::start_messaging(HARNESSES);
    let mut native = running(&unit.accounts[0], Some("active_v1"));
    let cuts: [(&str, Cut); 3] = [
        ("target-link", |unit| unit.cut_link_of(0)),
        ("source-link", |unit| unit.cut_link_of(1)),
        ("kill", Unit::kill),
    ];
    for (event, cut) in cuts {
        lifecycle(&mut native, &unit.accounts[0], "UserPromptSubmit");
        script(&mut native, "stall");
        publish(&unit.accounts[1], &unit.accounts[0], event, true, None);
        assert!(
            eventually(20_000, || copies(&mut native, event) == 1),
            "{event}: {}",
            unit.log()
        );
        cut(&mut unit);
        script(&mut native, "claude_accept");
        unit.up();
        for boundary in ["UserPromptSubmit", "PostToolUse", "Stop"] {
            let reply = lifecycle(&mut native, &unit.accounts[0], boundary);
            let stdout = reply["stdout"].as_str().unwrap_or_default();
            assert!(!stdout.contains("TEXT_"), "{event}: {reply}");
        }
        // A message published afterwards is delivered, so the recipient was served.
        let after = format!("after-{event}");
        publish(&unit.accounts[1], &unit.accounts[0], &after, false, None);
        if event == "source-link" {
            // The recipient's worker lives and stays reserved until its owner
            // exchange ends after 35 seconds; then it reports to the new source.
            let held = || unit.accounts[1].push_state(&after).1 == 0;
            assert!(eventually(45_000, || !held()), "{}", unit.log());
        }
        settled(&unit, &unit.accounts[1], &after, "native_accepted");
        let expected = match event {
            "source-link" => "outcome_unknown",
            _ => "invoking",
        };
        settled(&unit, &unit.accounts[1], event, expected);
    }
    // The product maintenance past the deadline retains the uncertainty.
    unit.kill();
    let sender = &unit.accounts[1];
    let later = bridge_core::service::current_unix_millis() + 120_000;
    sender.storage().run_maintenance(later).unwrap();
    for (event, _) in cuts {
        let state = sender.push_state(event);
        assert_eq!(state, ("outcome_unknown".to_owned(), 1), "{event}");
        assert_eq!(copies(&mut native, event), 1, "{event}");
    }
}

/// The owner of a running session takes an urgent message while no hook runs,
/// and tool-boundary hooks then race it for a stream of them: each message goes
/// one way, once.
#[test]
fn tool_boundaries_and_the_owner_never_hand_over_the_same_message() {
    let unit = Unit::start_messaging(HARNESSES);
    for (target, source) in [(0, 1), (1, 0)] {
        let (to, from) = (&unit.accounts[target], &unit.accounts[source]);
        let mut native = running(to, Some("active_v1"));
        script(&mut native, active_receipt(to).0);
        // Without this the hooks alone could take the whole stream below.
        publish(from, to, "owner-alone", true, None);
        assert!(eventually(30_000, || copies(&mut native, "owner-alone") == 1));
        let events: Vec<_> = (10..22).map(|index| format!("race-{index}")).collect();
        let mut hooked = String::new();
        let mut boundary = |native: &mut Harnessed| {
            let reply = lifecycle(native, to, "PostToolUse");
            hooked += reply["stdout"].as_str().unwrap_or_default();
        };
        for event in &events {
            publish(from, to, event, true, None);
            boundary(&mut native);
        }
        assert!(eventually(30_000, || {
            boundary(&mut native);
            events.iter().all(|event| from.push_state(event).1 == 1)
        }));
        // An attempt counts from its reservation, before the owner has the text.
        let mut handed = |event: &String| {
            let by_hook = hooked.matches(&format!("TEXT_{event}")).count();
            by_hook + copies(&mut native, event)
        };
        for event in &events {
            assert!(eventually(20_000, || handed(event) > 0), "{event} was lost");
        }
        for event in &events {
            assert_eq!(handed(event), 1, "{event}");
        }
    }
}

/// While one owner does not answer, the hooks of its own account and messages
/// to another account's running owner go on, and the held message is not sent
/// a second time.
#[test]
fn a_hung_owner_stalls_neither_hooks_nor_another_account() {
    let unit = Unit::start_messaging(HARNESSES);
    let [hung, healthy] = &unit.accounts;
    let mut natives = [hung, healthy].map(|account| running(account, Some("active_v1")));
    script(&mut natives[0], "stall");
    publish(healthy, hung, "held", true, None);
    assert!(eventually(20_000, || frames(&mut natives[0]).len() == 1));

    let started = Instant::now();
    script(&mut natives[1], "codex_accept");
    for event in ["first", "second"] {
        publish(hung, healthy, event, true, None);
        settled(&unit, hung, event, "native_accepted");
    }
    for (index, account) in [hung, healthy].into_iter().enumerate() {
        lifecycle(&mut natives[index], account, "PostToolUse");
    }
    // The hung exchange is bounded by 35 seconds.
    assert!(started.elapsed() < Duration::from_secs(20));
    assert_eq!(healthy.push_state("held"), ("invoking".to_owned(), 1));
    assert_eq!(frames(&mut natives[0]).len(), 1);
}
