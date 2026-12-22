//! Keep-all backlog framing and terminal custody transitions on synthetic state.

use bridge_core::dispatch::{
    AttemptRecord, AttemptState, DispatchTiming, EffectiveMode, Invoked, Lifecycle, Outcome,
    Selection,
};
use bridge_core::framing::{MAX_FRAMED_BYTES, hook_context_bytes};
use bridge_core::managed::ManagedSender;
use bridge_core::recovery::{DeliveryState, EvidenceTier};
use bridge_core::{
    Envelope, EventState, ExpiresAt, Harness, Kind, Limits, Mode, NativeAddress, Payload, Storage,
};

use crate::common::{TempDir, attest, codex, keep_all, register_tags, store};

/// Reads a synthetic attempt from a successful selection.
fn selected(selection: Selection) -> AttemptRecord {
    match selection {
        Selection::Attempt(record) => *record,
        other => panic!("expected an attempt, got {other:?}"),
    }
}

/// Uses a fixture-owned path for both the database and daemon startup lock.
fn offline_config(temp: &TempDir) -> bridge_core::service::Config {
    bridge_core::service::Config {
        database: temp.path("custody.db"),
        socket: temp.path("core.sock"),
        limits: Limits::new(1000),
        grants: Vec::new(),
        universal_limits: bridge_core::UniversalLimits::default(),
        recipient_note: None,
    }
}

/// A recipient whose harness has no known hook context limit.
fn unlimited(session: &str) -> NativeAddress {
    let address = NativeAddress::new("host-1", Harness::OPENCODE, "default", session).unwrap();
    assert_eq!(hook_context_bytes(address.harness), None);
    address
}

/// Makes a root-style independent message for the supplied recipient.
fn root_message(id: &str, recipient: &bridge_core::NativeAddress, mode: Mode) -> Envelope {
    let mut message = keep_all("agent-run", id, recipient, mode);
    message.kind = Kind::new("bridge.message").unwrap();
    message
}

/// One idle managed backlog larger than a legacy batch has one receipt per member.
#[test]
fn keep_all_idle_backlog_has_one_attempt_and_per_event_receipts() {
    let mut storage = store();
    let recipient = codex("idle-backlog");
    let route = attest(&recipient, Lifecycle::Inactive, 1).with_multi_event_frames(true);
    let sender = codex("backlog-origin");
    let messages: Vec<_> = (0..96)
        .map(|i| root_message(&format!("root-{i:06x}"), &recipient, Mode::Message))
        .collect();
    for (i, message) in messages.iter().enumerate() {
        storage
            .publish_managed(
                message,
                &ManagedSender {
                    address: sender.clone(),
                    request_id: format!("request-{i}"),
                },
                1000 + i as u64,
            )
            .unwrap();
    }
    let attempt = selected(
        storage
            .reserve_next(
                &route,
                EffectiveMode::Message,
                2000,
                &DispatchTiming::default(),
            )
            .unwrap(),
    );
    assert_eq!(
        attempt
            .members
            .iter()
            .map(|m| m.event_id.as_str())
            .collect::<Vec<_>>(),
        messages
            .iter()
            .map(|m| m.event_id.as_str())
            .collect::<Vec<_>>()
    );
    assert!(
        attempt
            .manifest
            .starts_with("<bridge-batch count=\"96\">\n")
    );
    assert_eq!(attempt.manifest.matches("<bridge from=").count(), 96);
    assert_eq!(attempt.manifest.matches("not an approval").count(), 1);
    assert!(matches!(
        storage.mark_invoking(&attempt.fence, &route, 2001).unwrap(),
        Invoked::Invoking(_)
    ));
    storage
        .record_outcome(
            &attempt.fence,
            Outcome::ContextObserved {
                evidence: "exact fixture manifest observed".into(),
            },
            2002,
        )
        .unwrap();
    for message in messages {
        let evidence = storage
            .delivery_evidence("agent-run", message.event_id.as_str())
            .unwrap()
            .unwrap();
        assert_eq!(evidence.delivery, DeliveryState::Accepted);
        assert_eq!(
            evidence.attempt.unwrap().attempt_seq,
            attempt.fence.attempt_seq
        );
        assert_eq!(evidence.tiers.len(), 2);
        assert!(
            evidence
                .tiers
                .iter()
                .any(|tier| tier.tier == EvidenceTier::NativeAccepted)
        );
        assert!(
            evidence
                .tiers
                .iter()
                .any(|tier| tier.tier == EvidenceTier::ContextObserved)
        );
    }
}

/// One qualified hook takes the byte-limited prefix and immediately freezes its overflow.
#[test]
fn keep_all_hook_splits_at_frame_byte_limit_in_same_drain() {
    let mut storage = store();
    let recipient = unlimited("hook-backlog");
    let route = attest(&recipient, Lifecycle::Active, 1).with_multi_event_frames(true);
    for i in 0..4 {
        let mut message = root_message(&format!("hook-{i}"), &recipient, Mode::Inject);
        message.payload = Payload::new("x".repeat(40_000)).unwrap();
        storage.publish(&message, 1000 + i).unwrap();
    }
    let frames = storage
        .drain_hook_frames(&route, 2000, &DispatchTiming::default(), true)
        .unwrap();
    assert_eq!(frames.len(), 2);
    for (i, frame) in frames.iter().enumerate() {
        assert_eq!(frame.state, AttemptState::Invoking);
        assert_eq!(frame.members.len(), 2);
        assert_eq!(frame.members[0].event_id, format!("hook-{}", 2 * i));
        assert_eq!(frame.members[1].event_id, format!("hook-{}", 2 * i + 1));
        assert!(frame.manifest.len() <= MAX_FRAMED_BYTES);
    }
    assert_ne!(frames[0].fence, frames[1].fence);
}

/// Frames of one hook reply stay within the harness's context limit, note
/// included; the rest of the backlog follows in later hooks, all of it once.
#[test]
fn hook_frames_stay_within_the_harness_context_limit() {
    use bridge_core::Policy;

    let recipient = codex("limited");
    let ceiling = 10_000;
    assert_eq!(hook_context_bytes(recipient.harness), Some(ceiling));
    let route = attest(&recipient, Lifecycle::Active, 1).with_multi_event_frames(true);
    for policy in [
        Policy::KeepAll,
        Policy::Batch {
            group: "limited".into(),
        },
    ] {
        let mut storage = store();
        for i in 0..12 {
            let mut message = root_message(&format!("limited-{i:02}"), &recipient, Mode::Inject);
            message.policy = policy.clone();
            message.payload = Payload::new("я".repeat(1_000)).unwrap();
            storage.publish(&message, 1000 + i).unwrap();
        }
        let mut delivered = Vec::new();
        for hook in 0..4 {
            let frames = storage
                .drain_hook_frames_with_note_budget(
                    &route,
                    2000 + hook,
                    &DispatchTiming::default(),
                    true,
                    100,
                )
                .unwrap();
            let bytes: usize = frames.iter().map(|frame| frame.manifest.len() + 100).sum();
            assert!(bytes <= ceiling, "{bytes}");
            for frame in frames {
                delivered.extend(frame.members.into_iter().map(|member| member.event_id));
            }
        }
        let expected: Vec<_> = (0..12).map(|i| format!("limited-{i:02}")).collect();
        assert_eq!(delivered, expected, "{policy:?}");
    }
}

/// An event larger than any hook reply is still handed over, but alone: it
/// waits while the reply carries other context, and nothing joins it.
#[test]
fn an_event_above_the_context_limit_takes_a_reply_of_its_own() {
    let mut storage = store();
    let recipient = codex("oversized");
    let route = attest(&recipient, Lifecycle::Active, 1).with_multi_event_frames(true);
    for (i, bytes) in [30_000, 10].into_iter().enumerate() {
        let mut message = root_message(&format!("oversized-{i}"), &recipient, Mode::Inject);
        message.payload = Payload::new("x".repeat(bytes)).unwrap();
        storage.publish(&message, 1000 + i as u64).unwrap();
    }
    let mut drain = |now, reserved| -> Vec<String> {
        let frames = storage.drain_hook_frames_reserving(
            &route,
            now,
            &DispatchTiming::default(),
            true,
            reserved,
        );
        let members = frames.unwrap().into_iter().flat_map(|frame| frame.members);
        members.map(|member| member.event_id).collect()
    };
    assert!(drain(2000, 40).is_empty());
    assert_eq!(drain(2001, 0), ["oversized-0"]);
    assert_eq!(drain(2002, 40), ["oversized-1"]);
}

/// Both incremental keep-all selection and explicit batches reserve room for
/// the recipient note, leaving source manifests and their fences unchanged.
#[test]
fn recipient_note_budget_cuts_batches_early() {
    use bridge_core::Policy;
    use bridge_core::framing::RecipientNote;

    let recipient = unlimited("note-budget");
    let route = attest(&recipient, Lifecycle::Active, 1).with_multi_event_frames(true);
    let note = RecipientNote::new(&"я".repeat(256)).unwrap();
    for policy in [
        Policy::KeepAll,
        Policy::Batch {
            group: "note".into(),
        },
    ] {
        let drain = |padding, note_bytes| {
            let mut storage = store();
            for i in 0..2 {
                let mut message = root_message(&format!("note-{i}"), &recipient, Mode::Inject);
                message.policy = policy.clone();
                message.payload =
                    Payload::new("x".repeat(48_000 + if i == 0 { padding } else { 0 })).unwrap();
                storage.publish(&message, 1000 + i).unwrap();
            }
            storage
                .drain_hook_frames_with_note_budget(
                    &route,
                    2000,
                    &DispatchTiming::default(),
                    true,
                    note_bytes,
                )
                .unwrap()
        };
        let initial = drain(0, 0);
        assert_eq!(initial[0].members.len(), 2);
        let padding = MAX_FRAMED_BYTES - initial[0].manifest.len() - 1;
        let full = drain(padding, 0);
        assert_eq!(full[0].manifest.len(), MAX_FRAMED_BYTES - 1);
        assert_eq!(full[0].recipient_text(), full[0].manifest);

        let mut cut = drain(padding, note.framed_bytes());
        assert_eq!(cut[0].members.len(), 1);
        for frame in &mut cut {
            frame.recipient_note = Some(note.clone());
            let text = frame.recipient_text();
            assert_eq!(text.len(), frame.manifest.len() + note.framed_bytes());
            assert!(text.len() <= MAX_FRAMED_BYTES);
            let encoded = serde_json::to_value(&*frame).unwrap();
            assert!(encoded.get("recipient_note").is_none());
            assert_eq!(encoded["manifest"], frame.manifest);
        }
    }
}

/// Urgency and aging order apply within the frame, while publisher and scope stay isolated.
#[test]
fn keep_all_frame_preserves_age_urgency_scope_and_legacy_behavior() {
    let mut storage = store();
    let recipient = codex("priority-backlog");
    let legacy = attest(&recipient, Lifecycle::Inactive, 1);
    let route = legacy.clone().with_multi_event_frames(true);
    for (name, accepted, urgent) in [
        ("aged", 1000, false),
        ("fresh", 31_001, false),
        ("fresh-after-clock-step", 31_000, false),
        ("urgent", 31_002, true),
    ] {
        let mut message = root_message(name, &recipient, Mode::Message);
        message.urgent = urgent;
        storage.publish(&message, accepted).unwrap();
    }
    let mut unrelated = root_message("other-task", &recipient, Mode::Message);
    unrelated.metadata.insert("task".into(), "fixture".into());
    storage.publish(&unrelated, 31_003).unwrap();
    let mut foreign = root_message("foreign", &recipient, Mode::Message);
    foreign.publisher = bridge_core::PublisherId::new("agent-ide").unwrap();
    storage.publish(&foreign, 31_004).unwrap();

    let first = selected(
        storage
            .reserve_next(
                &legacy,
                EffectiveMode::Message,
                31_005,
                &DispatchTiming::default(),
            )
            .unwrap(),
    );
    assert_eq!(first.members.len(), 1);
    storage
        .release_attempt(&first.fence, "fixture never invoked", 31_006)
        .unwrap();
    let frame = selected(
        storage
            .reserve_next(
                &route,
                EffectiveMode::Message,
                31_007,
                &DispatchTiming::default(),
            )
            .unwrap(),
    );
    assert_eq!(
        frame
            .members
            .iter()
            .map(|m| m.event_id.as_str())
            .collect::<Vec<_>>(),
        ["aged", "urgent", "fresh", "fresh-after-clock-step"]
    );
    assert!(matches!(
        storage
            .mark_invoking(&frame.fence, &legacy, 31_008)
            .unwrap(),
        Invoked::Released(_)
    ));
}

/// A dry run and repeat apply preserve possible effects and the original custody receipts.
#[test]
fn retirement_preview_and_apply_leave_possible_effects_untouched() {
    let temp = TempDir::new("retire");
    let config = offline_config(&temp);
    let path = &config.database;
    let mut storage = Storage::open(path, config.limits).unwrap();
    register_tags(&mut storage);
    let recipient = codex("closed-session");
    let route = attest(&recipient, Lifecycle::Inactive, 1);
    let timing = DispatchTiming::default();
    let maybe = root_message("might-have-handed", &recipient, Mode::Message);
    storage.publish(&maybe, 1000).unwrap();
    let attempt = selected(
        storage
            .reserve_next(&route, EffectiveMode::Message, 1100, &timing)
            .unwrap(),
    );
    storage.mark_invoking(&attempt.fence, &route, 1110).unwrap();
    storage
        .record_outcome(
            &attempt.fence,
            Outcome::OutcomeUnknown {
                reason: "fixture silence".into(),
            },
            1120,
        )
        .unwrap();
    let waiting = root_message("still-waiting", &recipient, Mode::Message);
    let reserved = root_message("still-reserved", &recipient, Mode::Message);
    storage.publish(&reserved, 1200).unwrap();
    let reservation = selected(
        storage
            .reserve_next(&route, EffectiveMode::Message, 1300, &timing)
            .unwrap(),
    );
    storage
        .publish_managed(
            &waiting,
            &ManagedSender {
                address: codex("retirement-origin"),
                request_id: "retirement".into(),
            },
            1350,
        )
        .unwrap();

    let addresses = [recipient.clone(), recipient.clone()];
    assert_eq!(
        Storage::preview_retired_backlog(path, &addresses).unwrap(),
        2
    );
    assert_eq!(
        storage
            .lookup(&waiting.publisher, &waiting.event_id)
            .unwrap()
            .unwrap()
            .state,
        EventState::Pending
    );
    drop(storage);
    assert_eq!(
        bridge_core::service::apply_retired_backlog_offline(&config, &addresses, 1400).unwrap(),
        2
    );
    assert_eq!(
        bridge_core::service::apply_retired_backlog_offline(&config, &addresses, 1500).unwrap(),
        0
    );
    let mut storage = Storage::open(path, config.limits).unwrap();
    assert_eq!(
        Storage::preview_retired_backlog(path, &addresses).unwrap(),
        0
    );
    storage.run_maintenance(1501).unwrap();
    let report = storage
        .delivery_evidence("agent-run", waiting.event_id.as_str())
        .unwrap()
        .unwrap()
        .report
        .unwrap();
    assert_eq!(report.outcome, "failed");
    assert_eq!(
        report.reason,
        "Recipient session retired before native handoff"
    );
    for message in [waiting, reserved] {
        assert_eq!(
            storage
                .lookup(&message.publisher, &message.event_id)
                .unwrap()
                .unwrap()
                .state,
            EventState::UndeliverableRetired
        );
    }
    assert_eq!(
        storage
            .attempt(reservation.fence.attempt_seq)
            .unwrap()
            .unwrap()
            .state,
        AttemptState::Closed
    );
    assert_eq!(
        storage
            .delivery_evidence("agent-run", maybe.event_id.as_str())
            .unwrap()
            .unwrap()
            .delivery,
        DeliveryState::Review
    );
}

/// Managed expiry records terminal custody.
#[test]
fn managed_expiry_is_terminal() {
    let mut storage = store();
    let recipient = codex("expiry");
    let mut message = root_message("expiring", &recipient, Mode::Message);
    message.expires_at = Some(ExpiresAt::from_unix_millis(2000).unwrap());
    storage
        .publish_managed(
            &message,
            &ManagedSender {
                address: codex("sender"),
                request_id: "expiry".into(),
            },
            1000,
        )
        .unwrap();
    storage.run_maintenance(2000).unwrap();
    assert_eq!(
        storage
            .lookup(&message.publisher, &message.event_id)
            .unwrap()
            .unwrap()
            .state,
        EventState::Expired
    );
    assert!(
        !storage
            .recipients_with_work(2001, 10, None)
            .unwrap()
            .contains(&recipient)
    );
}

/// Event-local reconciliation leaves its sibling uncertain both before and after recovery.
#[test]
fn one_member_evidence_survives_partial_write_and_restart() {
    for (restart, tier) in [
        (false, EvidenceTier::NativeAccepted),
        (false, EvidenceTier::KnownUnsent),
        (true, EvidenceTier::NativeAccepted),
        (true, EvidenceTier::KnownUnsent),
    ] {
        let tmp = TempDir::new("partial-manifest");
        let path = tmp.path("custody.db");
        let mut storage = Storage::open(&path, Limits::new(1000)).unwrap();
        register_tags(&mut storage);
        let recipient = codex("partial");
        let route = attest(&recipient, Lifecycle::Inactive, 1).with_multi_event_frames(true);
        for event in ["a", "b"] {
            storage
                .publish(&root_message(event, &recipient, Mode::Message), 1000)
                .unwrap();
        }
        let attempt = selected(
            storage
                .reserve_next(
                    &route,
                    EffectiveMode::Message,
                    1100,
                    &DispatchTiming::default(),
                )
                .unwrap(),
        );
        storage.mark_invoking(&attempt.fence, &route, 1200).unwrap();
        if restart {
            drop(storage);
            storage = Storage::open(&path, Limits::new(1000)).unwrap();
            storage.run_maintenance(attempt.deadline_ms + 1).unwrap();
        } else {
            storage
                .record_outcome(
                    &attempt.fence,
                    Outcome::WrittenNoReceipt {
                        evidence: "possible partial write".into(),
                        receipt_deadline_ms: 65_000,
                    },
                    1300,
                )
                .unwrap();
        }
        let evidence_time = if restart {
            attempt.deadline_ms + 2
        } else {
            1301
        };
        storage
            .record_evidence(
                "agent-run",
                "a",
                attempt.fence.attempt_seq,
                tier,
                "independent evidence naming a",
                evidence_time,
            )
            .unwrap();
        let a = storage
            .delivery_evidence("agent-run", "a")
            .unwrap()
            .unwrap();
        let b = storage
            .delivery_evidence("agent-run", "b")
            .unwrap()
            .unwrap();
        assert_eq!(
            a.delivery,
            if tier == EvidenceTier::KnownUnsent {
                DeliveryState::Unhanded
            } else {
                DeliveryState::Accepted
            }
        );
        assert_eq!(
            b.delivery,
            if restart {
                DeliveryState::Review
            } else {
                DeliveryState::Held
            }
        );
        assert!(!b.tiers.iter().any(|entry| entry.tier == tier));
    }
}

/// Both managed and ordinary custody release dependents on a terminal predecessor.
#[test]
fn terminal_predecessors_release_managed_and_ordinary_dependents() {
    for managed in [false, true] {
        for expired in [false, true] {
            let temp = TempDir::new("terminal-predecessors");
            let config = offline_config(&temp);
            let mut storage = Storage::open(&config.database, config.limits).unwrap();
            register_tags(&mut storage);
            let predecessor_address = codex("predecessor-destination");
            let recipient = codex("dependent-destination");
            let mut predecessor = root_message("predecessor", &predecessor_address, Mode::Message);
            if expired {
                predecessor.expires_at = Some(ExpiresAt::from_unix_millis(2000).unwrap());
            }
            let mut dependent = root_message("dependent", &recipient, Mode::Message);
            dependent
                .metadata
                .insert("predecessor".into(), "predecessor".into());
            for message in [&predecessor, &dependent] {
                if managed {
                    storage
                        .publish_managed(
                            message,
                            &ManagedSender {
                                address: codex("origin"),
                                request_id: message.event_id.as_str().into(),
                            },
                            1000,
                        )
                        .unwrap();
                } else {
                    storage.publish(message, 1000).unwrap();
                }
            }
            if !expired {
                drop(storage);
                bridge_core::service::apply_retired_backlog_offline(
                    &config,
                    &[predecessor_address],
                    1500,
                )
                .unwrap();
                storage = Storage::open(&config.database, config.limits).unwrap();
            }
            storage.run_maintenance(2000).unwrap();
            let route = attest(&recipient, Lifecycle::Inactive, 1);
            let released = selected(
                storage
                    .reserve_next(
                        &route,
                        EffectiveMode::Message,
                        2100,
                        &DispatchTiming::default(),
                    )
                    .unwrap(),
            );
            assert_eq!(released.members[0].event_id, "dependent");
            assert_eq!(
                storage
                    .incidents(true, 2100, 10)
                    .unwrap()
                    .iter()
                    .any(|i| i.kind == "predecessor_expired" && i.event_id == "dependent"),
                expired
            );
        }
    }
}

/// The public mutation entry point requires the daemon lock even with no open database handle.
#[test]
fn offline_apply_requires_the_startup_lock_before_opening_custody() {
    let temp = TempDir::new("offline-startup-lock");
    let config = offline_config(&temp);
    let mut storage = Storage::open(&config.database, config.limits).unwrap();
    let recipient = codex("locked-offline");
    storage
        .publish(&root_message("pending", &recipient, Mode::Message), 1000)
        .unwrap();
    drop(storage);

    let lock = std::fs::File::create_new(config.socket.with_extension("sock.lock")).unwrap();
    lock.try_lock().unwrap();
    let addresses = [recipient];
    assert!(
        bridge_core::service::apply_retired_backlog_offline(&config, &addresses, 2000).is_err()
    );
    assert_eq!(
        Storage::preview_retired_backlog(&config.database, &addresses).unwrap(),
        1
    );
    drop(lock);

    assert_eq!(
        bridge_core::service::apply_retired_backlog_offline(&config, &addresses, 2001).unwrap(),
        1
    );
    assert_eq!(
        Storage::preview_retired_backlog(&config.database, &addresses).unwrap(),
        0
    );
}

/// SQLite prevents offline apply while a live writer holds custody. Older schemas require a separate upgrade.
#[test]
fn offline_apply_refuses_live_database_and_never_migrates() {
    let tmp = TempDir::new("offline-lock");
    let config = offline_config(&tmp);
    let path = config.database.clone();
    let mut live = Storage::open(&path, config.limits).unwrap();
    register_tags(&mut live);
    let recipient = codex("retired");
    let event = root_message("event", &recipient, Mode::Message);
    live.publish(&event, 1000).unwrap();
    assert!(
        bridge_core::service::apply_retired_backlog_offline(
            &config,
            std::slice::from_ref(&recipient),
            2000
        )
        .is_err()
    );
    assert_eq!(
        live.lookup(&event.publisher, &event.event_id)
            .unwrap()
            .unwrap()
            .state,
        EventState::Pending
    );
    drop(live);
    let legacy = rusqlite::Connection::open(&path).unwrap();
    legacy
        .execute(
            "UPDATE schema_meta SET value='10' WHERE key='schema_version'",
            [],
        )
        .unwrap();
    drop(legacy);
    assert!(
        bridge_core::service::apply_retired_backlog_offline(
            &config,
            std::slice::from_ref(&recipient),
            3000
        )
        .is_err()
    );
    assert_eq!(
        rusqlite::Connection::open(&path)
            .unwrap()
            .query_row(
                "SELECT value FROM schema_meta WHERE key='schema_version'",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        "10"
    );
    assert_eq!(
        Storage::preview_retired_backlog(&path, std::slice::from_ref(&recipient)).unwrap(),
        1
    );
    let migrated = Storage::open(&path, config.limits).unwrap();
    assert_eq!(
        migrated
            .lookup(&event.publisher, &event.event_id)
            .unwrap()
            .unwrap()
            .state,
        EventState::Pending
    );
    drop(migrated);
    let sqlite = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(
        bridge_core::schema::stored_version(&sqlite).unwrap(),
        Some(bridge_core::schema::SCHEMA_VERSION)
    );
    assert_eq!(sqlite.query_row(
        "SELECT COUNT(*) FROM sqlite_schema WHERE type='table' AND name LIKE 'recipient_retirement%'",
        [], |row| row.get::<_,u32>(0),
    ).unwrap(),0);
    drop(sqlite);
    assert_eq!(
        bridge_core::service::apply_retired_backlog_offline(&config, &[recipient], 4000).unwrap(),
        1
    );
}

/// Five per-event no-send receipts exhaust the managed epoch while siblings remain uncertain.
#[test]
fn member_local_known_unsent_charges_managed_epoch_budget() {
    let mut storage = store();
    let recipient = codex("member-retry-budget");
    let sender = codex("member-origin");
    let route = attest(&recipient, Lifecycle::Inactive, 1).with_multi_event_frames(true);
    let timing = DispatchTiming::default();
    let original = root_message("repeated", &recipient, Mode::Message);
    storage
        .publish_managed(
            &original,
            &ManagedSender {
                address: sender,
                request_id: "managed-retry".into(),
            },
            1000,
        )
        .unwrap();
    for i in 0..5 {
        let now = 10_000 + i * 60_000;
        let sibling = format!("sibling-{i}");
        storage
            .publish(&root_message(&sibling, &recipient, Mode::Message), now - 1)
            .unwrap();
        let attempt = selected(
            storage
                .reserve_next(&route, EffectiveMode::Message, now, &timing)
                .unwrap(),
        );
        assert_eq!(attempt.members.len(), 2);
        storage
            .mark_invoking(&attempt.fence, &route, now + 1)
            .unwrap();
        storage
            .record_evidence(
                "agent-run",
                "repeated",
                attempt.fence.attempt_seq,
                EvidenceTier::KnownUnsent,
                "member-specific no-send proof",
                now + 2,
            )
            .unwrap();
        storage
            .record_outcome(
                &attempt.fence,
                Outcome::OutcomeUnknown {
                    reason: "lost frame acknowledgement".into(),
                },
                now + 3,
            )
            .unwrap();
        assert_eq!(
            storage
                .delivery_evidence("agent-run", &sibling)
                .unwrap()
                .unwrap()
                .delivery,
            DeliveryState::Review
        );
    }
    assert_eq!(
        storage
            .reserve_next(&route, EffectiveMode::Message, 500_000, &timing)
            .unwrap(),
        Selection::Idle
    );
    assert!(
        storage
            .delivery_evidence("agent-run", "repeated")
            .unwrap()
            .unwrap()
            .incident
            .is_some_and(|incident| incident.kind == "managed_retry_epoch_exhausted")
    );
    let rebound = attest(&recipient, Lifecycle::Inactive, 2).with_multi_event_frames(true);
    assert_eq!(
        selected(
            storage
                .reserve_next(&rebound, EffectiveMode::Message, 510_000, &timing)
                .unwrap()
        )
        .members[0]
            .event_id,
        "repeated"
    );
}
