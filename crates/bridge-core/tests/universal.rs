//! Real isolated SQLite/socket controls for generic unknown producers. No
//! consumer source, installed daemon or real native session is touched.
use crate::common;
use bridge_core::dispatch::{DispatchTiming, EffectiveMode, Lifecycle, Outcome, Selection};
use bridge_core::service::GrantConfig;
use bridge_core::{
    ProducerAuthorizer, ProducerPolicy, Storage, UniversalLimits, VerifiedRegistration,
};
use bridge_protocol::*;
use common::{TempDir, attest, codex};
use std::sync::Arc;

/// Synthetic configured credentials; these are not installed or actual secrets.
const TOKEN: &str = "fixture-report-maker-token";
/// A second independent unknown producer credential used for privacy controls.
const OTHER: &str = "fixture-second-producer-token";
/// Arbitrary unknown producer config; opt-in policy is fully declarative.
fn grant(token: &str, producer: &str) -> GrantConfig {
    GrantConfig {
        token: token.into(),
        publisher: producer.into(),
        recipients: vec!["*".into()],
        kinds: vec!["done".into(), "progress".into()],
        modes: vec!["message".into(), "inject".into(), "auto".into()],
        policies: vec!["keep_all".into(), "latest".into(), "batch".into()],
        admin: false,
        managed_feedback: false,
        diagnostics: false,
        producer_v1: Some(ProducerPolicy {
            registration: true,
            native_scopes: vec!["*".into()],
            reply_policies: vec!["self".into(), "shared_session".into()],
            direct_address: true,
            delivery_scopes: true,
            ..ProducerPolicy::default()
        }),
    }
}
/// Opens a fresh isolated fixture store with the same immutable authority for
/// arbitrary producers. Reopening reinstalls credentials without losing IDs.
fn store(path: &std::path::Path) -> Storage {
    let mut storage = Storage::open(path, bridge_core::Limits::new(100)).unwrap();
    storage
        .install_producer_authorizer(Arc::new(
            ProducerAuthorizer::new(&[
                grant(TOKEN, "report-maker"),
                grant(OTHER, "unknown-next-tool"),
            ])
            .unwrap(),
        ))
        .unwrap();
    storage
        .register_source_tag("report-maker", "report-maker")
        .unwrap();
    storage
        .register_source_tag("unknown-next-tool", "unknown-next-tool")
        .unwrap();
    storage
}
/// A genuine-looking fixture fact; only synthetic trusted test code creates it.
fn origin(use_key: &str, actor: &str) -> VerifiedRegistration {
    VerifiedRegistration {
        caller_address: codex("caller"),
        native_actor_id: actor.into(),
        actor_role: ActorRole::Root,
        destination: codex("caller"),
        observed_at_ms: 990,
        endpoint_epoch: 1,
        harness_pid: 42,
        harness_start_time: 900,
        evidence_use_key: use_key.into(),
        evidence_expires_at_ms: 5000,
    }
}
/// Product-independent registration intention; no native evidence is a wire
/// argument in this trusted core fixture.
fn registration(operation: &str) -> RegisterCallParams {
    RegisterCallParams {
        operation_key: operation.into(),
        evidence: None,
        reply_policy: ReplyPolicy::SelfActor,
        allowed_modes: None,
        allowed_kinds: None,
        max_payload_bytes: None,
        route_expires_at_ms: None,
        assertion_audience: None,
        invocation_key: None,
    }
}
/// Opaque generic publication into a route, with optional producer lifetime.
fn publication(route: &str, event: &str, lifetime: Option<&str>) -> PublishParams {
    PublishParams {
        urgent: false,
        destination: Destination::Route {
            route_key: route.into(),
        },
        event_id: event.into(),
        kind: "done".into(),
        payload: Payload::new("opaque producer result").unwrap(),
        mode: Mode::Message,
        policy: Policy::KeepAll,
        metadata: Metadata::new(),
        expires_at_ms: None,
        ttl_ms: None,
        delivery_scope_key: lifetime.map(str::to_owned),
    }
}

/// Actual v1 latest publications expose independent lifetime watermarks while
/// legacy scopes remain readable and malformed retained scopes fail closed.
#[test]
fn scoped_latest_retention_uses_the_lifetime_watermark() {
    let dir = TempDir::new("retention-scope");
    let path = dir.path("state.db");
    let mut storage = store(&path);
    let route = storage
        .register_call(
            TOKEN,
            "register",
            &registration("job"),
            Some(&origin("use", "root")),
            &|| 1000,
        )
        .unwrap();
    for (id, lifetime, revision) in [
        ("a1", Some("one"), 1),
        ("a2", Some("one"), 2),
        ("b1", Some("two"), 7),
        ("legacy", None, 3),
    ] {
        let mut event = publication(&route.route_key, id, lifetime);
        event.policy = Policy::Latest {
            stream: "view".into(),
            revision,
        };
        storage.publish_v1(TOKEN, &event, &|| 1001).unwrap();
    }
    for (id, expected) in [("a1", 2), ("a2", 2), ("b1", 7), ("legacy", 3)] {
        assert_eq!(
            storage
                .retention("report-maker", id)
                .unwrap()
                .unwrap()
                .latest_watermark,
            Some(expected)
        );
    }
    let sql = rusqlite::Connection::open(&path).unwrap();
    for malformed in [
        "broken".to_string(),
        [
            "report-maker",
            "x",
            "done",
            "message",
            "",
            "",
            "latest",
            "view",
            "wrong",
        ]
        .join("\u{1f}"),
    ] {
        sql.execute(
            "UPDATE events SET scope_key=?1 WHERE event_id='a1'",
            [malformed],
        )
        .unwrap();
        assert!(matches!(
            storage.retention("report-maker", "a1"),
            Err(bridge_core::CoreError::Integrity(_))
        ));
    }
}

/// Retiring a lifetime permanently rejects manual retries. A late unsent
/// result never disposes earlier possible effects; zero-effect work closes,
/// and neither kind remains in the scheduler's eligible rotation.
#[test]
fn retired_scope_unsent_preserves_history_and_rejects_retry() {
    use bridge_core::recovery::{DeliveryState, EvidenceTier};
    for history in [false, true] {
        for deferred in [false, true] {
            let dir = TempDir::new("retired-unsent");
            let mut storage = store(&dir.path("state.db"));
            let route = storage
                .register_call(
                    TOKEN,
                    "register",
                    &registration("job"),
                    Some(&origin("use", "root")),
                    &|| 1000,
                )
                .unwrap();
            storage
                .publish_v1(
                    TOKEN,
                    &publication(&route.route_key, "event", Some("life")),
                    &|| 1001,
                )
                .unwrap();
            let recipient = codex("caller");
            let attestation = attest(&recipient, Lifecycle::Inactive, 1);
            let Selection::Attempt(mut current) = storage
                .reserve_next(
                    &attestation,
                    EffectiveMode::Message,
                    1002,
                    &DispatchTiming::default(),
                )
                .unwrap()
            else {
                panic!("reservation")
            };
            storage
                .mark_invoking(&current.fence, &attestation, 1003)
                .unwrap();
            if history {
                storage
                    .record_outcome(
                        &current.fence,
                        Outcome::OutcomeUnknown {
                            reason: "fixture original unknown".into(),
                        },
                        1004,
                    )
                    .unwrap();
                storage
                    .authorize_manual_retry(
                        "report-maker",
                        "event",
                        "operator",
                        "fixture deliberate duplicate risk",
                        1005,
                    )
                    .unwrap();
                let Selection::Attempt(next) = storage
                    .reserve_next(
                        &attestation,
                        EffectiveMode::Message,
                        1006,
                        &DispatchTiming::default(),
                    )
                    .unwrap()
                else {
                    panic!("retry reservation")
                };
                current = next;
                storage
                    .mark_invoking(&current.fence, &attestation, 1007)
                    .unwrap();
            }
            storage
                .retire_delivery_scope(
                    TOKEN,
                    "retire",
                    &RetireDeliveryScopeParams {
                        scope_key: "life".into(),
                        action: RetirementAction::RetireUnhanded,
                    },
                    &|| 1008,
                )
                .unwrap();
            storage
                .record_outcome(
                    &current.fence,
                    if deferred {
                        Outcome::DeferredKnownUnsent {
                            evidence: "fixture current owner deferred before native effect".into(),
                        }
                    } else {
                        Outcome::KnownUnsent {
                            evidence: "fixture latest helper never wrote".into(),
                        }
                    },
                    1009,
                )
                .unwrap();
            let evidence = storage
                .delivery_evidence("report-maker", "event")
                .unwrap()
                .unwrap();
            assert_eq!(
                evidence.delivery,
                if history {
                    DeliveryState::Review
                } else {
                    DeliveryState::Disposed
                }
            );
            if history {
                assert!(
                    evidence
                        .tiers
                        .iter()
                        .any(|row| row.tier == EvidenceTier::Unknown)
                );
                assert!(
                    evidence.incident.is_some(),
                    "preserved uncertainty stays visible"
                );
            }
            assert!(
                storage
                    .authorize_manual_retry(
                        "report-maker",
                        "event",
                        "operator",
                        "fixture blocked retry",
                        1010
                    )
                    .is_err()
            );
            assert!(
                storage
                    .recipients_with_work(100_000, 100, None)
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(
                storage
                    .reserve_next(
                        &attestation,
                        EffectiveMode::Message,
                        100_000,
                        &DispatchTiming::default()
                    )
                    .unwrap(),
                Selection::Idle
            );
            assert!(
                storage
                    .next_pending(&recipient.to_canonical_string(), 100)
                    .unwrap()
                    .is_empty()
            );
        }
    }
}

/// A still-uncertain retired event refuses operator retry without clearing
/// its retained incident, state or audit history.
#[test]
fn retired_scope_manual_retry_is_fenced_before_any_mutation() {
    let dir = TempDir::new("retired-retry");
    let mut storage = store(&dir.path("state.db"));
    let route = storage
        .register_call(
            TOKEN,
            "register",
            &registration("job"),
            Some(&origin("use", "root")),
            &|| 1000,
        )
        .unwrap();
    storage
        .publish_v1(
            TOKEN,
            &publication(&route.route_key, "event", Some("life")),
            &|| 1001,
        )
        .unwrap();
    let attestation = attest(&codex("caller"), Lifecycle::Inactive, 1);
    let Selection::Attempt(current) = storage
        .reserve_next(
            &attestation,
            EffectiveMode::Message,
            1002,
            &DispatchTiming::default(),
        )
        .unwrap()
    else {
        panic!("reservation")
    };
    storage
        .mark_invoking(&current.fence, &attestation, 1003)
        .unwrap();
    storage
        .record_outcome(
            &current.fence,
            Outcome::OutcomeUnknown {
                reason: "fixture unknown".into(),
            },
            1004,
        )
        .unwrap();
    storage
        .retire_delivery_scope(
            TOKEN,
            "retire",
            &RetireDeliveryScopeParams {
                scope_key: "life".into(),
                action: RetirementAction::RetireUnhanded,
            },
            &|| 1005,
        )
        .unwrap();
    let before = storage.delivery_evidence("report-maker", "event").unwrap();
    let audit = storage.audit_entries(100).unwrap();
    assert!(matches!(
        storage.authorize_manual_retry(
            "report-maker",
            "event",
            "operator",
            "fixture blocked retry",
            1006
        ),
        Err(bridge_core::CoreError::Fence(_))
    ));
    assert_eq!(
        storage.delivery_evidence("report-maker", "event").unwrap(),
        before
    );
    assert_eq!(storage.audit_entries(100).unwrap(), audit);
}

/// An orphan unhanded row from an older build cannot spin in work rotation or
/// appear dispatchable. Its content-free diagnostics expose the scope fence.
#[test]
fn retired_scope_legacy_unhanded_row_has_consistent_visible_fence() {
    let dir = TempDir::new("retired-orphan");
    let path = dir.path("state.db");
    let mut storage = store(&path);
    let route = storage
        .register_call(
            TOKEN,
            "register",
            &registration("job"),
            Some(&origin("use", "root")),
            &|| 1000,
        )
        .unwrap();
    storage
        .publish_v1(
            TOKEN,
            &publication(&route.route_key, "event", Some("life")),
            &|| 1001,
        )
        .unwrap();
    storage
        .retire_delivery_scope(
            TOKEN,
            "retire",
            &RetireDeliveryScopeParams {
                scope_key: "life".into(),
                action: RetirementAction::RetireUnhanded,
            },
            &|| 1002,
        )
        .unwrap();
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE events SET delivery='unhanded' WHERE event_id='event'",
            [],
        )
        .unwrap();
    let recipient = codex("caller");
    assert!(
        storage
            .recipients_with_work(2000, 100, None)
            .unwrap()
            .is_empty()
    );
    assert!(
        storage
            .next_pending(&recipient.to_canonical_string(), 100)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        storage
            .reserve_next(
                &attest(&recipient, Lifecycle::Inactive, 1),
                EffectiveMode::Message,
                2000,
                &DispatchTiming::default()
            )
            .unwrap(),
        Selection::Idle
    );
    assert!(
        storage
            .delivery_evidence("report-maker", "event")
            .unwrap()
            .unwrap()
            .hold_reason
            .unwrap()
            .contains("scope retired")
    );
}
/// Checks atomic claims/route/request commit, loss of receipt recovery, no
/// cross-producer evidence reuse and logical scopes surviving renewal/restart.
#[test]
fn registration_atomicity_replay_identity_and_restart() {
    let dir = TempDir::new("universal-registration");
    let path = dir.path("state.db");
    let mut storage = store(&path);
    let sql = rusqlite::Connection::open(&path).unwrap();
    sql.execute_batch("CREATE TRIGGER fail_request BEFORE INSERT ON registration_requests BEGIN SELECT RAISE(ABORT,'fixture rollback'); END;").unwrap();
    let err = storage
        .register_call(
            TOKEN,
            "req-1",
            &registration("job-1"),
            Some(&origin("use-1", "root")),
            &|| 1000,
        )
        .unwrap_err();
    assert_eq!(err.effect, Some(MutationEffect::NotCommitted));
    for table in [
        "return_routes",
        "registration_requests",
        "evidence_uses",
        "producer_scopes",
    ] {
        assert_eq!(
            sql.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r
                .get::<_, u64>(0))
                .unwrap(),
            0
        );
    }
    sql.execute_batch("DROP TRIGGER fail_request;").unwrap();
    let first = storage
        .register_call(
            TOKEN,
            "req-1",
            &registration("job-1"),
            Some(&origin("use-1", "root")),
            &|| 1000,
        )
        .unwrap();
    assert!(
        storage
            .register_call(
                OTHER,
                "foreign",
                &registration("other-job"),
                Some(&origin("use-1", "root")),
                &|| 1001
            )
            .is_err()
    );
    assert!(
        storage
            .register_call(
                TOKEN,
                "req-2",
                &registration("job-1"),
                Some(&origin("use-2", "other-actor")),
                &|| 1001
            )
            .is_err()
    );
    let mut renewed = origin("use-2", "root");
    renewed.endpoint_epoch = 9;
    renewed.harness_pid = 100;
    renewed.harness_start_time = 999;
    let again = storage
        .register_call(
            TOKEN,
            "req-2",
            &registration("job-1"),
            Some(&renewed),
            &|| 1002,
        )
        .unwrap();
    assert_eq!(again.route_key, first.route_key);
    assert_eq!(again.caller_scope, first.caller_scope);
    let committed = storage
        .registration_evidence_committed(TOKEN, "req-1", "use-1")
        .unwrap();
    assert_eq!(
        committed.claim,
        bridge_core::RegistrationClaimState::CommittedToRequest
    );
    drop(storage);
    let mut storage = store(&path);
    assert_eq!(
        storage
            .register_call(TOKEN, "req-1", &registration("job-1"), None, &|| 2000)
            .unwrap(),
        first
    );
    assert!(
        storage
            .register_call(TOKEN, "req-new", &registration("job-1"), None, &|| 2000)
            .is_err()
    );
    assert!(
        storage
            .registration_replay(TOKEN, "req-1", &registration("changed-job"))
            .is_err()
    );
}
/// Publication intent/envelope rollback is one transaction; close never changes
/// original custody and tagged address/route identities cannot be substituted.
#[test]
fn publication_intent_atomicity_close_and_cross_owner_privacy() {
    let dir = TempDir::new("universal-publish");
    let path = dir.path("state.db");
    let mut storage = store(&path);
    let route = storage
        .register_call(
            TOKEN,
            "register",
            &registration("job"),
            Some(&origin("use", "root")),
            &|| 1000,
        )
        .unwrap();
    let sql = rusqlite::Connection::open(&path).unwrap();
    sql.execute_batch("CREATE TRIGGER fail_intent BEFORE INSERT ON publication_intents BEGIN SELECT RAISE(ABORT,'fixture rollback'); END;").unwrap();
    let request = publication(&route.route_key, "event", None);
    assert_eq!(
        storage
            .publish_v1(TOKEN, &request, &|| 1001)
            .unwrap_err()
            .effect,
        Some(MutationEffect::NotCommitted)
    );
    assert_eq!(
        sql.query_row("SELECT COUNT(*) FROM events", [], |r| r.get::<_, u64>(0))
            .unwrap(),
        0
    );
    sql.execute_batch("DROP TRIGGER fail_intent;").unwrap();
    let first = storage.publish_v1(TOKEN, &request, &|| 1002).unwrap();
    storage
        .close_route(
            TOKEN,
            "close",
            &CloseRouteParams {
                route_key: route.route_key.clone(),
                reason: None,
            },
            &|| 1003,
        )
        .unwrap();
    assert!(
        storage
            .publish_v1(
                TOKEN,
                &publication(&route.route_key, "new-event", None),
                &|| 1004
            )
            .is_err()
    );
    assert_eq!(
        storage
            .publish_v1(TOKEN, &request, &|| 1004)
            .unwrap()
            .receipt,
        first.receipt
    );
    let mut changed = request.clone();
    changed.destination = Destination::Address {
        address: codex("caller").to_canonical_string(),
    };
    assert!(storage.publish_v1(TOKEN, &changed, &|| 1004).is_err());
    assert!(
        storage
            .publish_v1(
                OTHER,
                &publication(&route.route_key, "other", None),
                &|| 1004
            )
            .is_err()
    );
    assert!(matches!(
        storage
            .status_v1(
                OTHER,
                &StatusSelector::Route {
                    route_key: route.route_key
                },
                1004
            )
            .unwrap(),
        StatusResult::Route { route: None }
    ));
}
/// An urgent message reserved for a running recipient names its producer
/// scope, and retiring that scope prevents both its invocation and any later
/// selection.
#[test]
fn retired_scope_is_never_handed_to_a_running_recipient() {
    let dir = TempDir::new("retired-active");
    let mut storage = store(&dir.path("state.db"));
    let route = storage
        .register_call(
            TOKEN,
            "register",
            &RegisterCallParams {
                allowed_modes: Some(vec![Mode::Message, Mode::Inject]),
                ..registration("job")
            },
            Some(&origin("use", "root")),
            &|| 1000,
        )
        .unwrap();
    let mut event = publication(&route.route_key, "event", Some("life"));
    event.urgent = true;
    storage.publish_v1(TOKEN, &event, &|| 1001).unwrap();
    let owner = attest(&codex("caller"), Lifecycle::Active, 1).with_active_input(true);
    let reserve = |storage: &mut Storage, now| {
        storage
            .reserve_next(
                &owner,
                EffectiveMode::Message,
                now,
                &DispatchTiming::default(),
            )
            .unwrap()
    };
    let Selection::Attempt(record) = reserve(&mut storage, 1002) else {
        panic!("reservation")
    };
    assert_eq!(record.delivery_scope.as_deref(), Some("life"));
    storage
        .retire_delivery_scope(
            TOKEN,
            "retire",
            &RetireDeliveryScopeParams {
                scope_key: "life".into(),
                action: RetirementAction::RetireUnhanded,
            },
            &|| 1003,
        )
        .unwrap();
    assert!(storage.mark_invoking(&record.fence, &owner, 1004).is_err());
    assert_eq!(reserve(&mut storage, 1005), Selection::Idle);
}
/// Retiring before publication installs a permanent tombstone; exact event
/// replay and sibling scopes retain immutable facts across restart.
#[test]
fn retirement_tombstone_replay_and_scoped_coalescing() {
    let dir = TempDir::new("universal-retire");
    let path = dir.path("state.db");
    let mut storage = store(&path);
    let route = storage
        .register_call(
            TOKEN,
            "register",
            &registration("job"),
            Some(&origin("use", "root")),
            &|| 1000,
        )
        .unwrap();
    let retired = storage
        .retire_delivery_scope(
            TOKEN,
            "retire-first",
            &RetireDeliveryScopeParams {
                scope_key: "old-life".into(),
                action: RetirementAction::RetireUnhanded,
            },
            &|| 1001,
        )
        .unwrap();
    assert_eq!(retired.receipt.disposed, 0);
    assert!(
        storage
            .publish_v1(
                TOKEN,
                &publication(&route.route_key, "late", "old-life".into()),
                &|| 1002
            )
            .is_err()
    );
    let mut a = publication(&route.route_key, "a", Some("new-life"));
    a.policy = Policy::Latest {
        stream: "progress".into(),
        revision: 1,
    };
    let accepted = storage.publish_v1(TOKEN, &a, &|| 1003).unwrap();
    let mut b = a.clone();
    b.event_id = "b".into();
    b.delivery_scope_key = Some("sibling-life".into());
    storage.publish_v1(TOKEN, &b, &|| 1003).unwrap();
    let receipt = storage
        .retire_delivery_scope(
            TOKEN,
            "retire-new",
            &RetireDeliveryScopeParams {
                scope_key: "new-life".into(),
                action: RetirementAction::RetireUnhanded,
            },
            &|| 1004,
        )
        .unwrap();
    assert_eq!(receipt.receipt.disposed, 1);
    assert_eq!(
        storage.publish_v1(TOKEN, &a, &|| 1005).unwrap().receipt,
        accepted.receipt
    );
    assert!(matches!(
        storage
            .status_v1(
                TOKEN,
                &StatusSelector::Event {
                    event_id: "b".into()
                },
                1005
            )
            .unwrap(),
        StatusResult::Event {
            event: Some(EventStatus {
                delivery: DeliveryStatus {
                    delivery: DeliveryState::Unhanded,
                    ..
                },
                ..
            })
        }
    ));
    drop(storage);
    let mut storage = store(&path);
    assert!(
        storage
            .retire_delivery_scope(
                TOKEN,
                "retire-new",
                &RetireDeliveryScopeParams {
                    scope_key: "new-life".into(),
                    action: RetirementAction::RetireUnhanded
                },
                &|| 2000
            )
            .unwrap()
            .replayed
    );
    assert!(
        storage
            .publish_v1(
                TOKEN,
                &publication(&route.route_key, "late-again", Some("old-life")),
                &|| 2000
            )
            .is_err()
    );
}
/// A reservation is safely revoked; an already invoking unknown effect remains
/// retained, receives no second native attempt and keeps late evidence allowed.
#[test]
fn reserved_retirement_fences_invoking_and_preserves_unknown() {
    let dir = TempDir::new("universal-attempt");
    let path = dir.path("state.db");
    let mut storage = store(&path);
    let route = storage
        .register_call(
            TOKEN,
            "register",
            &registration("job"),
            Some(&origin("use", "root")),
            &|| 1000,
        )
        .unwrap();
    storage
        .publish_v1(
            TOKEN,
            &publication(&route.route_key, "reserved", Some("reserved-life")),
            &|| 1001,
        )
        .unwrap();
    let recipient = codex("caller");
    let attestation = attest(&recipient, Lifecycle::Inactive, 1);
    let Selection::Attempt(reserved) = storage
        .reserve_next(
            &attestation,
            EffectiveMode::Message,
            1002,
            &DispatchTiming::default(),
        )
        .unwrap()
    else {
        panic!("expected reservation")
    };
    let receipt = storage
        .retire_delivery_scope(
            TOKEN,
            "retire-reserved",
            &RetireDeliveryScopeParams {
                scope_key: "reserved-life".into(),
                action: RetirementAction::RetireUnhanded,
            },
            &|| 1003,
        )
        .unwrap();
    assert_eq!(receipt.receipt.disposed, 1);
    assert!(
        storage
            .mark_invoking(&reserved.fence, &attestation, 1004)
            .is_err()
    );
    storage
        .publish_v1(
            TOKEN,
            &publication(&route.route_key, "unknown", Some("unknown-life")),
            &|| 1004,
        )
        .unwrap();
    let Selection::Attempt(reserved) = storage
        .reserve_next(
            &attestation,
            EffectiveMode::Message,
            1005,
            &DispatchTiming::default(),
        )
        .unwrap()
    else {
        panic!("expected reservation")
    };
    storage
        .mark_invoking(&reserved.fence, &attestation, 1006)
        .unwrap();
    storage
        .record_outcome(
            &reserved.fence,
            Outcome::OutcomeUnknown {
                reason: "fixture uncertain handoff".into(),
            },
            1007,
        )
        .unwrap();
    let receipt = storage
        .retire_delivery_scope(
            TOKEN,
            "retire-unknown",
            &RetireDeliveryScopeParams {
                scope_key: "unknown-life".into(),
                action: RetirementAction::RetireUnhanded,
            },
            &|| 1008,
        )
        .unwrap();
    assert_eq!(receipt.receipt.preserved_possible_effect, 1);
    assert_eq!(receipt.receipt.disposed, 0);
    assert!(matches!(
        storage
            .reserve_next(
                &attestation,
                EffectiveMode::Message,
                1009,
                &DispatchTiming::default()
            )
            .unwrap(),
        Selection::Idle
    ));
}
/// Hard tombstone capacity and immutable authority installation never evict or
/// reopen prior identities, and expiry is sampled under the transaction lock.
#[test]
fn authority_capacity_and_commit_clock_are_explicit() {
    let dir = TempDir::new("universal-caps");
    let path = dir.path("state.db");
    let mut storage = store(&path);
    let auth = storage.producer_authorizer().unwrap();
    storage.install_producer_authorizer(auth).unwrap();
    assert!(
        storage
            .install_producer_authorizer(Arc::new(
                ProducerAuthorizer::new(&[grant(TOKEN, "report-maker")]).unwrap()
            ))
            .is_err()
    );
    storage
        .configure_universal_limits(UniversalLimits {
            max_open_routes: 1,
            max_retained_routes: 1,
            ..UniversalLimits::default()
        })
        .unwrap();
    assert!(
        storage
            .register_call(
                TOKEN,
                "expired",
                &registration("expired"),
                Some(&origin("expired-use", "root")),
                &|| 6000
            )
            .is_err()
    );
    let first = storage
        .register_call(
            TOKEN,
            "first",
            &registration("one"),
            Some(&origin("one-use", "root")),
            &|| 1000,
        )
        .unwrap();
    storage
        .close_route(
            TOKEN,
            "close-one",
            &CloseRouteParams {
                route_key: first.route_key,
                reason: None,
            },
            &|| 1001,
        )
        .unwrap();
    assert_eq!(
        storage
            .register_call(
                TOKEN,
                "second",
                &registration("two"),
                Some(&origin("two-use", "root")),
                &|| 1002
            )
            .unwrap_err()
            .class,
        ErrorClass::Capacity
    );
}

/// Current token/policy changes after restart do not rewrite accepted identity;
/// revoked credentials disclose nothing and narrower grants fence only new work.
#[test]
fn rotated_credential_and_tightened_policy_recover_only_history() {
    let dir = TempDir::new("universal-rotation");
    let path = dir.path("state.db");
    let mut storage = store(&path);
    let receipt = storage
        .register_call(
            TOKEN,
            "registration",
            &registration("job"),
            Some(&origin("use", "root")),
            &|| 1000,
        )
        .unwrap();
    let request = publication(&receipt.route_key, "event", None);
    let accepted = storage.publish_v1(TOKEN, &request, &|| 1001).unwrap();
    drop(storage);
    let rotated = "fixture-rotated-producer-token";
    let mut next = grant(rotated, "report-maker");
    next.kinds = vec!["progress".into()];
    next.producer_v1.as_mut().unwrap().registration = false;
    let mut storage = Storage::open(&path, bridge_core::Limits::new(100)).unwrap();
    storage
        .install_producer_authorizer(Arc::new(ProducerAuthorizer::new(&[next]).unwrap()))
        .unwrap();
    assert_eq!(
        storage
            .registration_replay(rotated, "registration", &registration("job"))
            .unwrap(),
        Some(receipt.clone())
    );
    assert_eq!(
        storage
            .publish_v1(rotated, &request, &|| 2000)
            .unwrap()
            .receipt,
        accepted.receipt
    );
    assert_eq!(
        storage
            .publish_v1(
                rotated,
                &publication(&receipt.route_key, "new-event", None),
                &|| 2000
            )
            .unwrap_err()
            .class,
        ErrorClass::Forbidden
    );
    assert_eq!(
        storage
            .registration_replay(TOKEN, "registration", &registration("job"))
            .unwrap_err()
            .class,
        ErrorClass::Auth
    );
}
/// Real protected-core Unix exchanges validate the public wire/correlation and
/// policy-only capabilities; native call verification remains adapter-owned.
#[test]
fn core_socket_v1_roundtrip_and_unknown_version_refusal() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    let dir = TempDir::new("universal-socket");
    let socket = common::short_socket("v1");
    let service = bridge_core::start_service(bridge_core::Config {
        database: dir.path("state.db"),
        socket: socket.clone(),
        limits: bridge_core::Limits::new(100),
        grants: vec![grant(TOKEN, "report-maker")],
        universal_limits: UniversalLimits::default(),
        recipient_note: None,
    })
    .unwrap();
    let request = Request::new(
        "publish-1",
        Secret::new(TOKEN),
        Operation::Publish(PublishParams {
            urgent: false,
            destination: Destination::Address {
                address: codex("socket-caller").to_canonical_string(),
            },
            ..publication("unused", "socket-event", None)
        }),
    )
    .unwrap();
    let mut stream = UnixStream::connect(&socket).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    stream
        .write_all(&encode_request(&request).unwrap())
        .unwrap();
    stream.write_all(b"\n").unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let response = decode_response(line.trim_end().as_bytes(), &request).unwrap();
    assert!(response.success);
    let caps = Request::new(
        "caps",
        Secret::new(TOKEN),
        Operation::Capabilities(CapabilitiesParams {}),
    )
    .unwrap();
    stream.write_all(&encode_request(&caps).unwrap()).unwrap();
    stream.write_all(b"\n").unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    let response = decode_response(line.trim_end().as_bytes(), &caps).unwrap();
    assert!(matches!(
        response.result,
        Some(OperationResult::Capabilities(Capabilities {
            features: Features {
                host_observations: false,
                ..
            },
            ..
        }))
    ));
    let mut unsupported = serde_json::to_value(&request).unwrap();
    unsupported["api_version"] = serde_json::json!(2);
    unsupported["request_id"] = serde_json::json!("unsupported");
    unsupported["params"]["event_id"] = serde_json::json!("must-not-exist");
    stream
        .write_all(serde_json::to_string(&unsupported).unwrap().as_bytes())
        .unwrap();
    stream.write_all(b"\n").unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    let response: Response = serde_json::from_str(line.trim_end()).unwrap();
    assert_eq!(response.error.unwrap().class, ErrorClass::Unsupported);
    assert!(matches!(
        service
            .with_storage(|s| s.status_v1(
                TOKEN,
                &StatusSelector::Event {
                    event_id: "must-not-exist".into()
                },
                2000
            ))
            .unwrap(),
        StatusResult::Event { event: None }
    ));
    drop(reader);
    drop(stream);
    service.shutdown();
    service.join();
}
/// Shared destination never merges actual native root/child actor scopes.
#[test]
fn root_and_child_scopes_remain_distinct_with_same_destination() {
    let dir = TempDir::new("universal-child");
    let path = dir.path("state.db");
    let mut storage = store(&path);
    let root = storage
        .register_call(
            TOKEN,
            "root",
            &registration("root-job"),
            Some(&origin("root-use", "root")),
            &|| 1000,
        )
        .unwrap();
    let mut child = origin("child-use", "child-1");
    child.actor_role = ActorRole::Child;
    let mut intent = registration("child-job");
    intent.reply_policy = ReplyPolicy::SharedSession;
    let child = storage
        .register_call(TOKEN, "child", &intent, Some(&child), &|| 1001)
        .unwrap();
    assert_ne!(root.caller_scope, child.caller_scope);
    assert_eq!(root.destination_scope, child.destination_scope);
}

/// Exact schema-five fixture preserves accepted bytes/hash, unknown attempt and
/// evidence through the additive migration; legacy replay never creates v1 intent.
#[test]
fn exact_schema_five_migration_preserves_unknown_and_legacy_identity() {
    use sha2::{Digest, Sha256};
    let dir = TempDir::new("universal-v5");
    let path = dir.path("state.db");
    let recipient = codex("legacy-recipient");
    let envelope = common::keep_all(
        "report-maker",
        "legacy-v5",
        &recipient,
        bridge_core::Mode::Message,
    );
    let bytes = envelope.canonical_bytes();
    let hash = envelope.envelope_hash();
    let manifest = bridge_core::framing::frame_manifest(&[("report-maker", &envelope, 0)]).unwrap();
    let manifest_hash = format!("{:x}", Sha256::digest(manifest.as_bytes()));
    {
        let sql = rusqlite::Connection::open(&path).unwrap();
        sql.execute_batch(include_str!("fixtures/schema-v5.sql"))
            .unwrap();
        sql.execute(
            "INSERT INTO schema_meta(key,value) VALUES('schema_version','5')",
            [],
        )
        .unwrap();
        sql.execute("UPDATE counters SET value=1 WHERE name IN('acceptance_seq','retained_events','attempt_seq','evidence_seq')",[]).unwrap();
        sql.execute(
            "INSERT INTO source_tags(publisher_id,tag) VALUES('report-maker','report-maker')",
            [],
        )
        .unwrap();
        sql.execute("INSERT INTO events(publisher_id,event_id,envelope_hash,envelope_json,state,acceptance_seq,accepted_at_ms,recipient,policy_class,delivery,attempt_seq,mode,attempts_made) VALUES('report-maker','legacy-v5',?1,?2,'pending',1,900,?3,'keep_all','review',1,'message',1)",rusqlite::params![hash.as_str(),bytes,recipient.to_canonical_string()]).unwrap();
        sql.execute("INSERT INTO attempts(attempt_seq,state,requested_mode,effective_mode,recipient,actor,endpoint_epoch,granted,manifest,manifest_hash,deadline_ms,created_ms,updated_ms,proof_ref) VALUES(1,'outcome_unknown','message','message',?1,'legacy-recipient',1,'inject,message',?2,?3,1000,900,901,'legacy-proof')",rusqlite::params![recipient.to_canonical_string(),manifest,manifest_hash]).unwrap();
        sql.execute("INSERT INTO attempt_members(attempt_seq,ordinal,publisher_id,event_id,envelope_hash) VALUES(1,0,'report-maker','legacy-v5',?1)",rusqlite::params![hash.as_str()]).unwrap();
        sql.execute("INSERT INTO evidence(evidence_seq,publisher_id,event_id,attempt_seq,tier,detail,at_ms) VALUES(1,'report-maker','legacy-v5',1,'unknown','fixture unresolved handoff',901)",[]).unwrap();
    }
    let mut storage = store(&path);
    let sql = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(
        sql.query_row(
            "SELECT value FROM schema_meta WHERE key='schema_version'",
            [],
            |r| r.get::<_, String>(0)
        )
        .unwrap(),
        bridge_core::schema::SCHEMA_VERSION.to_string()
    );
    let after:(Vec<u8>,String,String,String)=sql.query_row("SELECT envelope_json,envelope_hash,delivery,delivery_scope_key FROM events WHERE event_id='legacy-v5'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
    assert_eq!(
        after,
        (bytes, hash.as_str().into(), "review".into(), "".into())
    );
    assert_eq!(
        sql.query_row("SELECT state FROM attempts WHERE attempt_seq=1", [], |r| {
            r.get::<_, String>(0)
        })
        .unwrap(),
        "outcome_unknown"
    );
    assert_eq!(
        sql.query_row("SELECT tier FROM evidence WHERE evidence_seq=1", [], |r| {
            r.get::<_, String>(0)
        })
        .unwrap(),
        "unknown"
    );
    assert!(storage.publish(&envelope, 2000).unwrap().receipt.replayed);
    let Selection::Idle = storage
        .reserve_next(
            &attest(&recipient, Lifecycle::Inactive, 1),
            EffectiveMode::Message,
            2000,
            &DispatchTiming::default(),
        )
        .unwrap()
    else {
        panic!("unknown effect was replayed")
    };
    let mut v1 = publication("unused", "legacy-v5", None);
    v1.destination = Destination::Address {
        address: recipient.to_canonical_string(),
    };
    v1.kind = "done".into();
    assert_eq!(
        storage.publish_v1(TOKEN, &v1, &|| 2000).unwrap_err().reason,
        "legacy_event_identity"
    );
    assert_eq!(
        sql.query_row("SELECT COUNT(*) FROM publication_intents", [], |r| r
            .get::<_, u64>(0))
            .unwrap(),
        0
    );
}

/// Shared-address children cannot implicitly return as independently addressed
/// callers; real own-address children remain allowed without product branches.
#[test]
fn child_self_policy_requires_independent_actual_address() {
    let dir = TempDir::new("universal-self-child");
    let path = dir.path("state.db");
    let mut storage = store(&path);
    let mut child = origin("child-use", "child-1");
    child.actor_role = ActorRole::Child;
    assert_eq!(
        storage
            .register_call(
                TOKEN,
                "child",
                &registration("child-job"),
                Some(&child),
                &|| 1000
            )
            .unwrap_err()
            .reason,
        "shared_session_policy_required"
    );
    assert_eq!(
        storage
            .registration_evidence_committed(TOKEN, "child", "child-use")
            .unwrap()
            .claim,
        bridge_core::RegistrationClaimState::NotVisible
    );
    child.native_actor_id = child.caller_address.native_session_id.clone();
    assert!(
        storage
            .register_call(
                TOKEN,
                "child",
                &registration("child-job"),
                Some(&child),
                &|| 1001
            )
            .is_ok()
    );
}

/// Two real SQLite writer connections exercise both deterministic commit orders
/// for publication versus route/lifetime closure. The first clock barrier is
/// reached only after BEGIN IMMEDIATE, so the competing mutation cannot pass it.
#[test]
fn publication_close_and_retirement_serialize_at_commit() {
    for retire in [false, true] {
        for fence_first in [false, true] {
            let dir = TempDir::new("universal-race");
            let path = dir.path("state.db");
            let mut first = store(&path);
            let route = first
                .register_call(
                    TOKEN,
                    "register",
                    &registration("job"),
                    Some(&origin("use", "root")),
                    &|| 1000,
                )
                .unwrap();
            let auth = first.producer_authorizer().unwrap();
            let mut second = Storage::open(&path, bridge_core::Limits::new(100)).unwrap();
            second.install_producer_authorizer(auth).unwrap();
            let (acquired_tx, acquired_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let first_route = route.route_key.clone();
            let first_worker = std::thread::spawn(move || {
                let clock = || {
                    acquired_tx.send(()).unwrap();
                    release_rx
                        .recv_timeout(std::time::Duration::from_secs(2))
                        .unwrap();
                    1010
                };
                if fence_first {
                    if retire {
                        first
                            .retire_delivery_scope(
                                TOKEN,
                                "fence",
                                &RetireDeliveryScopeParams {
                                    scope_key: "generation".into(),
                                    action: RetirementAction::RetireUnhanded,
                                },
                                &clock,
                            )
                            .map(|_| ())
                    } else {
                        first
                            .close_route(
                                TOKEN,
                                "fence",
                                &CloseRouteParams {
                                    route_key: first_route,
                                    reason: None,
                                },
                                &clock,
                            )
                            .map(|_| ())
                    }
                } else {
                    first
                        .publish_v1(
                            TOKEN,
                            &publication(
                                &first_route,
                                "event",
                                if retire { Some("generation") } else { None },
                            ),
                            &clock,
                        )
                        .map(|_| ())
                }
            });
            acquired_rx
                .recv_timeout(std::time::Duration::from_secs(2))
                .unwrap();
            let second_route = route.route_key;
            let second_worker = std::thread::spawn(move || {
                if fence_first {
                    second
                        .publish_v1(
                            TOKEN,
                            &publication(
                                &second_route,
                                "event",
                                if retire { Some("generation") } else { None },
                            ),
                            &|| 1011,
                        )
                        .map(|_| ())
                } else if retire {
                    second
                        .retire_delivery_scope(
                            TOKEN,
                            "fence",
                            &RetireDeliveryScopeParams {
                                scope_key: "generation".into(),
                                action: RetirementAction::RetireUnhanded,
                            },
                            &|| 1011,
                        )
                        .map(|_| ())
                } else {
                    second
                        .close_route(
                            TOKEN,
                            "fence",
                            &CloseRouteParams {
                                route_key: second_route,
                                reason: None,
                            },
                            &|| 1011,
                        )
                        .map(|_| ())
                }
            });
            release_tx.send(()).unwrap();
            assert!(first_worker.join().unwrap().is_ok());
            let second_result = second_worker.join().unwrap();
            if fence_first {
                assert!(second_result.is_err());
            } else {
                assert!(second_result.is_ok());
            }
            let sql = rusqlite::Connection::open(&path).unwrap();
            assert_eq!(
                sql.query_row("SELECT COUNT(*) FROM publication_intents", [], |r| r
                    .get::<_, u64>(0))
                    .unwrap(),
                u64::from(!fence_first)
            );
        }
    }
}

/// Even a stale persisted reservation presented after retirement cannot cross
/// the shared final invoking guard. Fixture restoration models an unsettled
/// reservation; immutable manifest/hash/recipient/epoch remain untouched.
#[test]
fn committed_lifetime_fence_blocks_stale_reserved_manifest() {
    let dir = TempDir::new("universal-invoke-fence");
    let path = dir.path("state.db");
    let mut storage = store(&path);
    let route = storage
        .register_call(
            TOKEN,
            "register",
            &registration("job"),
            Some(&origin("use", "root")),
            &|| 1000,
        )
        .unwrap();
    storage
        .publish_v1(
            TOKEN,
            &publication(&route.route_key, "event", Some("generation")),
            &|| 1001,
        )
        .unwrap();
    let recipient = codex("caller");
    let attestation = attest(&recipient, Lifecycle::Inactive, 1);
    let Selection::Attempt(reserved) = storage
        .reserve_next(
            &attestation,
            EffectiveMode::Message,
            1002,
            &DispatchTiming::default(),
        )
        .unwrap()
    else {
        panic!("expected reservation")
    };
    storage
        .retire_delivery_scope(
            TOKEN,
            "retire",
            &RetireDeliveryScopeParams {
                scope_key: "generation".into(),
                action: RetirementAction::RetireUnhanded,
            },
            &|| 1003,
        )
        .unwrap();
    let sql = rusqlite::Connection::open(&path).unwrap();
    sql.execute(
        "UPDATE attempts SET state='reserved',lease_expires_ms=?1 WHERE attempt_seq=?2",
        rusqlite::params![reserved.lease_expires_ms, reserved.fence.attempt_seq],
    )
    .unwrap();
    sql.execute("UPDATE events SET delivery='reserved',attempt_seq=?1 WHERE publisher_id='report-maker' AND event_id='event'",rusqlite::params![reserved.fence.attempt_seq]).unwrap();
    assert!(
        storage
            .mark_invoking(&reserved.fence, &attestation, 1004)
            .is_err()
    );
    assert_eq!(
        sql.query_row(
            "SELECT state FROM attempts WHERE attempt_seq=?1",
            rusqlite::params![reserved.fence.attempt_seq],
            |r| r.get::<_, String>(0)
        )
        .unwrap(),
        "reserved"
    );
}
/// Same producer/group/destination batches cannot mix independent lifetimes;
/// retired inject work cannot be returned at a natural hook context point.
#[test]
fn scoped_batch_and_inject_retirement_remain_isolated() {
    let dir = TempDir::new("universal-batch");
    let path = dir.path("state.db");
    let mut storage = store(&path);
    let mut intent = registration("job");
    intent.allowed_modes = Some(vec![Mode::Message, Mode::Inject]);
    let route = storage
        .register_call(
            TOKEN,
            "register",
            &intent,
            Some(&origin("use", "root")),
            &|| 1000,
        )
        .unwrap();
    for (id, scope) in [("a1", "one"), ("a2", "one"), ("b1", "two")] {
        let mut event = publication(&route.route_key, id, Some(scope));
        event.policy = Policy::Batch {
            group: "same-group".into(),
        };
        storage.publish_v1(TOKEN, &event, &|| 1001).unwrap();
    }
    let recipient = codex("caller");
    let idle = attest(&recipient, Lifecycle::Inactive, 1);
    let Selection::Attempt(reserved) = storage
        .reserve_next(
            &idle,
            EffectiveMode::Message,
            1002,
            &DispatchTiming::default(),
        )
        .unwrap()
    else {
        panic!("expected batch")
    };
    assert_eq!(
        reserved
            .members
            .iter()
            .map(|m| m.event_id.as_str())
            .collect::<Vec<_>>(),
        vec!["a1", "a2"]
    );
    storage
        .retire_delivery_scope(
            TOKEN,
            "retire-one",
            &RetireDeliveryScopeParams {
                scope_key: "one".into(),
                action: RetirementAction::RetireUnhanded,
            },
            &|| 1003,
        )
        .unwrap();
    let mut inject = publication(&route.route_key, "inject", Some("injected-life"));
    inject.mode = Mode::Inject;
    storage.publish_v1(TOKEN, &inject, &|| 1004).unwrap();
    storage
        .retire_delivery_scope(
            TOKEN,
            "retire-inject",
            &RetireDeliveryScopeParams {
                scope_key: "injected-life".into(),
                action: RetirementAction::RetireUnhanded,
            },
            &|| 1005,
        )
        .unwrap();
    assert!(matches!(
        storage
            .drain_inject(
                &attest(&recipient, Lifecycle::Active, 1),
                1006,
                &DispatchTiming::default()
            )
            .unwrap(),
        Selection::Idle
    ));
    let Selection::Attempt(next) = storage
        .reserve_next(
            &idle,
            EffectiveMode::Message,
            1006,
            &DispatchTiming::default(),
        )
        .unwrap()
    else {
        panic!("sibling batch missing")
    };
    assert_eq!(next.members[0].event_id, "b1");
}

/// Explicit route/event expiry fences new work but exact accepted intent recovers
/// immutable custody; closing an expired route cannot extend or reopen it.
#[test]
fn accepted_retry_after_route_and_event_expiry_preserves_receipt() {
    let dir = TempDir::new("universal-expiry");
    let path = dir.path("state.db");
    let mut storage = store(&path);
    let mut intent = registration("job");
    intent.route_expires_at_ms = Some(1050);
    let route = storage
        .register_call(
            TOKEN,
            "register",
            &intent,
            Some(&origin("use", "root")),
            &|| 1000,
        )
        .unwrap();
    let mut event = publication(&route.route_key, "event", None);
    event.expires_at_ms = Some(1040);
    let accepted = storage.publish_v1(TOKEN, &event, &|| 1010).unwrap();
    storage.expire_due(1041).unwrap();
    assert_eq!(
        storage.publish_v1(TOKEN, &event, &|| 1060).unwrap().receipt,
        accepted.receipt
    );
    assert_eq!(
        storage
            .publish_v1(TOKEN, &publication(&route.route_key, "new", None), &|| 1060)
            .unwrap_err()
            .reason,
        "route_expired"
    );
    let closed = storage
        .close_route(
            TOKEN,
            "close-expired",
            &CloseRouteParams {
                route_key: route.route_key.clone(),
                reason: None,
            },
            &|| 1060,
        )
        .unwrap();
    assert_eq!(closed.receipt.state, RouteState::Expired);
    assert!(closed.receipt.closed_at_ms.is_none());
    assert!(matches!(
        storage
            .status_v1(
                TOKEN,
                &StatusSelector::Route {
                    route_key: route.route_key
                },
                1061
            )
            .unwrap(),
        StatusResult::Route {
            route: Some(RouteStatus {
                state: RouteState::Expired,
                ..
            })
        }
    ));
}

/// Exchanges one actual v1 frame with a private fixture service under two-second
/// I/O bounds. Missing/invalid response is an error; no mutation retry is hidden.
fn fixture_exchange(socket: &std::path::Path, request: &Request) -> Result<Response, String> {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(socket).map_err(|_| "connect".to_string())?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    stream
        .set_write_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    stream
        .write_all(&encode_request(request).unwrap())
        .map_err(|_| "write".to_string())?;
    stream.write_all(b"\n").map_err(|_| "write".to_string())?;
    let mut line = String::new();
    if BufReader::new(stream)
        .read_line(&mut line)
        .map_err(|_| "read".to_string())?
        == 0
    {
        return Err("empty response".into());
    }
    decode_response(line.trim_end().as_bytes(), request).map_err(|_| "invalid response".into())
}
/// Status diagnostics sanitize all control code points only at the public
/// projection. Actual socket response remains encodable and stored legacy note,
/// unknown evidence and recipient hold bytes are not rewritten.
#[test]
fn public_status_diagnostics_normalize_controls_without_rewriting_history() {
    let dir = TempDir::new("universal-diagnostics");
    let path = dir.path("state.db");
    let socket = common::short_socket("diag-v1");
    let service = bridge_core::start_service(bridge_core::Config {
        database: path.clone(),
        socket: socket.clone(),
        limits: bridge_core::Limits::new(100),
        grants: vec![grant(TOKEN, "report-maker")],
        universal_limits: UniversalLimits::default(),
        recipient_note: None,
    })
    .unwrap();
    let reason = "native\nuncertain\t\u{0000}\u{007f}\u{0085}";
    let hold = "waiting\r\n\u{0001}\u{009f}control";
    service.with_storage(|s| {
        let route = s
            .register_call(
                TOKEN,
                "register",
                &registration("job"),
                Some(&origin("use", "root")),
                &|| 1000,
            )
            .unwrap();
        s.publish_v1(
            TOKEN,
            &publication(&route.route_key, "event", None),
            &|| 1001,
        )
        .unwrap();
        let recipient = codex("caller");
        let a = attest(&recipient, Lifecycle::Inactive, 1);
        let Selection::Attempt(r) = s
            .reserve_next(&a, EffectiveMode::Message, 1002, &DispatchTiming::default())
            .unwrap()
        else {
            panic!("reservation")
        };
        s.mark_invoking(&r.fence, &a, 1003).unwrap();
        s.record_outcome(
            &r.fence,
            Outcome::OutcomeUnknown {
                reason: reason.into(),
            },
            1004,
        )
        .unwrap();
        s.publish_v1(
            TOKEN,
            &publication(&route.route_key, "hold-event", None),
            &|| 1005,
        )
        .unwrap();
        s.record_hold(&recipient, hold, 1005).unwrap();
    });
    let request = Request::new(
        "status",
        Secret::new(TOKEN),
        Operation::Status(StatusParams {
            selector: StatusSelector::Event {
                event_id: "event".into(),
            },
        }),
    )
    .unwrap();
    let response = fixture_exchange(&socket, &request);
    service.shutdown();
    service.join();
    let response =
        response.expect("control-containing legacy diagnostics must remain valid public responses");
    let Some(OperationResult::Status(StatusResult::Event { event: Some(event) })) = response.result
    else {
        panic!("event status")
    };
    assert_eq!(event.delivery.delivery, DeliveryState::Review);
    assert!(event.delivery.tiers.contains(&EvidenceTier::Unknown));
    for value in [event.delivery.note, event.delivery.hold_reason]
        .into_iter()
        .flatten()
    {
        assert!(!value.chars().any(char::is_control));
        assert!(value.len() <= 512);
    }
    let sql = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(
        sql.query_row(
            "SELECT detail FROM evidence WHERE tier='unknown'",
            [],
            |r| r.get::<_, String>(0)
        )
        .unwrap(),
        reason
    );
    assert_eq!(
        sql.query_row("SELECT reason FROM recipient_holds", [], |r| r
            .get::<_, String>(0))
            .unwrap(),
        hold
    );
    assert!(
        sql.query_row("SELECT note FROM attempts", [], |r| r.get::<_, String>(0))
            .unwrap()
            .contains(reason)
    );
}
/// Valid legacy grant duplicate declarations remain accepted, while both outer
/// and nested public capability sets are unique and valid on the actual socket.
#[test]
fn public_capabilities_normalize_valid_legacy_duplicate_grants() {
    let dir = TempDir::new("universal-legacy-caps");
    let socket = common::short_socket("dup-v1");
    let mut legacy = grant(TOKEN, "legacy-opaque-producer");
    legacy.producer_v1 = None;
    legacy.modes = vec!["message".into(), "message".into(), "inject".into()];
    legacy.policies = vec!["keep_all".into(), "keep_all".into(), "batch".into()];
    legacy.kinds = vec!["done".into(), "done".into(), "progress".into()];
    assert!(legacy.validate().is_ok());
    let original = legacy.clone();
    let service = bridge_core::start_service(bridge_core::Config {
        database: dir.path("state.db"),
        socket: socket.clone(),
        limits: bridge_core::Limits::new(100),
        grants: vec![legacy],
        universal_limits: UniversalLimits::default(),
        recipient_note: None,
    })
    .unwrap();
    let request = Request::new(
        "caps",
        Secret::new(TOKEN),
        Operation::Capabilities(CapabilitiesParams {}),
    )
    .unwrap();
    let response = fixture_exchange(&socket, &request);
    service.shutdown();
    service.join();
    let response =
        response.expect("valid legacy duplicate grants must remain readable as capabilities");
    let Some(OperationResult::Capabilities(caps)) = response.result else {
        panic!("capabilities")
    };
    caps.validate().unwrap();
    assert!(
        caps.operations
            .iter()
            .all(|operation| !operation.contains("profile") && !operation.contains("enroll")),
        "no runtime profile operation is exposed: {:?}",
        caps.operations
    );
    assert!(
        caps.native_contracts.is_empty(),
        "no predeclared native build is advertised"
    );
    assert_eq!(caps.modes, vec![Mode::Message, Mode::Inject]);
    assert_eq!(caps.grant.allowed_modes, caps.modes);
    assert_eq!(caps.policies, vec![PolicyKind::KeepAll, PolicyKind::Batch]);
    assert_eq!(caps.grant.allowed_policies, caps.policies);
    assert_eq!(caps.grant.allowed_kinds, vec!["done", "progress"]);
    assert_eq!(original.modes.len(), 3);
    assert_eq!(original.kinds.len(), 3);
}
/// Preserve fences only new custody, keeps existing dispatch eligible, freezes
/// all four disjoint first-snapshot counts across later same-action requests and
/// restart, and cannot be upgraded to RetireUnhanded by another request.
#[test]
fn preserve_lifetime_keeps_dispatch_and_freezes_disjoint_snapshot() {
    let dir = TempDir::new("universal-preserve");
    let path = dir.path("state.db");
    let mut storage = store(&path);
    let route = storage
        .register_call(
            TOKEN,
            "register",
            &registration("job"),
            Some(&origin("use", "root")),
            &|| 1000,
        )
        .unwrap();
    for id in ["unknown", "safe", "terminal"] {
        let mut event = publication(&route.route_key, id, Some("generation"));
        if id == "terminal" {
            event.expires_at_ms = Some(1003);
        }
        storage.publish_v1(TOKEN, &event, &|| 1001).unwrap();
    }
    let recipient = codex("caller");
    let a = attest(&recipient, Lifecycle::Inactive, 1);
    let Selection::Attempt(r) = storage
        .reserve_next(&a, EffectiveMode::Message, 1002, &DispatchTiming::default())
        .unwrap()
    else {
        panic!("unknown reservation")
    };
    assert_eq!(r.members[0].event_id, "unknown");
    storage.mark_invoking(&r.fence, &a, 1002).unwrap();
    storage
        .record_outcome(
            &r.fence,
            Outcome::OutcomeUnknown {
                reason: "fixture unknown".into(),
            },
            1002,
        )
        .unwrap();
    storage.expire_due(1004).unwrap();
    let params = RetireDeliveryScopeParams {
        scope_key: "generation".into(),
        action: RetirementAction::Preserve,
    };
    let first = storage
        .retire_delivery_scope(TOKEN, "preserve-first", &params, &|| 1005)
        .unwrap();
    assert_eq!(
        (
            first.receipt.disposed,
            first.receipt.already_terminal,
            first.receipt.preserved_possible_effect,
            first.receipt.preserved_unhanded
        ),
        (0, 1, 1, 1)
    );
    assert!(
        storage
            .publish_v1(
                TOKEN,
                &publication(&route.route_key, "late", Some("generation")),
                &|| 1006
            )
            .is_err()
    );
    let Selection::Attempt(safe) = storage
        .reserve_next(&a, EffectiveMode::Message, 1006, &DispatchTiming::default())
        .unwrap()
    else {
        panic!("preserve must keep accepted dispatch")
    };
    assert_eq!(safe.members[0].event_id, "safe");
    storage.mark_invoking(&safe.fence, &a, 1007).unwrap();
    storage
        .record_outcome(
            &safe.fence,
            Outcome::NativeAccepted {
                evidence: "fixture native acceptance".into(),
            },
            1008,
        )
        .unwrap();
    let later = storage
        .retire_delivery_scope(TOKEN, "preserve-later", &params, &|| 1009)
        .unwrap();
    assert_eq!(
        later.receipt,
        RetireReceipt {
            request_id: "preserve-later".into(),
            ..first.receipt.clone()
        }
    );
    assert!(
        storage
            .retire_delivery_scope(
                TOKEN,
                "changed-action",
                &RetireDeliveryScopeParams {
                    scope_key: "generation".into(),
                    action: RetirementAction::RetireUnhanded
                },
                &|| 1010
            )
            .is_err()
    );
    drop(storage);
    let mut storage = store(&path);
    let replay = storage
        .retire_delivery_scope(TOKEN, "preserve-first", &params, &|| 2000)
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.receipt, first.receipt);
    let again = storage
        .retire_delivery_scope(TOKEN, "after-restart", &params, &|| 2000)
        .unwrap();
    assert_eq!(
        again.receipt,
        RetireReceipt {
            request_id: "after-restart".into(),
            ..first.receipt
        }
    );
}
/// A producer whose grant permits only `auto` publishes by exact address to a
/// recipient whose adapter loaded only the message path: `auto` is admitted
/// (it resolves to message while positively inactive), explicit `message` and
/// `inject` stay outside the unchanged grant, and with no loaded path `auto` is
/// refused as unsupported before any custody row exists.
#[test]
fn auto_only_grant_reaches_a_message_only_recipient_and_nothing_else() {
    let dir = TempDir::new("universal-auto-only");
    let path = dir.path("state.db");
    let mut storage = Storage::open(&path, bridge_core::Limits::new(100)).unwrap();
    let mut only_auto = grant(TOKEN, "report-maker");
    only_auto.modes = vec!["auto".into()];
    storage
        .install_producer_authorizer(Arc::new(ProducerAuthorizer::new(&[only_auto]).unwrap()))
        .unwrap();
    storage
        .register_source_tag("report-maker", "report-maker")
        .unwrap();
    let recipient = codex("thread-message-only");
    let direct = |event: &str, mode: Mode| PublishParams {
        urgent: false,
        destination: Destination::Address {
            address: recipient.to_canonical_string(),
        },
        mode,
        ..publication("unused", event, None)
    };
    let loaded = |inject: bool, message: bool| {
        bridge_core::dispatch::Attestation::verified(
            recipient.clone(),
            "thread-message-only",
            1,
            Lifecycle::Inactive,
            bridge_core::dispatch::Capabilities { inject, message },
            "fixture-proof",
        )
        .unwrap()
    };
    let events = |sql: &rusqlite::Connection| {
        sql.query_row("SELECT COUNT(*) FROM events", [], |r| r.get::<_, u64>(0))
            .unwrap()
    };
    let sql = rusqlite::Connection::open(&path).unwrap();

    storage
        .observe_binding(&loaded(false, true), 1_000)
        .unwrap();
    storage
        .publish_v1(TOKEN, &direct("auto-ok", Mode::Auto), &|| 1_001)
        .unwrap();
    assert_eq!(events(&sql), 1);
    for mode in [Mode::Message, Mode::Inject] {
        let error = storage
            .publish_v1(
                TOKEN,
                &direct(&format!("not-granted-{mode:?}"), mode),
                &|| 1_002,
            )
            .unwrap_err();
        assert_eq!(error.class, ErrorClass::Forbidden, "{mode:?}");
    }
    assert_eq!(events(&sql), 1, "ungranted modes created no custody");

    storage
        .observe_binding(&loaded(false, false), 2_000)
        .unwrap();
    let error = storage
        .publish_v1(TOKEN, &direct("auto-none", Mode::Auto), &|| 2_001)
        .unwrap_err();
    assert_eq!(error.class, ErrorClass::Unsupported);
    assert_eq!(events(&sql), 1, "no loaded path created no custody");
}

/// Coordinated fencing preserves v1 replay while rejecting all new mutations.
#[test]
fn coordinated_v1_replays_survive_ingress_and_recipient_fences() {
    let dir = TempDir::new("v1-coordinated");
    let socket = std::env::temp_dir().join(format!("v1-{}.sock", std::process::id()));
    let service = bridge_core::start_coordinated(bridge_core::Config {
        database: dir.path("state.db"),
        socket: socket.clone(),
        limits: bridge_core::Limits::new(100),
        grants: vec![grant(TOKEN, "report-maker")],
        universal_limits: UniversalLimits::default(),
        recipient_note: None,
    })
    .unwrap();
    service.activate_ingress().unwrap();
    let receipt = service
        .with_storage(|s| {
            s.register_call(
                TOKEN,
                "register",
                &registration("job"),
                Some(&origin("use", "root")),
                &|| 1_000,
            )
        })
        .unwrap();
    let direct = |event: &str| PublishParams {
        urgent: false,
        destination: Destination::Address {
            address: codex("caller").to_canonical_string(),
        },
        ..publication("unused", event, None)
    };
    let request = |id: &str, op| Request::new(id, Secret::new(TOKEN), op).unwrap();
    let publish = request("publish", Operation::Publish(direct("event")));
    let close = request(
        "close",
        Operation::CloseRoute(CloseRouteParams {
            route_key: receipt.route_key.clone(),
            reason: None,
        }),
    );
    let retire = request(
        "retire",
        Operation::RetireDeliveryScope(RetireDeliveryScopeParams {
            scope_key: "scope".into(),
            action: RetirementAction::Preserve,
        }),
    );
    for frame in [&publish, &close, &retire] {
        assert!(fixture_exchange(&socket, frame).unwrap().success);
    }
    service.fence_ingress();
    for frame in [&publish, &close, &retire] {
        let response = fixture_exchange(&socket, frame).unwrap();
        assert!(matches!(
            response.result,
            Some(OperationResult::Publish(PublishResult {
                replayed: true,
                ..
            })) | Some(OperationResult::CloseRoute(CloseResult {
                replayed: true,
                ..
            })) | Some(OperationResult::RetireDeliveryScope(RetireResult {
                replayed: true,
                ..
            }))
        ));
    }
    let fresh_publish = request("fresh", Operation::Publish(direct("new")));
    let fresh_close = request(
        "close-new",
        Operation::CloseRoute(CloseRouteParams {
            route_key: receipt.route_key.clone(),
            reason: None,
        }),
    );
    let fresh_retire = request(
        "retire-new",
        Operation::RetireDeliveryScope(RetireDeliveryScopeParams {
            scope_key: "scope-new".into(),
            action: RetirementAction::Preserve,
        }),
    );
    for frame in [&fresh_publish, &fresh_close, &fresh_retire] {
        assert_eq!(
            fixture_exchange(&socket, frame)
                .unwrap()
                .error
                .unwrap()
                .class,
            ErrorClass::Busy
        );
    }
    assert_eq!(
        service
            .with_storage(|s| s.register_call(
                TOKEN,
                "register",
                &registration("job"),
                None,
                &|| 1_001
            ))
            .unwrap(),
        receipt
    );
    assert_eq!(
        service
            .with_storage(|s| s.register_call(
                TOKEN,
                "register-new",
                &registration("job-new"),
                Some(&origin("use-new", "root")),
                &|| 1_001
            ))
            .unwrap_err()
            .class,
        ErrorClass::Busy
    );

    service.activate_ingress().unwrap();
    service
        .with_storage(|s| s.freeze_recipient(&codex("caller")))
        .unwrap();
    assert!(fixture_exchange(&socket, &publish).unwrap().success);
    let mut changed = direct("event");
    changed.payload = Payload::new("different").unwrap();
    let conflict = request("conflict", Operation::Publish(changed));
    assert_eq!(
        fixture_exchange(&socket, &conflict)
            .unwrap()
            .error
            .unwrap()
            .class,
        ErrorClass::Conflict
    );
    assert_eq!(
        fixture_exchange(&socket, &fresh_publish)
            .unwrap()
            .error
            .unwrap()
            .class,
        ErrorClass::Busy
    );
    service
        .with_storage(|s| s.unfreeze_recipient(&codex("caller")))
        .unwrap();
    assert!(fixture_exchange(&socket, &fresh_publish).unwrap().success);
    service.shutdown();
    service.join();
    let mut lock = socket.into_os_string();
    lock.push(".lock");
    std::fs::remove_file(lock).unwrap();
}

/// Producer v1 advertises urgency and applies frozen route permissions before custody.
#[test]
fn urgent_v1_negotiation_route_permissions_and_fallback_status() {
    use bridge_core::dispatch::{
        Attestation, Capabilities as NativeCapabilities, DispatchTiming, Selection,
    };
    let dir = TempDir::new("v1-urgent");
    let mut storage = store(&dir.path("state.db"));
    let caps = storage.capabilities_v1(TOKEN).unwrap();
    assert!(
        caps.operations
            .iter()
            .any(|op| op == URGENT_PUBLICATION_CAPABILITY)
    );
    let mut restricted = registration("normal-only");
    restricted.allowed_modes = Some(vec![Mode::Message]);
    let route = storage
        .register_call(
            TOKEN,
            "register-normal",
            &restricted,
            Some(&origin("urgent-proof", "root")),
            &|| 1000,
        )
        .unwrap();
    let mut urgent = publication(&route.route_key, "urgent-event", None);
    urgent.urgent = true;
    assert_eq!(
        storage
            .publish_v1(TOKEN, &urgent, &|| 1001)
            .unwrap_err()
            .class,
        ErrorClass::Forbidden
    );

    let recipient = codex("caller");
    urgent.destination = Destination::Address {
        address: recipient.to_canonical_string(),
    };
    let accepted = storage.publish_v1(TOKEN, &urgent, &|| 1002).unwrap();
    let replay = storage.publish_v1(TOKEN, &urgent, &|| 1003).unwrap();
    assert_eq!(accepted.receipt, replay.receipt);
    assert!(replay.replayed);
    let binding = Attestation::verified(
        recipient,
        "caller",
        1,
        Lifecycle::Active,
        NativeCapabilities {
            inject: false,
            message: true,
        },
        "fixture-proof",
    )
    .unwrap();
    assert!(matches!(
        storage
            .reserve_next(
                &binding,
                bridge_core::dispatch::EffectiveMode::Message,
                1004,
                &DispatchTiming::default()
            )
            .unwrap(),
        Selection::Attempt(_)
    ));
    let result = storage
        .status_v1(
            TOKEN,
            &StatusSelector::Event {
                event_id: urgent.event_id,
            },
            1005,
        )
        .unwrap();
    let StatusResult::Event { event: Some(event) } = result else {
        panic!("missing retained event")
    };
    assert_eq!(event.delivery.note.as_deref(), Some("urgent_fallback"));
}

/// The advertised operation accepts a correlated authenticated socket request and replays custody.
#[test]
fn urgent_v1_advertised_operation_is_callable() {
    let dir = TempDir::new("urgent-v1-wire");
    let socket = std::env::temp_dir().join(format!("uv1-{}.sock", std::process::id()));
    let service = bridge_core::start_service(bridge_core::Config {
        database: dir.path("state.db"),
        socket: socket.clone(),
        limits: bridge_core::Limits::new(100),
        grants: vec![grant(TOKEN, "report-maker")],
        universal_limits: UniversalLimits::default(),
        recipient_note: None,
    })
    .unwrap();
    let request =
        |operation| Request::new("urgent-operation", Secret::new(TOKEN), operation).unwrap();
    let caps = fixture_exchange(
        &socket,
        &request(Operation::Capabilities(CapabilitiesParams {})),
    )
    .unwrap();
    assert!(
        matches!(caps.result, Some(OperationResult::Capabilities(c)) if c.operations.contains(&URGENT_PUBLICATION_CAPABILITY.to_string()))
    );
    let mut params = publication("unused", "wire-urgent", None);
    params.destination = Destination::Address {
        address: codex("caller").to_canonical_string(),
    };
    assert!(
        Request::new(
            "invalid",
            Secret::new(TOKEN),
            Operation::PublishUrgent(params.clone())
        )
        .is_err()
    );
    params.urgent = true;
    let request = request(Operation::PublishUrgent(params));
    for replayed in [false, true] {
        let answer = fixture_exchange(&socket, &request).unwrap();
        let Some(OperationResult::PublishUrgent(result)) = answer.result else {
            panic!("missing correlated urgent response")
        };
        assert_eq!(result.replayed, replayed);
        assert_eq!(result.receipt.event_id, "wire-urgent");
    }
    service.shutdown();
    service.join();
}

/// Old and negotiated readers can query retirement without changing the original TTL intent.
#[test]
fn terminal_status_is_opt_in_and_ttl_is_frozen_at_acceptance() {
    /// v0.9.0 custody enum has exactly these three wire values.
    #[derive(Debug, PartialEq, serde::Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum V090Custody {
        Pending,
        Superseded,
        Expired,
    }
    let dir = TempDir::new("terminal-states");
    let mut storage = store(&dir.path("state.db"));
    let route = storage
        .register_call(
            TOKEN,
            "register",
            &registration("job"),
            Some(&origin("use", "root")),
            &|| 1000,
        )
        .unwrap();
    let mut ttl = publication(&route.route_key, "ttl", None);
    ttl.ttl_ms = Some(500);
    let first = storage.publish_v1(TOKEN, &ttl, &|| 1100).unwrap();
    assert_eq!(
        storage.publish_v1(TOKEN, &ttl, &|| 1500).unwrap().receipt,
        first.receipt
    );
    storage.run_maintenance(1600).unwrap();
    assert_eq!(
        storage
            .retention(&first.receipt.producer, "ttl")
            .unwrap()
            .unwrap()
            .expires_at_ms,
        Some(1600)
    );

    let event = publication(&route.route_key, "retired", None);
    let report = storage.publish_v1(TOKEN, &event, &|| 1700).unwrap();
    let recipient = bridge_core::NativeAddress::parse(&report.receipt.destination.address).unwrap();
    let config = bridge_core::Config {
        database: dir.path("state.db"),
        socket: dir.path("core.sock"),
        limits: bridge_core::Limits::new(100),
        grants: Vec::new(),
        universal_limits: UniversalLimits::default(),
        recipient_note: None,
    };
    drop(storage);
    assert_eq!(
        bridge_core::service::apply_retired_backlog_offline(&config, &[recipient], 1800).unwrap(),
        1
    );
    let mut storage = store(&config.database);
    let old = storage
        .status_v1(
            TOKEN,
            &StatusSelector::Event {
                event_id: "retired".into(),
            },
            1801,
        )
        .unwrap();
    let new = storage
        .status_v1(
            TOKEN,
            &StatusSelector::EventWithTerminalStates {
                event_id: "retired".into(),
            },
            1801,
        )
        .unwrap();
    let StatusResult::Event { event: Some(old) } = old else {
        panic!("legacy status");
    };
    let StatusResult::Event { event: Some(new) } = new else {
        panic!("negotiated status");
    };
    assert_eq!(
        serde_json::from_value::<V090Custody>(serde_json::to_value(old.custody_state).unwrap())
            .unwrap(),
        V090Custody::Expired
    );
    assert_eq!(
        new.custody_state,
        bridge_protocol::CustodyState::UndeliverableRetired
    );
    assert_eq!(old.receipt, new.receipt);
    let after = publication(&route.route_key, "after-retirement", None);
    storage.publish_v1(TOKEN, &after, &|| 1802).unwrap();
    let StatusResult::Event { event: Some(after) } = storage
        .status_v1(
            TOKEN,
            &StatusSelector::EventWithTerminalStates {
                event_id: "after-retirement".into(),
            },
            1803,
        )
        .unwrap()
    else {
        panic!("future publication status");
    };
    assert_eq!(after.custody_state, bridge_protocol::CustodyState::Pending);
}

/// Direct-address delivery with wildcard recipients is additionally bounded by
/// a nonempty grant native-scope list: wrong host, harness and store are
/// refused without custody, while a matching scope accepts message and inject.
#[test]
fn restricted_native_scopes_bound_direct_address_delivery() {
    let dir = TempDir::new("native-scope-address");
    let path = dir.path("state.db");
    let mut scoped = grant(TOKEN, "report-maker");
    scoped.producer_v1.as_mut().unwrap().native_scopes = vec!["host-1/codex/default".into()];
    let mut storage = Storage::open(&path, bridge_core::Limits::new(100)).unwrap();
    storage
        .install_producer_authorizer(Arc::new(ProducerAuthorizer::new(&[scoped]).unwrap()))
        .unwrap();
    storage
        .register_source_tag("report-maker", "report-maker")
        .unwrap();
    let sql = rusqlite::Connection::open(&path).unwrap();
    let counts = || -> (u64, u64) {
        sql.query_row(
            "SELECT (SELECT COUNT(*) FROM events),(SELECT COUNT(*) FROM publication_intents)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
    };
    let allowed = bridge_core::NativeAddress::new(
        "host-1",
        bridge_core::Harness::CODEX,
        "default",
        "allowed-session",
    )
    .unwrap();
    let refused = [
        (
            "wrong-host",
            bridge_core::NativeAddress::new(
                "host-2",
                bridge_core::Harness::CODEX,
                "default",
                "allowed-session",
            )
            .unwrap(),
        ),
        (
            "wrong-harness",
            bridge_core::NativeAddress::new(
                "host-1",
                bridge_core::Harness::CLAUDE_CODE,
                "default",
                "allowed-session",
            )
            .unwrap(),
        ),
        (
            "wrong-store",
            bridge_core::NativeAddress::new(
                "host-1",
                bridge_core::Harness::CODEX,
                "other-store",
                "allowed-session",
            )
            .unwrap(),
        ),
    ];
    let direct = |event: &str, recipient: &bridge_core::NativeAddress, mode: Mode| PublishParams {
        destination: Destination::Address {
            address: recipient.to_canonical_string(),
        },
        mode,
        ..publication("unused", event, None)
    };
    for (event, recipient) in &refused {
        for (suffix, mode) in [("message", Mode::Message), ("inject", Mode::Inject)] {
            let error = storage
                .publish_v1(
                    TOKEN,
                    &direct(&format!("{event}-{suffix}"), recipient, mode),
                    &|| 1_001,
                )
                .expect_err("out-of-scope direct address must be refused");
            assert_eq!(error.class, ErrorClass::Forbidden, "{event} {mode:?}");
            assert_eq!(error.effect, Some(MutationEffect::NotCommitted));
        }
    }
    assert_eq!(counts(), (0, 0), "rejected scopes created no custody");
    for (event, mode) in [
        ("allowed-message", Mode::Message),
        ("allowed-inject", Mode::Inject),
    ] {
        let accepted = storage
            .publish_v1(TOKEN, &direct(event, &allowed, mode), &|| 1_002)
            .unwrap();
        assert_eq!(
            accepted.receipt.destination.address,
            allowed.to_canonical_string()
        );
        assert_eq!(accepted.receipt.destination.route_key, None);
    }
    assert_eq!(counts(), (2, 2));
    assert_eq!(
        sql.query_row(
            "SELECT mode FROM events WHERE event_id='allowed-inject'",
            [],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        "inject"
    );
}

/// Absent and explicitly empty native scopes deserialize identically and keep
/// the existing direct-address behavior for exact recipient allowlists.
#[test]
fn native_scope_omitted_or_empty_preserves_exact_recipient_direct_address() {
    let dir = TempDir::new("native-scope-empty");
    let listed = bridge_core::NativeAddress::new(
        "host-9",
        bridge_core::Harness::OPENCODE,
        "store-9",
        "listed-session",
    )
    .unwrap();
    let other = bridge_core::NativeAddress::new(
        "host-9",
        bridge_core::Harness::OPENCODE,
        "store-9",
        "other-session",
    )
    .unwrap();
    let omitted: ProducerPolicy =
        serde_json::from_value(serde_json::json!({ "direct_address": true })).unwrap();
    let explicit_empty: ProducerPolicy = serde_json::from_value(serde_json::json!({
        "direct_address": true,
        "native_scopes": [],
    }))
    .unwrap();
    assert_eq!(omitted, explicit_empty);
    assert!(omitted.native_scopes.is_empty());
    let direct = |event: &str, recipient: &bridge_core::NativeAddress, mode: Mode| PublishParams {
        destination: Destination::Address {
            address: recipient.to_canonical_string(),
        },
        mode,
        ..publication("unused", event, None)
    };
    for (label, policy) in [("omitted", omitted), ("explicit-empty", explicit_empty)] {
        let path = dir.path(&format!("{label}.db"));
        let mut exact = grant(TOKEN, "report-maker");
        exact.recipients = vec![listed.to_canonical_string()];
        exact.producer_v1 = Some(policy);
        let mut storage = Storage::open(&path, bridge_core::Limits::new(100)).unwrap();
        storage
            .install_producer_authorizer(Arc::new(ProducerAuthorizer::new(&[exact]).unwrap()))
            .unwrap();
        storage
            .register_source_tag("report-maker", "report-maker")
            .unwrap();
        let sql = rusqlite::Connection::open(&path).unwrap();
        let events = |sql: &rusqlite::Connection| {
            sql.query_row("SELECT COUNT(*) FROM events", [], |row| {
                row.get::<_, u64>(0)
            })
            .unwrap()
        };
        let error = storage
            .publish_v1(TOKEN, &direct("unlisted", &other, Mode::Inject), &|| 1_001)
            .expect_err("unlisted recipient must stay refused");
        assert_eq!(error.class, ErrorClass::Forbidden, "{label}");
        assert_eq!(error.effect, Some(MutationEffect::NotCommitted));
        assert_eq!(events(&sql), 0, "{label} created no custody on refusal");
        let accepted = storage
            .publish_v1(
                TOKEN,
                &direct("listed-inject", &listed, Mode::Inject),
                &|| 1_002,
            )
            .unwrap();
        assert_eq!(
            accepted.receipt.destination.address,
            listed.to_canonical_string(),
            "{label}"
        );
        assert_eq!(events(&sql), 1, "{label}");
    }
}

/// Nonempty native scopes restrict direct publication additionally to exact
/// recipient restrictions: listed out-of-scope and unlisted in-scope addresses
/// both refuse without custody while a listed matching address succeeds.
#[test]
fn native_scope_restriction_preserves_recipient_direct_address() {
    let dir = TempDir::new("native-scope-recipient");
    let path = dir.path("state.db");
    let allowed = bridge_core::NativeAddress::new(
        "host-1",
        bridge_core::Harness::CODEX,
        "default",
        "allowed-session",
    )
    .unwrap();
    let out_of_scope = bridge_core::NativeAddress::new(
        "host-2",
        bridge_core::Harness::CODEX,
        "default",
        "listed-outside",
    )
    .unwrap();
    let unlisted = bridge_core::NativeAddress::new(
        "host-1",
        bridge_core::Harness::CODEX,
        "default",
        "unlisted-session",
    )
    .unwrap();
    let mut exact = grant(TOKEN, "report-maker");
    exact.recipients = vec![
        allowed.to_canonical_string(),
        out_of_scope.to_canonical_string(),
    ];
    exact.producer_v1.as_mut().unwrap().native_scopes = vec!["host-1/codex/default".into()];
    let mut storage = Storage::open(&path, bridge_core::Limits::new(100)).unwrap();
    storage
        .install_producer_authorizer(Arc::new(ProducerAuthorizer::new(&[exact]).unwrap()))
        .unwrap();
    storage
        .register_source_tag("report-maker", "report-maker")
        .unwrap();
    let sql = rusqlite::Connection::open(&path).unwrap();
    let direct = |event: &str, recipient: &bridge_core::NativeAddress, mode: Mode| PublishParams {
        destination: Destination::Address {
            address: recipient.to_canonical_string(),
        },
        mode,
        ..publication("unused", event, None)
    };
    for (event, recipient) in [
        ("listed-outside", &out_of_scope),
        ("unlisted-inside", &unlisted),
    ] {
        for (suffix, mode) in [("message", Mode::Message), ("inject", Mode::Inject)] {
            let error = storage
                .publish_v1(
                    TOKEN,
                    &direct(&format!("{event}-{suffix}"), recipient, mode),
                    &|| 1_001,
                )
                .expect_err("recipient and native scope checks must both pass");
            assert_eq!(error.class, ErrorClass::Forbidden, "{event} {mode:?}");
            assert_eq!(error.effect, Some(MutationEffect::NotCommitted));
        }
    }
    assert_eq!(
        sql.query_row("SELECT COUNT(*) FROM events", [], |row| {
            row.get::<_, u64>(0)
        })
        .unwrap(),
        0
    );
    let accepted = storage
        .publish_v1(
            TOKEN,
            &direct("listed-inside-inject", &allowed, Mode::Inject),
            &|| 1_002,
        )
        .unwrap();
    assert_eq!(
        accepted.receipt.destination.address,
        allowed.to_canonical_string()
    );
    assert_eq!(
        sql.query_row("SELECT COUNT(*) FROM events", [], |row| {
            row.get::<_, u64>(0)
        })
        .unwrap(),
        1
    );
}

/// Route publications keep their frozen destination, scope facts and
/// constraints under a restricted native-scope grant, including inject.
#[test]
fn native_scope_grant_preserves_route_delivery() {
    let dir = TempDir::new("native-scope-route");
    let path = dir.path("state.db");
    let mut scoped = grant(TOKEN, "report-maker");
    scoped.producer_v1.as_mut().unwrap().native_scopes = vec!["host-1/codex/default".into()];
    let mut storage = Storage::open(&path, bridge_core::Limits::new(100)).unwrap();
    storage
        .install_producer_authorizer(Arc::new(ProducerAuthorizer::new(&[scoped]).unwrap()))
        .unwrap();
    storage
        .register_source_tag("report-maker", "report-maker")
        .unwrap();
    let mut params = registration("job");
    params.allowed_modes = Some(vec![Mode::Message, Mode::Inject]);
    let route = storage
        .register_call(
            TOKEN,
            "register",
            &params,
            Some(&origin("route-use", "root")),
            &|| 1_000,
        )
        .unwrap();
    let mut inject = publication(&route.route_key, "route-inject", None);
    inject.mode = Mode::Inject;
    let accepted = storage.publish_v1(TOKEN, &inject, &|| 1_001).unwrap();
    assert_eq!(
        accepted.receipt.destination.route_key.as_deref(),
        Some(route.route_key.as_str())
    );
    assert_eq!(
        accepted.receipt.destination.address,
        codex("caller").to_canonical_string()
    );
    assert_eq!(
        accepted.receipt.destination.caller_scope.as_deref(),
        Some(route.caller_scope.as_str())
    );
    assert_eq!(
        accepted.receipt.destination.destination_scope.as_deref(),
        Some(route.destination_scope.as_str())
    );
    let mut auto = publication(&route.route_key, "route-auto", None);
    auto.mode = Mode::Auto;
    let error = storage.publish_v1(TOKEN, &auto, &|| 1_002).unwrap_err();
    assert_eq!(error.class, ErrorClass::Forbidden);
    assert_eq!(error.effect, Some(MutationEffect::NotCommitted));
    assert_eq!(
        rusqlite::Connection::open(&path)
            .unwrap()
            .query_row("SELECT COUNT(*) FROM events", [], |row| {
                row.get::<_, u64>(0)
            })
            .unwrap(),
        1
    );
}

/// A second connection holding the write lock past the busy timeout commits
/// nothing and asks for the exact request again. That retry is accepted once,
/// and a repeat after an unnoticed success returns the same receipt.
#[test]
fn busy_publication_asks_for_the_same_identity_and_is_accepted_once() {
    let dir = TempDir::new("busy-publication");
    let path = dir.path("state.db");
    let mut storage = store(&path);
    let route = storage
        .register_call(
            TOKEN,
            "register",
            &registration("job"),
            Some(&origin("use", "root")),
            &|| 1000,
        )
        .unwrap();
    let request = publication(&route.route_key, "event", None);
    let holder = rusqlite::Connection::open(&path).unwrap();
    let events = || -> i64 {
        holder
            .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))
            .unwrap()
    };

    holder.execute_batch("BEGIN IMMEDIATE").unwrap();
    let refused = storage.publish_v1(TOKEN, &request, &|| 1001).unwrap_err();
    assert_eq!(refused.class, ErrorClass::Busy);
    assert_eq!(refused.reason, "storage_busy");
    assert_eq!(refused.retry_hint, RetryHint::SameIdentity);
    assert_eq!(refused.effect, Some(MutationEffect::NotCommitted));
    assert_eq!(
        refused.reconciliation,
        Some(ReconciliationKey::Event {
            event_id: "event".into()
        })
    );
    holder.execute_batch("ROLLBACK").unwrap();
    assert_eq!(events(), 0);

    let accepted = storage.publish_v1(TOKEN, &request, &|| 1002).unwrap();
    assert!(!accepted.replayed);
    let repeated = storage.publish_v1(TOKEN, &request, &|| 1003).unwrap();
    assert!(repeated.replayed);
    assert_eq!(repeated.receipt, accepted.receipt);
    assert_eq!(events(), 1);
}
