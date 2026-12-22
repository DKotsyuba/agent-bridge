//! Opt-in producer ingress over a real core service and the real SDK, and the
//! composed `bridge-native-daemon` handing an ingress publication to an owned
//! fixture recipient. Everything runs as this test's own user in owned
//! temporary directories with synthetic credentials; another local account is
//! modelled only by configuring a different `peer_uid`. No other account,
//! container, real session or network is used.

use crate::common::{self, TempDir};

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bridge_adapters::ingress::{
    self, INGRESS_KIND, IngressConfig, PreparedIngress, ProducerIngress,
};
use bridge_core::{GrantConfig, Running};
use bridge_protocol::*;
use bridge_sdk::{Client, ClientError, Config, TransportOutcome};
use serde_json::{Value, json};

/// Synthetic credential of the publisher the ingress serves.
const TOKEN: &str = "synthetic-space-ingress-credential";
/// Synthetic credential of another publisher with identical permissions.
const OTHER_TOKEN: &str = "synthetic-other-publisher-credential";
/// Synthetic operator credential.
const OPERATOR_TOKEN: &str = "synthetic-operator-credential-0001";
/// Publisher identity the ingress serves.
const PUBLISHER: &str = "agent-space";
/// Identity of the second publisher.
const OTHER_PUBLISHER: &str = "other-publisher";
/// Synthetic recipient both publishers may address.
const ADDRESS: &str = "lab-host/claude-code/claude-lab/session-1";

/// One owned core service and one producer ingress in a private directory.
struct IngressLab {
    /// The running ingress; stopped first on drop.
    ingress: Option<ProducerIngress>,
    /// The core service; drained after the ingress stops.
    running: Option<Arc<Running>>,
    /// Ingress socket path.
    socket: PathBuf,
    /// Core socket path, for same-user cross-checks.
    core: PathBuf,
    /// This test's own UID, which is also the server's.
    uid: u32,
    /// The ingress configuration in use.
    config: IngressConfig,
    /// Owned root directory, removed last.
    dir: TempDir,
}

impl IngressLab {
    /// Starts the core with the standard grants and an ingress for
    /// [`PUBLISHER`] serving the peer UID `peer` maps this user's UID to.
    fn start(peer: fn(u32) -> u32) -> IngressLab {
        IngressLab::start_with_grants(peer, grants())
    }

    /// Starts the core with `grants` and an ingress for [`PUBLISHER`] serving
    /// the peer UID `peer` maps this user's UID to.
    fn start_with_grants(peer: fn(u32) -> u32, grants: Vec<GrantConfig>) -> IngressLab {
        let dir = TempDir::new("ingress");
        let uid = std::fs::metadata(&dir.0).unwrap().uid();
        let directory = ingress_directory(&dir.0, "in");
        let core_config = core_config_with_grants(&dir.0, grants);
        let running = Arc::new(bridge_core::service::start(core_config.clone()).unwrap());
        let config = IngressConfig {
            socket: directory.join("i.sock"),
            peer_uid: peer(uid),
            socket_gid: new_file_gid(&directory),
            publisher: PUBLISHER.into(),
        };
        assert_eq!(
            ingress::validate(
                std::slice::from_ref(&config),
                &core_config,
                &dir.0.join("c.sock")
            ),
            Ok(())
        );
        let ingress = ProducerIngress::start(&config, Arc::clone(&running)).unwrap();
        IngressLab {
            ingress: Some(ingress),
            running: Some(running),
            socket: config.socket.clone(),
            core: core_config.socket,
            uid,
            config,
            dir,
        }
    }

    /// The running core service.
    fn running(&self) -> Arc<Running> {
        Arc::clone(self.running.as_ref().unwrap())
    }

    /// An SDK client of the ingress bound to this user's UID as the server's.
    fn client(&self, token: &str) -> Client {
        Client::with_expected_server_uid(sdk_config(&self.socket, token), self.uid).unwrap()
    }

    /// Whether the publisher of `token` has a committed event `event_id`,
    /// read through the core socket with the default same-user client.
    fn committed(&self, token: &str, event_id: &str) -> bool {
        let core = Client::new(sdk_config(&self.core, token)).unwrap();
        let selector = StatusSelector::Event {
            event_id: event_id.into(),
        };
        match core.status("committed-check", selector).unwrap() {
            StatusResult::Event { event } => event.is_some(),
            other => panic!("unexpected status {other:?}"),
        }
    }
}

impl Drop for IngressLab {
    /// Stops the ingress, then drains the service; the directory goes last.
    fn drop(&mut self) {
        drop(self.ingress.take());
        if let Some(running) = self.running.take() {
            running.shutdown();
            if let Ok(running) = Arc::try_unwrap(running) {
                running.join();
            }
        }
    }
}

/// Creates an operator-provisioned ingress directory: owned, mode 0710.
fn ingress_directory(root: &Path, name: &str) -> PathBuf {
    let directory = root.join(name);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o710)).unwrap();
    directory
}

/// The group a new file in `directory` gets, which a bound socket inherits.
fn new_file_gid(directory: &Path) -> u32 {
    let probe = directory.join("probe");
    std::fs::write(&probe, b"").unwrap();
    let gid = std::fs::metadata(&probe).unwrap().gid();
    std::fs::remove_file(&probe).unwrap();
    gid
}

/// Two v1 publishers allowed far more than the ingress admits (so a refusal
/// is the ingress's own), and an operator.
fn grants() -> Vec<GrantConfig> {
    let publisher = |token: &str, publisher: &str| -> GrantConfig {
        serde_json::from_value(json!({
            "token": token, "publisher": publisher, "recipients": [ADDRESS],
            "kinds": [INGRESS_KIND, "*"], "modes": ["message", "inject"],
            "policies": ["keep_all", "batch"],
            "producer_v1": {"direct_address": true, "delivery_scopes": true}
        }))
        .unwrap()
    };
    let operator: GrantConfig = serde_json::from_value(json!({
        "token": OPERATOR_TOKEN, "publisher": "bridge-ops", "admin": true,
        "recipients": [], "kinds": [], "modes": [], "policies": []
    }))
    .unwrap();
    vec![
        publisher(TOKEN, PUBLISHER),
        publisher(OTHER_TOKEN, OTHER_PUBLISHER),
        operator,
    ]
}

/// One publisher grant with configured `native_scopes`, wildcard recipients
/// and registration enabled.
fn scoped_grants(scopes: &[String]) -> Vec<GrantConfig> {
    vec![
        serde_json::from_value(json!({
            "token": TOKEN, "publisher": PUBLISHER, "recipients": ["*"],
            "kinds": [INGRESS_KIND, "*"], "modes": ["message", "inject"],
            "policies": ["keep_all", "batch"],
            "producer_v1": {
                "registration": true,
                "direct_address": true,
                "delivery_scopes": true,
                "native_scopes": scopes
            }
        }))
        .unwrap(),
    ]
}

/// Core settings with a private database and socket under `root` and `grants`.
fn core_config_with_grants(root: &Path, grants: Vec<GrantConfig>) -> bridge_core::Config {
    bridge_core::Config {
        database: root.join("core.db"),
        socket: root.join("core.sock"),
        limits: bridge_core::Limits::new(100),
        grants,
        universal_limits: bridge_core::UniversalLimits::default(),
        recipient_note: None,
    }
}

/// SDK settings that send every operation to `socket`.
fn sdk_config(socket: &Path, token: &str) -> Config {
    Config::new(socket, socket, Secret::new(token), Duration::from_secs(10)).unwrap()
}

/// The only admitted publication shape.
fn exact(event_id: &str) -> PublishParams {
    PublishParams {
        destination: Destination::Address {
            address: ADDRESS.into(),
        },
        event_id: event_id.into(),
        kind: INGRESS_KIND.into(),
        payload: Payload::new("synthetic lab text").unwrap(),
        mode: Mode::Message,
        urgent: false,
        policy: Policy::KeepAll,
        metadata: Metadata::new(),
        expires_at_ms: None,
        ttl_ms: Some(600_000),
        delivery_scope_key: None,
    }
}

/// The service refusal of a call that must fail with one.
fn refused<T: std::fmt::Debug>(result: Result<T, ClientError>) -> ApiError {
    match result {
        Err(ClientError::Service(error)) => error,
        other => panic!("expected a service refusal, got {other:?}"),
    }
}

/// Sends one raw line and reads one answer line.
fn raw_exchange(socket: &Path, line: &str) -> String {
    let mut stream = UnixStream::connect(socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(line.as_bytes()).unwrap();
    stream.write_all(b"\n").unwrap();
    let mut answer = String::new();
    BufReader::new(stream).read_line(&mut answer).unwrap();
    answer
}

/// The served surface: narrowed capabilities, the exact publication with
/// replay, and own-event status in both selectors on the custody the core
/// socket reads; a client bound to another server UID sends nothing.
#[test]
fn exact_publication_status_and_narrowed_capabilities_are_served() {
    let lab = IngressLab::start(|own| own);
    let client = lab.client(TOKEN);
    assert_eq!(client.expected_server_uid(), Some(lab.uid));

    let full = Client::new(sdk_config(&lab.core, TOKEN))
        .unwrap()
        .capabilities("caps-core")
        .unwrap();
    assert!(full.operations.iter().any(|op| op == "close_route"));
    assert!(full.features.delivery_scopes);
    assert!(full.grant.native_scopes.is_empty());
    let narrowed = client.capabilities("caps").unwrap();
    let advertised = [
        "capabilities",
        "status",
        "publish",
        TERMINAL_CUSTODY_STATES_CAPABILITY,
        PUBLICATION_TTL_CAPABILITY,
    ];
    assert!(
        narrowed
            .operations
            .iter()
            .all(|op| advertised.contains(&op.as_str())),
        "{:?}",
        narrowed.operations
    );
    for op in ["capabilities", "status", "publish"] {
        assert!(narrowed.operations.iter().any(|o| o == op), "{op}");
    }
    assert_eq!(narrowed.modes, vec![Mode::Message]);
    assert_eq!(narrowed.policies, vec![PolicyKind::KeepAll]);
    assert!(narrowed.reply_policies.is_empty());
    assert!(narrowed.evidence_variants.is_empty() && narrowed.native_contracts.is_empty());
    assert_eq!(narrowed.grant.allowed_kinds, vec![INGRESS_KIND.to_owned()]);
    assert_eq!(narrowed.grant.allowed_modes, vec![Mode::Message]);
    assert_eq!(narrowed.grant.allowed_policies, vec![PolicyKind::KeepAll]);
    assert!(narrowed.grant.reply_policies.is_empty());
    assert!(
        narrowed.grant.native_scopes.is_empty(),
        "legacy empty native scopes stay empty"
    );
    assert!(narrowed.grant.direct_address);
    assert_eq!(
        narrowed.features,
        Features {
            consume_assertion: false,
            delivery_scopes: false,
            host_observations: false,
        }
    );
    assert_eq!(narrowed.limits.open_routes, 0);
    assert_eq!(narrowed.limits.payload_bytes, full.limits.payload_bytes);
    assert_eq!(narrowed.retention, full.retention);

    let params = exact("space-evt-1");
    let first = client.publish("space-evt-1", params.clone()).unwrap();
    assert!(!first.replayed);
    assert_eq!(first.receipt.producer, PUBLISHER);
    assert_eq!(first.receipt.event_id, "space-evt-1");
    assert_eq!(first.receipt.destination.address, ADDRESS);
    assert_eq!(first.receipt.destination.route_key, None);
    assert_eq!(
        first.receipt.intent_hash,
        publication_intent_fingerprint(&params).unwrap()
    );
    let replay = client.publish("space-evt-1-retry", params).unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.receipt, first.receipt);
    for selector in [
        StatusSelector::Event {
            event_id: "space-evt-1".into(),
        },
        StatusSelector::EventWithTerminalStates {
            event_id: "space-evt-1".into(),
        },
    ] {
        match client.status("status", selector).unwrap() {
            StatusResult::Event { event: Some(event) } => {
                assert_eq!(event.receipt, first.receipt);
                assert_eq!(event.custody_state, CustodyState::Pending);
            }
            other => panic!("unexpected status {other:?}"),
        }
    }
    assert!(matches!(
        client
            .status(
                "unknown",
                StatusSelector::Event {
                    event_id: "never-published".into()
                }
            )
            .unwrap(),
        StatusResult::Event { event: None }
    ));
    assert!(lab.committed(TOKEN, "space-evt-1"));

    let mismatched =
        Client::with_expected_server_uid(sdk_config(&lab.socket, TOKEN), lab.uid.wrapping_add(1))
            .unwrap();
    match mismatched.publish("space-evt-2", exact("space-evt-2")) {
        Err(ClientError::Transport {
            outcome: TransportOutcome::NotSent,
            reason,
            ..
        }) => assert_eq!(reason, "peer user mismatch"),
        other => panic!("expected a not-sent mismatch, got {other:?}"),
    }
    assert!(!lab.committed(TOKEN, "space-evt-2"));
}

/// A nonempty grant `native_scopes` list bounds direct publication on the
/// ingress and stays advertised exactly as core reports it, while the other
/// narrowing (including registration) is preserved: an out-of-scope Space
/// publication is refused as not committed and an allowed prefix works.
#[test]
fn configured_native_scopes_bound_publication_and_stay_advertised() {
    let scopes = vec![
        "lab-host/claude-code/claude-lab".to_owned(),
        "lab-host/claude-code/lab-other".to_owned(),
    ];
    let lab = IngressLab::start_with_grants(|own| own, scoped_grants(&scopes));
    let client = lab.client(TOKEN);
    let full = Client::new(sdk_config(&lab.core, TOKEN))
        .unwrap()
        .capabilities("caps-core-scoped")
        .unwrap();
    assert_eq!(full.grant.native_scopes, scopes);
    assert!(full.operations.iter().any(|op| op == "register_call"));

    let narrowed = client.capabilities("caps-scoped").unwrap();
    assert_eq!(narrowed.grant.native_scopes, scopes);
    assert!(narrowed.grant.direct_address);
    assert!(narrowed.grant.reply_policies.is_empty());
    assert!(narrowed.reply_policies.is_empty());
    assert_eq!(
        narrowed.features,
        Features {
            consume_assertion: false,
            delivery_scopes: false,
            host_observations: false,
        }
    );
    assert!(narrowed.operations.iter().all(|op| op != "register_call"));
    for op in ["capabilities", "status", "publish"] {
        assert!(narrowed.operations.iter().any(|o| o == op), "{op}");
    }

    let allowed = client
        .publish("scope-allowed", exact("scope-allowed"))
        .unwrap();
    assert_eq!(allowed.receipt.destination.address, ADDRESS);
    assert!(lab.committed(TOKEN, "scope-allowed"));

    let mut outside = exact("scope-outside");
    outside.destination = Destination::Address {
        address: "lab-host/claude-code/outside-lab/session-1".into(),
    };
    let error = refused(client.execute("scope-outside", Operation::Publish(outside)));
    assert_eq!(
        (error.class, error.reason.as_str()),
        (ErrorClass::Forbidden, "publication_not_allowed")
    );
    assert_eq!(error.effect, Some(MutationEffect::NotCommitted));
    assert_eq!(
        error.reconciliation,
        Some(ReconciliationKey::Event {
            event_id: "scope-outside".into()
        })
    );
    assert!(!lab.committed(TOKEN, "scope-outside"));
}

/// Every other publication shape is forbidden with `not_committed` and its
/// event key and commits nothing; it stays refused even after the core socket
/// accepted the same shape for the same publisher, so a refused shape never
/// discloses a replay.
#[test]
fn other_publication_shapes_are_forbidden_and_commit_nothing() {
    let lab = IngressLab::start(|own| own);
    let client = lab.client(TOKEN);
    let core = Client::new(sdk_config(&lab.core, TOKEN)).unwrap();
    /// Event ID, the deviation from the exact shape, and whether the core
    /// socket admits that deviation for this grant.
    type Case = (&'static str, fn(&mut PublishParams), bool);
    let cases: [Case; 7] = [
        ("x-urgent", |p| p.urgent = true, true),
        ("x-inject", |p| p.mode = Mode::Inject, true),
        (
            "x-batch",
            |p| {
                p.policy = Policy::Batch {
                    group: "lab-group".into(),
                }
            },
            true,
        ),
        ("x-kind", |p| p.kind = "space.other".into(), true),
        (
            "x-scope",
            |p| p.delivery_scope_key = Some("lab-scope".into()),
            true,
        ),
        (
            "x-noncanonical",
            |p| {
                p.destination = Destination::Address {
                    address: "lab-host/claude-code/claude-lab/session%2d1".into(),
                }
            },
            true,
        ),
        (
            "x-route",
            |p| {
                p.destination = Destination::Route {
                    route_key: "lab-route".into(),
                }
            },
            false,
        ),
    ];
    for (event_id, deviate, core_admits) in cases {
        let mut params = exact(event_id);
        deviate(&mut params);
        let error = refused(client.execute(event_id, Operation::Publish(params.clone())));
        assert_eq!(error.class, ErrorClass::Forbidden, "{event_id}");
        assert_eq!(
            error.reason, "ingress_publication_not_allowed",
            "{event_id}"
        );
        assert_eq!(error.effect, Some(MutationEffect::NotCommitted));
        assert_eq!(
            error.reconciliation,
            Some(ReconciliationKey::Event {
                event_id: event_id.into()
            })
        );
        assert!(!lab.committed(TOKEN, event_id), "{event_id}");
        if core_admits {
            core.execute(
                format!("{event_id}-core"),
                Operation::Publish(params.clone()),
            )
            .unwrap();
            assert!(lab.committed(TOKEN, event_id), "{event_id}");
            let again = refused(client.execute(event_id, Operation::Publish(params)));
            assert_eq!(again.reason, "ingress_publication_not_allowed");
        }
    }
    // The SDK sends an urgent publication as its own operation.
    let mut urgent = exact("x-urgent-op");
    urgent.urgent = true;
    let error = refused(client.publish("x-urgent-op", urgent));
    assert_eq!(
        (error.class, error.reason.as_str(), error.effect),
        (
            ErrorClass::Forbidden,
            "ingress_operation_not_allowed",
            Some(MutationEffect::NotCommitted)
        )
    );
    assert!(!lab.committed(TOKEN, "x-urgent-op"));
}

/// Status of registrations or routes and every other operation are forbidden
/// before custody is touched; mutations carry `not_committed`, reads carry no
/// mutation facts.
#[test]
fn other_operations_and_status_selectors_are_forbidden() {
    let lab = IngressLab::start(|own| own);
    let client = lab.client(TOKEN);
    for selector in [
        StatusSelector::Registration {
            request_id: "lab-registration".into(),
        },
        StatusSelector::Route {
            route_key: "lab-route".into(),
        },
    ] {
        let error = refused(client.status("selector", selector));
        assert_eq!(
            (error.class, error.reason.as_str()),
            (ErrorClass::Forbidden, "ingress_status_not_allowed")
        );
        assert_eq!((error.effect, error.reconciliation), (None, None));
    }
    let operations = [
        Operation::RegisterCall(RegisterCallParams {
            operation_key: "lab-op".into(),
            evidence: None,
            reply_policy: ReplyPolicy::SelfActor,
            allowed_modes: None,
            allowed_kinds: None,
            max_payload_bytes: None,
            route_expires_at_ms: None,
            assertion_audience: None,
            invocation_key: None,
        }),
        Operation::CloseRoute(CloseRouteParams {
            route_key: "lab-route".into(),
            reason: None,
        }),
        Operation::RetireDeliveryScope(RetireDeliveryScopeParams {
            scope_key: "lab-scope".into(),
            action: RetirementAction::Preserve,
        }),
        Operation::ConsumeAssertion(ConsumeAssertionParams {
            assertion_key: Secret::new("synthetic-assertion-reference"),
            invocation_key: "lab-invocation".into(),
        }),
        Operation::ObserveRecipient(ObserveRecipientParams {
            address: ADDRESS.into(),
        }),
        Operation::ResolveRecipient(ResolveRecipientParams {
            host: Host::ClaudeCode,
            native_session_id: "session-1".into(),
            expected_store: "/synthetic/store".into(),
            expected_harness_pid: 1,
            expected_harness_start_time_secs: 1,
        }),
    ];
    for operation in operations {
        let read = matches!(
            operation,
            Operation::ObserveRecipient(_) | Operation::ResolveRecipient(_)
        );
        let error = refused(client.execute("other-operation", operation));
        assert_eq!(
            (error.class, error.reason.as_str()),
            (ErrorClass::Forbidden, "ingress_operation_not_allowed")
        );
        assert_eq!(error.effect.is_none(), read);
    }
}

/// Only the configured publisher's credential is served: another publisher,
/// the operator and an unknown credential are `auth` refusals for reads and
/// publications alike, and nothing is committed.
#[test]
fn only_the_configured_publisher_credential_is_served() {
    let lab = IngressLab::start(|own| own);
    for token in [OTHER_TOKEN, OPERATOR_TOKEN, "synthetic-unknown-credential"] {
        let client = lab.client(token);
        let error = refused(client.capabilities("caps"));
        assert_eq!(
            (error.class, error.reason.as_str(), error.effect),
            (ErrorClass::Auth, "invalid_producer_credential", None)
        );
        let error = refused(client.publish("auth-evt", exact("auth-evt")));
        assert_eq!(
            (error.class, error.reason.as_str(), error.effect),
            (
                ErrorClass::Auth,
                "invalid_producer_credential",
                Some(MutationEffect::NotCommitted)
            )
        );
    }
    assert!(!lab.committed(OTHER_TOKEN, "auth-evt"));
    assert!(!lab.committed(TOKEN, "auth-evt"));
}

/// A connection from any other kernel UID is closed before a byte is read and
/// without an answer, well before the request timeout, and commits nothing.
#[test]
fn another_peer_uid_is_closed_before_any_byte_is_read() {
    let lab = IngressLab::start(|own| own.wrapping_add(1).max(1));
    let request = Request::new(
        "foreign",
        Secret::new(TOKEN),
        Operation::Publish(exact("foreign-evt")),
    )
    .unwrap();
    let mut line = encode_request(&request).unwrap();
    line.push(b'\n');
    let started = Instant::now();
    let mut stream = UnixStream::connect(&lab.socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    let _ = stream.write_all(&line);
    let mut answer = Vec::new();
    let read = stream.read_to_end(&mut answer);
    assert!(answer.is_empty(), "nothing is answered");
    assert!(
        read.as_ref()
            .map_or_else(|error| error.kind() == ErrorKind::ConnectionReset, |_| true),
        "{read:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "closed at accept, not by the request timeout"
    );
    assert!(!lab.committed(TOKEN, "foreign-evt"));
}

/// Legacy and malformed lines get only a v1 refusal, even with the
/// publisher's credential; the identical legacy publication is accepted by
/// the core socket, so the refusal is the ingress's own.
#[test]
fn legacy_and_malformed_lines_get_only_v1_refusals() {
    let lab = IngressLab::start(|own| own);
    let legacy = serde_json::to_string(&bridge_core::Request::Publish {
        token: bridge_core::service::Token::new(TOKEN),
        event: Box::new(bridge_core::PublishBody {
            urgent: false,
            event_id: "legacy-evt".into(),
            recipient: bridge_core::NativeAddress::parse(ADDRESS).unwrap(),
            kind: INGRESS_KIND.into(),
            mode: bridge_core::Mode::Message,
            policy: bridge_core::Policy::KeepAll,
            payload: "legacy text".into(),
            metadata: bridge_core::Metadata::new(),
            expires_at: None,
        }),
    })
    .unwrap();
    let unknown_operation = json!({
        "api_version": API_VERSION, "request_id": "lab-unknown", "credential": TOKEN,
        "operation": {"type": "shutdown"}
    })
    .to_string();
    for (line, request_id) in [
        (legacy.as_str(), "invalid-request"),
        ("not json", "invalid-request"),
        (unknown_operation.as_str(), "lab-unknown"),
    ] {
        let reply: Value = serde_json::from_str(&raw_exchange(&lab.socket, line)).unwrap();
        assert_eq!(reply["api_version"], json!(API_VERSION), "{reply}");
        assert_eq!(reply["success"], json!(false), "{reply}");
        assert_eq!(reply["request_id"], json!(request_id), "{reply}");
        assert_eq!(
            reply["error"]["reason"],
            json!("invalid_v1_request"),
            "{reply}"
        );
        assert!(reply["error"]["effect"].is_null(), "{reply}");
    }
    let core_reply = raw_exchange(&lab.core, &legacy);
    assert!(
        matches!(
            serde_json::from_str::<bridge_core::Response>(&core_reply),
            Ok(bridge_core::Response::Published { .. })
        ),
        "{core_reply}"
    );
}

/// Start refuses a missing or group-writable directory, occupied paths and a
/// second server on a live path without touching what is there; a positively
/// stale socket of this user is reclaimed with mode 0660 and the configured
/// group; stop removes only the bound socket and keeps the lock file.
#[test]
fn start_refuses_unsafe_or_occupied_paths_and_stop_removes_only_its_socket() {
    let lab = IngressLab::start(|own| own);
    let running = lab.running();
    let entry = |socket: PathBuf| IngressConfig {
        socket,
        ..lab.config.clone()
    };

    let missing = lab.dir.0.join("missing").join("i.sock");
    assert!(ProducerIngress::start(&entry(missing.clone()), Arc::clone(&running)).is_err());
    assert!(!missing.parent().unwrap().exists());
    let open = ingress_directory(&lab.dir.0, "open");
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(ProducerIngress::start(&entry(open.join("i.sock")), Arc::clone(&running)).is_err());
    assert!(std::fs::read_dir(&open).unwrap().next().is_none());

    let second = ProducerIngress::start(&lab.config, Arc::clone(&running));
    assert_eq!(second.err().unwrap().kind(), ErrorKind::WouldBlock);
    lab.client(TOKEN).capabilities("still-served").unwrap();

    let occupied = ingress_directory(&lab.dir.0, "oc");
    let file = occupied.join("f.sock");
    std::fs::write(&file, b"keep").unwrap();
    assert!(ProducerIngress::start(&entry(file.clone()), Arc::clone(&running)).is_err());
    assert_eq!(std::fs::read(&file).unwrap(), b"keep");
    let link = occupied.join("l.sock");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    assert!(ProducerIngress::start(&entry(link.clone()), Arc::clone(&running)).is_err());
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let live = occupied.join("v.sock");
    let listener = UnixListener::bind(&live).unwrap();
    let refused_live = ProducerIngress::start(&entry(live.clone()), Arc::clone(&running));
    assert_eq!(refused_live.err().unwrap().kind(), ErrorKind::AddrInUse);
    assert!(live.exists());
    drop(listener);

    let reclaimed = ProducerIngress::start(&entry(live.clone()), Arc::clone(&running)).unwrap();
    assert_eq!(reclaimed.socket(), live);
    let metadata = std::fs::symlink_metadata(&live).unwrap();
    assert!(metadata.file_type().is_socket());
    assert_eq!(metadata.mode() & 0o7777, 0o660);
    assert_eq!(metadata.gid(), lab.config.socket_gid);
    assert_eq!(metadata.uid(), lab.uid);
    reclaimed.stop();
    assert!(std::fs::symlink_metadata(&live).is_err());
    assert!(occupied.join("v.sock.lock").is_file());
}

/// After the service is asked to stop, the ingress refuses new work with the
/// core's own `service_stopping` refusal.
#[test]
fn a_stopping_service_fences_the_ingress() {
    let lab = IngressLab::start(|own| own);
    lab.running().shutdown();
    let error = refused(lab.client(TOKEN).publish("late", exact("late")));
    assert_eq!(
        (error.class, error.reason.as_str(), error.effect),
        (
            ErrorClass::Unavailable,
            "service_stopping",
            Some(MutationEffect::NotCommitted)
        )
    );
}

/// One encoded request line for the exact publication `event_id`.
fn publication_line(event_id: &str) -> Vec<u8> {
    let request = Request::new(
        event_id,
        Secret::new(TOKEN),
        Operation::Publish(exact(event_id)),
    )
    .unwrap();
    let mut line = encode_request(&request).unwrap();
    line.push(b'\n');
    line
}

/// Reads until the server closes `stream` and asserts it answered nothing
/// (an orderly close or a reset), within the read timeout.
fn closed_unanswered(stream: &mut UnixStream) {
    if let Err(error) = stream.set_read_timeout(Some(Duration::from_secs(3))) {
        // macOS refuses the option once the peer has closed; reads then end at once.
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }
    let mut answer = Vec::new();
    let read = stream.read_to_end(&mut answer);
    assert!(answer.is_empty(), "nothing is answered");
    assert!(
        read.as_ref()
            .map_or_else(|error| error.kind() == ErrorKind::ConnectionReset, |_| true),
        "{read:?}"
    );
}

/// A prepared endpoint accepts nothing: a complete publication sent to it
/// stays unread. When a later endpoint fails, closing the prepared one answers
/// nothing, commits nothing, removes its socket and keeps its lock file.
/// `prepare_all` gives the same result when the second endpoint fails.
#[test]
fn a_prepared_endpoint_serves_nothing_and_a_failing_later_endpoint_removes_it() {
    let lab = IngressLab::start(|own| own);
    let first_directory = ingress_directory(&lab.dir.0, "p1");
    let first = IngressConfig {
        socket: first_directory.join("i.sock"),
        ..lab.config.clone()
    };
    let occupied = ingress_directory(&lab.dir.0, "p2");
    let second = IngressConfig {
        socket: occupied.join("i.sock"),
        ..lab.config.clone()
    };
    std::fs::write(&second.socket, b"keep").unwrap();

    // Step by step, in daemon start order.
    let prepared = PreparedIngress::prepare(&first).unwrap();
    assert_eq!(prepared.socket(), first.socket);
    let metadata = std::fs::symlink_metadata(&first.socket).unwrap();
    assert_eq!(
        (metadata.mode() & 0o7777, metadata.gid()),
        (0o660, first.socket_gid)
    );
    let mut early = UnixStream::connect(&first.socket).unwrap();
    early.write_all(&publication_line("prepared-evt")).unwrap();
    early
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let mut answer = Vec::new();
    let waited = early.read_to_end(&mut answer);
    assert!(answer.is_empty());
    assert!(
        waited.as_ref().is_err_and(|error| matches!(
            error.kind(),
            ErrorKind::WouldBlock | ErrorKind::TimedOut
        )),
        "{waited:?}"
    );
    assert!(PreparedIngress::prepare(&second).is_err());
    drop(prepared);
    closed_unanswered(&mut early);
    assert!(std::fs::symlink_metadata(&first.socket).is_err());
    assert!(first_directory.join("i.sock.lock").is_file());
    assert_eq!(std::fs::read(&second.socket).unwrap(), b"keep");
    assert!(!lab.committed(TOKEN, "prepared-evt"));

    // Together: the first endpoint is bound, then removed again.
    let error = ingress::prepare_all(&[first.clone(), second.clone()])
        .err()
        .expect("the second endpoint refuses");
    assert_eq!(error.kind(), ErrorKind::AlreadyExists);
    assert!(std::fs::symlink_metadata(&first.socket).is_err());
    assert_eq!(std::fs::read(&second.socket).unwrap(), b"keep");
}

/// Two endpoints serve together, and the stop signal reaches both before
/// either is waited for. The signal releases the service at once and closes
/// an idle connection and one that sent only part of a request, without an
/// answer. Finishing the stop does not wait for them, and the service can be
/// joined because no ingress holds it any more.
#[test]
fn a_stop_closes_idle_and_partial_readers_and_releases_the_service() {
    let mut lab = IngressLab::start(|own| own);
    let running = lab.running.take().unwrap();
    let first = lab.ingress.take().unwrap();
    let second_config = IngressConfig {
        socket: ingress_directory(&lab.dir.0, "s2").join("i.sock"),
        ..lab.config.clone()
    };
    let prepared = ingress::prepare_all(std::slice::from_ref(&second_config)).unwrap();
    let second = ProducerIngress::serve_all(prepared, &running)
        .unwrap()
        .pop()
        .unwrap();
    let mut idle = UnixStream::connect(&lab.socket).unwrap();
    let mut partial = UnixStream::connect(&second_config.socket).unwrap();
    partial
        .write_all(br#"{"api_version":1,"request_id":"partial""#)
        .unwrap();
    // Connections are accepted in order, so these answers prove both
    // readers above were admitted first.
    lab.client(TOKEN).capabilities("first-served").unwrap();
    Client::with_expected_server_uid(sdk_config(&second_config.socket, TOKEN), lab.uid)
        .unwrap()
        .capabilities("second-served")
        .unwrap();

    let started = Instant::now();
    running.shutdown();
    first.signal_stop();
    second.signal_stop();
    assert_eq!(
        Arc::strong_count(&running),
        1,
        "no ingress holds the service"
    );
    closed_unanswered(&mut idle);
    closed_unanswered(&mut partial);
    let deadline = Instant::now() + ingress::DRAIN_TIMEOUT;
    first.finish_stop(deadline);
    second.finish_stop(deadline);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "closed at the signal, not by a read or drain timeout: {elapsed:?}"
    );
    assert!(std::fs::symlink_metadata(&lab.socket).is_err());
    assert!(std::fs::symlink_metadata(&second_config.socket).is_err());
    Arc::try_unwrap(running)
        .ok()
        .expect("the service is not shared")
        .join();
}

/// Group IDs this process holds: real, effective, saved, filesystem and
/// supplementary.
#[cfg(target_os = "linux")]
fn held_groups() -> Vec<u32> {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .filter(|line| line.starts_with("Gid:") || line.starts_with("Groups:"))
        .flat_map(|line| line.split_whitespace().skip(1))
        .filter_map(|value| value.parse().ok())
        .collect()
}

/// A socket group that is neither inherited nor held refuses the start and
/// leaves no socket; another held group is assigned when this user has one.
#[cfg(target_os = "linux")]
#[test]
fn socket_group_must_be_inherited_or_held() {
    let lab = IngressLab::start(|own| own);
    if lab.uid == 0 {
        // The superuser may assign any group; nothing to prove here.
        return;
    }
    let held = held_groups();
    let foreign = (1..4_000_000_000u32)
        .rev()
        .find(|gid| !held.contains(gid))
        .unwrap();
    let directory = ingress_directory(&lab.dir.0, "fg");
    let config = IngressConfig {
        socket: directory.join("i.sock"),
        socket_gid: foreign,
        ..lab.config.clone()
    };
    let error = ProducerIngress::start(&config, lab.running())
        .err()
        .expect("an unassignable group refuses");
    assert!(error.to_string().contains("socket_gid"), "{error}");
    assert!(std::fs::symlink_metadata(&config.socket).is_err());
    if let Some(other) = held
        .iter()
        .copied()
        .find(|gid| *gid != lab.config.socket_gid)
    {
        let config = IngressConfig {
            socket: directory.join("h.sock"),
            socket_gid: other,
            ..lab.config.clone()
        };
        let assigned = ProducerIngress::start(&config, lab.running()).unwrap();
        assert_eq!(std::fs::metadata(&config.socket).unwrap().gid(), other);
        assigned.stop();
    }
}

/// The real `bridge-native-daemon` refuses an invalid `[[producer_ingress]]`
/// entry before it binds or serves anything.
#[test]
fn daemon_refuses_an_invalid_ingress_entry_before_serving() {
    let dir = TempDir::new("ingress-invalid");
    let core = dir.0.join("core.sock");
    let channel = dir.0.join("ch").join("c.sock");
    let config = format!(
        r#"database = "{db}"
socket = "{core}"
[limits]
max_admitted_events = 10
[[grant]]
token = "{TOKEN}"
publisher = "{PUBLISHER}"
recipients = ["{ADDRESS}"]
kinds = ["{INGRESS_KIND}"]
modes = ["message"]
policies = ["keep_all"]
[grant.producer_v1]
direct_address = true
[adapters]
channel = "{channel}"
host_id = "lab-host"
[[producer_ingress]]
socket = "{socket}"
peer_uid = 0
socket_gid = 1
publisher = "{PUBLISHER}"
"#,
        db = dir.0.join("b.db").display(),
        core = core.display(),
        channel = channel.display(),
        socket = dir.0.join("i.sock").display(),
    );
    let config_path = dir.0.join("bridge.toml");
    std::fs::write(&config_path, config).unwrap();
    let mut daemon = common::spawn_native_daemon(&config_path, std::process::Stdio::piped());
    let mut stderr = String::new();
    daemon
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(!daemon.wait().unwrap().success());
    assert!(stderr.contains("producer_ingress_invalid"), "{stderr}");
    assert!(!core.exists() && !channel.parent().unwrap().exists());
}

/// Writes a private `bridge-native-daemon` configuration under `root` and
/// returns its path. It holds the core database and socket, the publisher
/// grant, the adapter channel `channel`, and one `[[producer_ingress]]` table
/// per `(socket, socket_gid)` serving `uid`.
fn write_daemon_config(
    root: &Path,
    channel: &Path,
    uid: u32,
    ingresses: &[(PathBuf, u32)],
) -> PathBuf {
    let mut config = format!(
        r#"database = "{db}"
socket = "{core}"
[limits]
max_admitted_events = 100
[[grant]]
token = "{TOKEN}"
publisher = "{PUBLISHER}"
recipients = ["{ADDRESS}"]
kinds = ["{INGRESS_KIND}"]
modes = ["message"]
policies = ["keep_all"]
[grant.producer_v1]
direct_address = true
[adapters]
channel = "{channel}"
host_id = "lab-host"
"#,
        db = root.join("b.db").display(),
        core = root.join("core.sock").display(),
        channel = channel.display(),
    );
    for (socket, socket_gid) in ingresses {
        config.push_str(&format!(
            "[[producer_ingress]]\nsocket = \"{}\"\npeer_uid = {uid}\nsocket_gid = {socket_gid}\npublisher = \"{PUBLISHER}\"\n",
            socket.display()
        ));
    }
    let path = root.join("bridge.toml");
    std::fs::write(&path, config).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path
}

/// Starts the real daemon on `config` with its log in `log`.
fn spawn_logged_daemon(config: &Path, log: &Path) -> common::ChildGuard {
    common::spawn_native_daemon(
        config,
        std::process::Stdio::from(std::fs::File::create(log).unwrap()),
    )
}

/// A daemon whose second `[[producer_ingress]]` endpoint cannot be prepared
/// refuses before its service starts. Nothing is served and no ingress is
/// logged as started. The first endpoint's socket is removed again while its
/// lock file stays.
#[test]
fn daemon_with_a_failing_second_ingress_serves_nothing_and_removes_the_first() {
    let dir = TempDir::new("ingress-second");
    let uid = std::fs::metadata(&dir.0).unwrap().uid();
    let channel_dir = dir.0.join("ch");
    bridge_adapters::server::private_directory(&channel_dir).unwrap();
    let channel = channel_dir.join("c.sock");
    let directory = ingress_directory(&dir.0, "in");
    let first = directory.join("i.sock");
    let gid = new_file_gid(&directory);
    let unprovisioned = dir.0.join("absent").join("i.sock");
    let config = write_daemon_config(
        &dir.0,
        &channel,
        uid,
        &[(first.clone(), gid), (unprovisioned, gid)],
    );
    let log_path = dir.0.join("daemon.log");
    let mut daemon = spawn_logged_daemon(&config, &log_path);
    let log = || std::fs::read_to_string(&log_path).unwrap_or_default();
    assert!(
        common::eventually(10_000, || matches!(daemon.try_wait(), Ok(Some(_)))),
        "{}",
        log()
    );
    assert!(!daemon.wait().unwrap().success(), "{}", log());
    let log = log();
    assert!(log.contains("producer_ingress_start_failed"), "{log}");
    for event in [
        "service_starting",
        "producer_ingress_started",
        "native_daemon_started",
    ] {
        assert!(!log.contains(event), "{event}: {log}");
    }
    assert!(std::fs::symlink_metadata(&first).is_err());
    assert!(directory.join("i.sock.lock").is_file());
    assert!(!dir.0.join("core.sock").exists() && !channel.exists());
}

/// SIGTERM with an idle client on one ingress and a partial request on
/// another. Both clients are closed unanswered at once, and the daemon stops
/// well within one read timeout. Its service is drained, with no ingress drain
/// timeout and no skipped service drain. Both sockets are removed and their
/// lock files kept.
#[test]
fn daemon_sigterm_closes_idle_and_partial_ingress_clients_and_drains() {
    let dir = TempDir::new("ingress-term");
    let uid = std::fs::metadata(&dir.0).unwrap().uid();
    let channel_dir = dir.0.join("ch");
    bridge_adapters::server::private_directory(&channel_dir).unwrap();
    let channel = channel_dir.join("c.sock");
    let first_directory = ingress_directory(&dir.0, "in1");
    let second_directory = ingress_directory(&dir.0, "in2");
    let first = first_directory.join("i.sock");
    let second = second_directory.join("i.sock");
    let config = write_daemon_config(
        &dir.0,
        &channel,
        uid,
        &[
            (first.clone(), new_file_gid(&first_directory)),
            (second.clone(), new_file_gid(&second_directory)),
        ],
    );
    let log_path = dir.0.join("daemon.log");
    let mut daemon = spawn_logged_daemon(&config, &log_path);
    let log = || std::fs::read_to_string(&log_path).unwrap_or_default();
    assert!(
        common::eventually(10_000, || log().contains("native_daemon_started")),
        "{}",
        log()
    );
    assert_eq!(log().matches("producer_ingress_started").count(), 2);

    let mut idle = UnixStream::connect(&first).unwrap();
    let mut partial = UnixStream::connect(&second).unwrap();
    partial
        .write_all(br#"{"api_version":1,"request_id":"partial""#)
        .unwrap();
    // Accepted in order: these answers prove both readers were admitted.
    for socket in [&first, &second] {
        Client::with_expected_server_uid(sdk_config(socket, TOKEN), uid)
            .unwrap()
            .capabilities("admitted")
            .unwrap();
    }

    let started = Instant::now();
    std::process::Command::new("kill")
        .args(["-TERM", &daemon.id().to_string()])
        .status()
        .unwrap();
    closed_unanswered(&mut idle);
    closed_unanswered(&mut partial);
    assert!(
        common::eventually(10_000, || matches!(daemon.try_wait(), Ok(Some(_)))),
        "{}",
        log()
    );
    let elapsed = started.elapsed();
    assert!(daemon.wait().unwrap().success(), "{}", log());
    let log = log();
    assert!(
        elapsed < Duration::from_secs(4),
        "stopped by a timeout: {elapsed:?}\n{log}"
    );
    assert!(log.contains("service_stopped"), "{log}");
    for event in ["drain_skipped", "drain_timeout"] {
        assert!(!log.contains(event), "{event}: {log}");
    }
    for (socket, directory) in [(&first, &first_directory), (&second, &second_directory)] {
        assert!(std::fs::symlink_metadata(socket).is_err());
        assert!(directory.join("i.sock.lock").is_file());
    }
}

/// The composed `bridge-native-daemon` with one `[[producer_ingress]]` entry:
/// a publication sent through the ingress with the SDK is handed by the real
/// message carrier to an owned fixture Claude inbox, which receives the frame,
/// and the producer reads `accepted` delivery through the ingress. SIGTERM
/// removes the ingress socket and keeps its lock file. This is the same-user
/// rehearsal of the two-account lab recipe.
#[cfg(target_os = "linux")]
#[test]
fn daemon_hands_an_ingress_publication_to_a_synthetic_recipient() {
    let dir = TempDir::new("ingress-daemon");
    let uid = std::fs::metadata(&dir.0).unwrap().uid();
    let store = dir.0.join("s");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&store)
        .unwrap();
    let channel_dir = dir.0.join("ch");
    bridge_adapters::server::private_directory(&channel_dir).unwrap();
    let channel = channel_dir.join("c.sock");
    let core = dir.0.join("core.sock");
    let directory = ingress_directory(&dir.0, "in");
    let socket = directory.join("i.sock");
    let socket_gid = new_file_gid(&directory);
    let config = format!(
        r#"database = "{db}"
socket = "{core}"
[limits]
max_admitted_events = 100
[[grant]]
token = "{TOKEN}"
publisher = "{PUBLISHER}"
recipients = ["{ADDRESS}"]
kinds = ["{INGRESS_KIND}"]
modes = ["message"]
policies = ["keep_all"]
[grant.producer_v1]
direct_address = true
[adapters]
channel = "{channel}"
host_id = "lab-host"
[[adapters.harnesses]]
harness = "ClaudeCode"
namespace = "claude-lab"
inject = false
message = true
executable_markers = ["bridge-fixture"]
[[producer_ingress]]
socket = "{socket}"
peer_uid = {uid}
socket_gid = {socket_gid}
publisher = "{PUBLISHER}"
"#,
        db = dir.0.join("b.db").display(),
        core = core.display(),
        channel = channel.display(),
        socket = socket.display(),
    );
    let config_path = dir.0.join("bridge.toml");
    std::fs::write(&config_path, config).unwrap();
    std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let log_path = dir.0.join("daemon.log");
    let mut daemon = common::spawn_native_daemon(
        &config_path,
        std::process::Stdio::from(std::fs::File::create(&log_path).unwrap()),
    );
    let log = || std::fs::read_to_string(&log_path).unwrap_or_default();
    assert!(
        common::eventually(10_000, || socket.exists() && channel.exists()),
        "{}",
        log()
    );
    let metadata = std::fs::symlink_metadata(&socket).unwrap();
    assert_eq!(metadata.mode() & 0o7777, 0o660);
    assert_eq!((metadata.uid(), metadata.gid()), (uid, socket_gid));
    assert!(log().contains("producer_ingress_started"), "{}", log());

    // The recipient starts after the daemon (descriptor freshness), opens its
    // inbox, binds the address with its own SessionStart and becomes idle.
    let mut harness = common::Harnessed::start(bridge_core::Harness::CLAUDE_CODE, &store);
    harness.cmd(json!({"cmd": "inbox", "session_id": "session-1", "behavior": "delivered"}));
    for event in ["SessionStart", "Stop"] {
        let reply = harness.hook(
            &channel,
            bridge_core::Harness::CLAUDE_CODE,
            common::hook(event, "session-1"),
        );
        assert_eq!(reply["status"], 0, "{event}: {reply}\n{}", log());
    }

    let client = Client::with_expected_server_uid(sdk_config(&socket, TOKEN), uid).unwrap();
    let mut params = exact("lab-evt-1");
    params.payload = Payload::new("hello from the space lab").unwrap();
    let receipt = client.publish("lab-evt-1", params).unwrap();
    assert!(!receipt.replayed);
    let deadline = Instant::now() + Duration::from_secs(20);
    let accepted = loop {
        let status = client
            .status(
                "lab-status",
                StatusSelector::EventWithTerminalStates {
                    event_id: "lab-evt-1".into(),
                },
            )
            .unwrap();
        let StatusResult::Event { event: Some(event) } = status else {
            panic!("unexpected status {status:?}");
        };
        if event.delivery.delivery == DeliveryState::Accepted {
            break event;
        }
        assert!(
            Instant::now() < deadline,
            "not accepted: {:?}\n{}",
            event.delivery,
            log()
        );
        std::thread::sleep(Duration::from_millis(200));
    };
    assert_eq!(accepted.receipt, receipt.receipt);
    let frames = harness.cmd(json!({"cmd": "frames"}))["frames"].clone();
    assert_eq!(frames.as_array().map(Vec::len), Some(1), "{frames}");
    assert!(
        frames.to_string().contains("hello from the space lab"),
        "{frames}"
    );
    harness.stop();

    std::process::Command::new("kill")
        .args(["-TERM", &daemon.id().to_string()])
        .status()
        .unwrap();
    assert!(daemon.wait().unwrap().success(), "{}", log());
    assert!(std::fs::symlink_metadata(&socket).is_err());
    assert!(directory.join("i.sock.lock").is_file());
}
