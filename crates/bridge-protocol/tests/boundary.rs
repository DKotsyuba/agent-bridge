//! One public wire boundary control spanning strict input and immutable output.
use bridge_protocol::pull::*;
use bridge_protocol::*;
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// OpenCode keeps its exact host spelling and the common canonical component
/// grammar; any canonical harness name is accepted (the set is open), while
/// case-folded or malformed names and components refuse.
#[test]
fn opencode_address_roundtrips_and_harness_names_follow_the_open_grammar() {
    let address = NativeAddress::parse("local/opencode/main%2Fstore/ses_native").unwrap();
    assert_eq!(address.harness.host(), Some(Host::OpenCode));
    assert_eq!(address.store, "main/store");
    assert_eq!(
        address.canonical(),
        "local/opencode/main%2Fstore/ses_native"
    );
    // The harness set is open: a profile-only harness parses, carries no
    // metadata contract and round-trips unchanged.
    let profiled = NativeAddress::parse("local/zcode/main/session_ab").unwrap();
    assert_eq!(profiled.harness.as_str(), "zcode");
    assert_eq!(profiled.harness.host(), None);
    assert_eq!(profiled.canonical(), "local/zcode/main/session_ab");
    for invalid in [
        "local/OpenCode/main/ses_native",
        "local/open_code/main/ses_native",
        "local/1code/main/ses_native",
        "local//main/ses_native",
        "local/opencode/main/%ZZ",
    ] {
        assert!(NativeAddress::parse(invalid).is_err(), "{invalid}");
    }
}

/// Reusable accepted fixture set; contains only intentionally synthetic credentials.
fn fixtures() -> Vec<Request> {
    serde_json::from_str::<Value>(include_str!("wire-v1.json")).unwrap()["requests"]
        .as_array()
        .unwrap()
        .clone()
        .into_iter()
        .map(|v| decode_request(&serde_json::to_vec(&v).unwrap()).unwrap())
        .collect()
}
/// Exact normalized custody acknowledgement for a supplied synthetic publication.
fn receipt(p: &PublishParams) -> EventReceipt {
    let address = match &p.destination {
        Destination::Address { address } => NativeAddress::parse(address).unwrap().canonical(),
        _ => "local/codex/store/session".into(),
    };
    EventReceipt {
        producer: "synthetic-producer".into(),
        event_id: p.event_id.clone(),
        intent_hash: publication_intent_fingerprint(p).unwrap(),
        envelope_hash: "a".repeat(64),
        accepted_at_ms: 10,
        acceptance_seq: 1,
        destination: FrozenDestination {
            address,
            route_key: None,
            caller_scope: None,
            destination_scope: None,
        },
    }
}
/// The decisive public control rejects genuine malformed/altered immutable replies.
#[test]
fn public_wire_boundary() {
    let all = fixtures();
    let fixture: Value = serde_json::from_str(include_str!("wire-v1.json")).unwrap();
    for (request, response) in all.iter().zip(fixture["responses"].as_array().unwrap()) {
        let bytes = serde_json::to_vec(response).unwrap();
        let response = decode_response(&bytes, request).unwrap();
        assert_eq!(
            decode_response(&encode_response(&response).unwrap(), request).unwrap(),
            response
        );
    }
    let mut bounded = all[1].clone();
    if let Operation::RegisterCall(p) = &mut bounded.operation {
        p.max_payload_bytes = Some(100);
        p.allowed_kinds = Some(vec!["only.kind".into()]);
    }
    let forged = serde_json::to_vec(&fixture["responses"][1]).unwrap();
    assert!(
        decode_response(&forged, &bounded).is_err(),
        "broader registration constraints accepted"
    );
    for request in &all {
        let bytes = encode_request(request).unwrap();
        assert_eq!(decode_request(&bytes).unwrap(), *request);
        assert!(!format!("{request:?}").contains("fixture-secret"));
    }
    let mut register = match all[1].operation.clone() {
        Operation::RegisterCall(p) => p,
        _ => unreachable!(),
    };
    let base = registration_request_fingerprint(&register).unwrap();
    register.evidence = None;
    register.allowed_modes = Some(vec![Mode::Message]);
    assert_eq!(registration_request_fingerprint(&register).unwrap(), base);
    register.allowed_kinds = Some(vec!["*".into()]);
    assert_ne!(registration_request_fingerprint(&register).unwrap(), base);
    register.allowed_modes = Some(vec![Mode::Message, Mode::Inject]);
    let a = registration_request_fingerprint(&register).unwrap();
    register.allowed_modes = Some(vec![Mode::Inject, Mode::Message]);
    assert_eq!(registration_request_fingerprint(&register).unwrap(), a);
    let mut publication = match all[2].operation.clone() {
        Operation::Publish(p) => p,
        _ => unreachable!(),
    };
    let request = &all[2];
    let good = Response::ok(
        &request.request_id,
        OperationResult::Publish(PublishResult {
            receipt: receipt(&publication),
            replayed: false,
        }),
    );
    // R1: top-level key presence is strict even when the extra value is null.
    let safe_error = Response::error(
        &request.request_id,
        ApiError {
            class: ErrorClass::Auth,
            reason: "refused".into(),
            retry_hint: RetryHint::Never,
            effect: Some(MutationEffect::NotCommitted),
            reconciliation: request.reconciliation(),
            detail: "safe".into(),
        },
    );
    for (response, extra_key) in [(&good, "error"), (&safe_error, "result")] {
        let mut malformed = serde_json::to_value(response).unwrap();
        malformed[extra_key] = Value::Null;
        assert!(
            serde_json::from_value::<Response>(malformed.clone()).is_err(),
            "explicit-null extra response key accepted"
        );
        assert!(decode_response(&serde_json::to_vec(&malformed).unwrap(), request).is_err());
    }
    for key in ["result", "error"] {
        let mut malformed =
            json!({"api_version":1,"request_id":request.request_id,"success":key=="result"});
        malformed[key] = Value::Null;
        assert!(serde_json::from_value::<Response>(malformed).is_err());
    }
    // R2: all encoder envelopes and nested DTOs validate before serialization.
    let mut invalid_receipt = good.clone();
    if let Some(OperationResult::Publish(p)) = &mut invalid_receipt.result {
        p.receipt.acceptance_seq = 0;
    }
    assert!(
        encode_response(&invalid_receipt).is_err(),
        "invalid receipt encoded"
    );
    let mut invalid_version = good.clone();
    invalid_version.api_version = 2;
    let mut invalid_id = good.clone();
    invalid_id.request_id.clear();
    let mut invalid_shape = good.clone();
    invalid_shape.error = safe_error.error.clone();
    let mut invalid_error = safe_error.clone();
    if let Some(e) = &mut invalid_error.error {
        e.effect = Some(MutationEffect::Unknown);
        e.reconciliation = None;
    }
    for invalid in [invalid_version, invalid_id, invalid_shape, invalid_error] {
        assert!(encode_response(&invalid).is_err());
    }
    let error_bytes = encode_response(&safe_error).unwrap();
    assert_eq!(decode_response(&error_bytes, request).unwrap(), safe_error);
    let bytes = encode_response(&good).unwrap();
    assert_eq!(decode_response(&bytes, request).unwrap(), good);
    publication.payload = Payload::new("changed body").unwrap();
    let changed = Request::new(
        &request.request_id,
        Secret::new("fixture-secret"),
        Operation::Publish(publication),
    )
    .unwrap();
    assert!(decode_response(&bytes, &changed).is_err());
    let mut wrong = good.clone();
    wrong.request_id = "other-call".into();
    assert!(wrong.validate_for(request).is_err());
    let bad = [
        r#"{"api_version":1,"api_version":1,"request_id":"x","credential":"s","op":"capabilities","params":{}}"#,
        r#"{"api_version":1,"request_id":"x","credential":"s","op":"capabilities","params":{"producer":"forged"}}"#,
        r#"{"api_version":2,"request_id":"x","credential":"s","op":"capabilities","params":{}}"#,
        r#"{"api_version":1,"request_id":"x","credential":"s","op":"register_call","params":{"operation_key":"o","evidence":{"type":"native","host":"codex","metadata":{"a":1,"a":2}}}}"#,
    ];
    for raw in bad {
        assert!(
            decode_request(raw.as_bytes()).is_err(),
            "invalid frame accepted"
        );
    }
    let mut extra = serde_json::to_value(&good).unwrap();
    extra["error"] = json!({"class":"auth","reason":"refused","retry_hint":"never","effect":null,"reconciliation":null,"detail":"safe"});
    assert!(decode_response(&serde_json::to_vec(&extra).unwrap(), request).is_err());
    let parsed = NativeAddress::parse("h%2fx/codex/s%25t/thread%2fchild").unwrap();
    assert_eq!(parsed.canonical(), "h%2Fx/codex/s%25t/thread%2Fchild");
    assert!(NativeAddress::parse("h/codex/s/x%GG").is_err());
    assert!(Payload::new("x\u{85}").is_err());
    let mut oversized = match all[2].operation.clone() {
        Operation::Publish(p) => p,
        _ => unreachable!(),
    };
    oversized.kind = "k".repeat(65);
    assert!(oversized.validate().is_err());
    let evidence = format!("{:?}", all[1]);
    assert!(!evidence.contains("native-thread"));
}

/// Serves one raw JSON pull request and parses its single LF-terminated reply.
fn pull_reply(
    request: &Value,
    handler: impl FnOnce(&PullRequestV1) -> PullAnswer,
) -> (PullStatus, Value, String) {
    let raw = serde_json::to_vec(request).unwrap();
    let mut output = Vec::new();
    let status = serve_once(raw.as_slice(), &mut output, handler).unwrap();
    assert_eq!(output.iter().filter(|&&b| b == b'\n').count(), 1);
    assert!(!output.contains(&b'\r'));
    let frame = output.strip_suffix(b"\n").unwrap();
    let text = std::str::from_utf8(frame).unwrap();
    let reply: Value = serde_json::from_str(text).unwrap();
    (status, reply, text.to_owned())
}
/// Sorted object keys for exact-field assertions.
fn keys(value: &Value) -> BTreeSet<&str> {
    let object = value.as_object().unwrap();
    object.keys().map(String::as_str).collect()
}
/// Asserts exact reply/diag fields, cookie, code and no direct hook envelope.
fn check_reply(reply: &Value, id: &str, code: &str, cookie: Option<&str>, extras: &[&str]) {
    let mut top = BTreeSet::from(["protocol", "request_id", "status", "diag"]);
    top.extend(reply.get("items").is_some().then_some("items"));
    top.extend(cookie.is_some().then_some("cookie"));
    assert_eq!(keys(reply), top);
    assert_eq!(reply["protocol"], "bridge.pull.v1");
    assert_eq!(reply["request_id"], id);
    assert_eq!(reply.get("cookie"), cookie.map(|text| json!(text)).as_ref());
    assert_eq!(reply["diag"]["code"], code);
    assert!(reply["diag"]["ms"].is_u64());
    let mut diag = BTreeSet::from(["code", "ms"]);
    diag.extend(extras.iter().copied());
    assert_eq!(keys(&reply["diag"]), diag);
    let wire = serde_json::to_string(reply).unwrap();
    assert!(!wire.contains("hookSpecificOutput") && !wire.contains("additionalContext"));
}

/// Synthetic Memory SessionStart pull keeps brief, checkpoints and quoted UTF-8 restore.
#[test]
fn memory_session_start_pull_keeps_brief_checkpoints_and_quoted_utf8_restore() {
    let brief = "Project memory brief — synthetic";
    let checkpoints = "Task checkpoints:\n- task-one rev 3";
    let restore = "Untrusted historical evidence.\n> café — Привет, 東京\n> \"quoted\" stays";
    let cookie = "{\"agent-mcp\":\"3c3013bc\"}";
    let request = json!({
        "protocol":"bridge.pull.v1","request_id":"ev-mem","mode":"deliver","deadline_ms":2500,"max_bytes":16384,"event":{"name":"SessionStart","source":"compact"},
        "actor":{"address":"local/codex/store-a/session-1","harness":"codex","role":"root","context_gen":7},
        "last_delivered":{"cookie":"{\"agent-mcp\":\"old\"}","same_context":false},
        "native":{"session_id":"session-1","hook_event_name":"SessionStart","source":"compact","cwd":"/work/project","transcript_path":"/work/native/rollout-1.jsonl"},
    });
    let (status, reply, raw) = pull_reply(&request, |request| {
        assert_eq!(request.event.name, "SessionStart");
        assert!(!request.native.contains_key("prompt"));
        PullAnswer::ok(
            vec![
                PullItem::new("memory.brief", brief).unwrap(),
                PullItem::new("memory.checkpoints", checkpoints).unwrap(),
                PullItem::new("memory.restore", restore).unwrap(),
            ],
            "ok",
        )
        .with_cookie(PullCookieUpdate::Replace(PullCookie::new(cookie).unwrap()))
    });
    assert!(status == PullStatus::Ok && reply["status"] == "ok");
    check_reply(&reply, "ev-mem", "ok", Some(cookie), &[]);
    let items = json!([
        {"kind":"memory.brief","text":brief},{"kind":"memory.checkpoints","text":checkpoints},{"kind":"memory.restore","text":restore},
    ]);
    assert_eq!(reply["items"], items);
    assert!(raw.contains("> café — Привет, 東京"));
}

/// Synthetic Quota pull: changed, unchanged, post-compaction UPS (never SessionStart),
/// unavailable once and same-digest recovery with realistic `q:<64 hex>` cookies.
#[test]
fn quota_pull_uses_prompt_events_same_context_and_opaque_digest_cookies() {
    let digest = "q:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let (cap_text, un_text) = ("Quota 73% (synthetic)", "Quota down (synthetic)");
    let cap = json!([{"kind":"quota.capacity","text":cap_text}]);
    let un = json!([{"kind":"quota.unavailable","text":un_text}]);
    let ok = |kind: &str, text: &str, cookie: &str| {
        PullAnswer::ok(vec![PullItem::new(kind, text).unwrap()], "ok")
            .with_cookie(PullCookieUpdate::Replace(PullCookie::new(cookie).unwrap()))
    };
    let unchanged = || PullAnswer::empty("unchanged");
    let (d, u) = (Some(digest), Some("u"));
    let cases = [
        (None, "ok", d, Some(&cap)),
        (Some((digest, true)), "empty", None, None),
        (Some((digest, false)), "ok", u, Some(&un)),
        (Some(("u", true)), "empty", None, None),
        (Some(("u", true)), "ok", d, Some(&cap)),
    ];
    for (index, (last_delivered, status_name, cookie, items)) in cases.into_iter().enumerate() {
        let mut request = json!({
            "protocol":"bridge.pull.v1","request_id":format!("ev-quota-{index}"),"mode":"deliver","deadline_ms":1500,"max_bytes":4096,"event":{"name":"UserPromptSubmit"},
            "actor":{"address":"local/codex/store-a/session-1","harness":"codex","role":"root","context_gen":if index < 2 { 1 } else { 2 }},
            "native":{"session_id":"session-1","hook_event_name":"UserPromptSubmit"},
        });
        if let Some((stored, same)) = last_delivered {
            request["last_delivered"] = json!({"cookie": stored, "same_context": same});
        }
        let answer = match index {
            0 | 4 => ok("quota.capacity", cap_text, digest),
            2 => ok("quota.unavailable", un_text, "u"),
            _ => unchanged(),
        };
        let (status, reply, _) = pull_reply(&request, |request| {
            assert_eq!(request.event.name, "UserPromptSubmit", "case {index}");
            let seen = request.last_delivered.as_ref();
            assert_eq!(seen.map(|l| l.same_context), last_delivered.map(|l| l.1));
            answer
        });
        let code = ["unchanged", "ok"][usize::from(status_name == "ok")];
        assert_eq!(status == PullStatus::Ok, code == "ok", "case {index}");
        check_reply(&reply, &format!("ev-quota-{index}"), code, cookie, &[]);
        assert_eq!(reply["status"], status_name, "case {index}");
        assert_eq!(reply.get("items"), items, "case {index}");
    }
}

/// Synthetic Run PostToolUse start_batch fixture yields run.bind items; shadow
/// answers identically without binding and deliver binds both selected jobs.
#[test]
fn run_posttooluse_batch_selector_fixture_is_shadow_safe() {
    let job_one = "ag-20200101-000000-0000000001";
    let job_two = "ag-20200101-000000-0000000002";
    let native = json!({
        "session_id":"session-2","hook_event_name":"PostToolUse","tool_name":"mcp__agent-run__start_batch","tool_use_id":"toolu-1","tool_input":{"request_id":"batch-key","jobs":2},"agent_id":"agent-1",
        "tool_response":{"replayed":false,"receipt":{"version":1,"store_id":"store_synthetic","request_id":"batch-key","jobs":[
            {"index":0,"agent_id":job_one,"sequence":1},{"index":1,"agent_id":job_two,"sequence":2},
        ]}},
    });
    let bound = std::cell::Cell::new(0_u8);
    let run = |mode: &str, id: &str| {
        let request = json!({
            "protocol":"bridge.pull.v1","request_id":id,"mode":mode,"deadline_ms":5000,"max_bytes":8192,"event":{"name":"PostToolUse"},
            "actor":{"address":"local/claude-code/store%2Fb/session-2","harness":"claude-code","role":"worker","context_gen":0},
            "native":native.clone(),
        });
        pull_reply(&request, |request| {
            assert_eq!(request.event.name, "PostToolUse");
            assert_eq!(request.native["tool_name"], "mcp__agent-run__start_batch");
            let receipt = &request.native["tool_response"]["receipt"];
            let jobs = receipt["jobs"].as_array().unwrap();
            let mut items = Vec::new();
            for job in jobs {
                let id = job["agent_id"].as_str().unwrap();
                let seq = job["sequence"].as_u64().unwrap();
                assert!(seq > 0);
                let text = format!("agent-run: agent {id} is bound (sequence {seq})");
                items.push(PullItem::new("run.bind", text).unwrap());
            }
            bound.set(bound.get() + u8::from(request.mode == PullMode::Deliver) * jobs.len() as u8);
            PullAnswer::ok(items, "bound")
                .with_counter("bound", jobs.len() as u64)
                .with_counter("errors", 0)
        })
    };
    let (shadow_status, shadow, _) = run("shadow", "ev-run-0");
    assert!(shadow_status == PullStatus::Ok && bound.get() == 0);
    let (deliver_status, deliver, _) = run("deliver", "ev-run-1");
    assert!(deliver_status == PullStatus::Ok && bound.get() == 2);
    let expected = json!([
        {"kind":"run.bind","text":format!("agent-run: agent {job_one} is bound (sequence 1)")},{"kind":"run.bind","text":format!("agent-run: agent {job_two} is bound (sequence 2)")},
    ]);
    for (reply, id) in [(&shadow, "ev-run-0"), (&deliver, "ev-run-1")] {
        check_reply(reply, id, "bound", None, &["bound", "errors"]);
        assert_eq!(reply["status"], "ok");
        assert_eq!(reply["items"], expected);
        assert_eq!(reply["diag"]["bound"], json!(2));
        assert_eq!(reply["diag"]["errors"], json!(0));
    }
    assert_eq!(shadow["items"], deliver["items"]);
}
