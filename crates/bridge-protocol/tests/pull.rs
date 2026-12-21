//! Pull v1 contract: executable fixture, strict codec bounds, redaction, the
//! std-only `serve_once` helper over in-memory I/O, and the `serve_stdio`
//! deadline watchdog in re-run child processes only.
use bridge_protocol::ProtocolError;
use bridge_protocol::pull::*;
use serde_json::{Value, json};
use std::{
    cell::Cell,
    io::{self, Read, Write},
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

/// The shared executable fixture, also readable by external consumers.
fn fixture() -> Value {
    serde_json::from_str(include_str!("pull-v1.json")).unwrap()
}
/// Decoded fixture request `index`.
fn request(index: usize) -> PullRequestV1 {
    let raw = serde_json::to_vec(&fixture()["requests"][index]).unwrap();
    decode_pull_request(&raw).unwrap()
}
/// Shallow-merges `set` into `base` and drops `remove`, as the fixture documents.
fn mutate(mut base: Value, case: &Value) -> Value {
    if let Some(set) = case["set"].as_object() {
        for (key, value) in set {
            base[key] = value.clone();
        }
    }
    if let Some(key) = case["remove"].as_str() {
        base.as_object_mut().unwrap().remove(key);
    }
    base
}
/// Returns the static field of an expected refusal.
fn field(result: Result<impl std::fmt::Debug, ProtocolError>) -> &'static str {
    result.unwrap_err().field
}

/// Every fixture request decodes, re-encodes losslessly for known fields and drops
/// additive unknown fields; a null request cookie equals an absent one.
#[test]
fn fixture_requests_decode_and_ignore_additive_fields() {
    let fixture = fixture();
    let requests = fixture["requests"].as_array().unwrap();
    assert_eq!(requests.len(), 4);
    for raw in requests {
        let decoded = decode_pull_request(&serde_json::to_vec(raw).unwrap()).unwrap();
        let encoded = encode_pull_request(&decoded).unwrap();
        assert!(!encoded.contains(&b'\n'));
        assert_eq!(decode_pull_request(&encoded).unwrap(), decoded);
    }
    let shadow = request(3);
    assert_eq!(shadow.mode, PullMode::Shadow);
    assert_eq!(shadow.last_delivered.as_ref().unwrap().cookie, None);
    let encoded: Value = serde_json::from_slice(&encode_pull_request(&shadow).unwrap()).unwrap();
    assert_eq!(
        encoded,
        json!({"protocol":"bridge.pull.v1","request_id":"ev-0004:producer-a","mode":"shadow",
            "deadline_ms":1,"max_bytes":8,"event":{"name":"SessionStart","source":"startup"},
            "actor":{"address":"local/opencode/store-c/session-3","harness":"opencode","role":"root","context_gen":1},
            "last_delivered":{"same_context":true},"native":{}})
    );
    let memory = request(0);
    assert_eq!(
        memory.last_delivered.unwrap().cookie.unwrap().as_str(),
        "{\"producer-a\":\"3c3013bc\"}"
    );
    assert_eq!(memory.native["source"], "compact");
    // Nested native values stay opaque even when they contain a `prompt` key.
    assert_eq!(request(2).native["tool_input"]["task"], "synthetic");
}

/// Valid replies decode against their request, keep absent/null/string cookie
/// semantics distinct and re-encode to the same reply.
#[test]
fn fixture_replies_preserve_cookie_tristate() {
    let fixture = fixture();
    for case in fixture["replies"].as_array().unwrap() {
        let request = request(case["request"].as_u64().unwrap() as usize);
        let raw = serde_json::to_vec(&case["reply"]).unwrap();
        let reply = decode_pull_reply(&raw, &request).unwrap();
        let encoded = encode_pull_reply(&reply).unwrap();
        assert_eq!(decode_pull_reply(&encoded, &request).unwrap(), reply);
        let wire: Value = serde_json::from_slice(&encoded).unwrap();
        match case["cookie_update"].as_str().unwrap() {
            "keep" => {
                assert_eq!(reply.cookie, PullCookieUpdate::Keep);
                assert!(wire.get("cookie").is_none());
            }
            "clear" => {
                assert_eq!(reply.cookie, PullCookieUpdate::Clear);
                assert_eq!(wire["cookie"], Value::Null);
            }
            "replace" => {
                let PullCookieUpdate::Replace(cookie) = &reply.cookie else {
                    panic!("expected replace");
                };
                assert_eq!(wire["cookie"].as_str(), Some(cookie.as_str()));
            }
            other => panic!("unknown fixture cookie_update {other}"),
        }
        if reply.items.is_empty() {
            assert!(wire.get("items").is_none());
        }
    }
    let bind = decode_pull_reply(
        &serde_json::to_vec(&fixture["replies"][4]["reply"]).unwrap(),
        &request(2),
    )
    .unwrap();
    assert_eq!(bind.diag.code, "bound");
    assert_eq!(bind.diag.counters["bound"], 1);
    assert_eq!(bind.diag.counters["errors"], 0);
}

/// Each invalid request fixture refuses with its documented static field.
#[test]
fn fixture_invalid_requests_refuse() {
    let fixture = fixture();
    let base = fixture["requests"][0].clone();
    let base_frame = serde_json::to_string(&base).unwrap();
    for case in fixture["invalid_requests"].as_array().unwrap() {
        let frame = if let Some(frame) = case["frame"].as_str() {
            frame.to_string()
        } else if case["duplicate_native_key"] == true {
            base_frame.replacen("\"native\":{", "\"native\":{\"cwd\":\"x\",", 1)
        } else if case["second_frame"] == true {
            format!("{base_frame}\n{base_frame}")
        } else {
            serde_json::to_string(&mutate(base.clone(), case)).unwrap()
        };
        assert_eq!(
            field(decode_pull_request(frame.as_bytes())),
            case["field"].as_str().unwrap(),
            "{case}"
        );
    }
}

/// Each invalid reply fixture refuses with its documented static field.
#[test]
fn fixture_invalid_replies_refuse() {
    let fixture = fixture();
    for case in fixture["invalid_replies"].as_array().unwrap() {
        let request = request(case["request"].as_u64().unwrap_or(0) as usize);
        let frame = match case["frame"].as_str() {
            Some(frame) => frame.to_string(),
            None => serde_json::to_string(&mutate(fixture["base_reply"].clone(), case)).unwrap(),
        };
        assert_eq!(
            field(decode_pull_reply(frame.as_bytes(), &request)),
            case["field"].as_str().unwrap(),
            "{case}"
        );
    }
}

/// Frame, text, item, cookie and counter ceilings are exact and never truncate.
#[test]
fn bounds_are_exact() {
    let mut request = request(0);
    request.native.insert(
        "tool_response".into(),
        Value::String("x".repeat(MAX_PULL_REQUEST_BYTES)),
    );
    assert_eq!(field(encode_pull_request(&request)), "frame");
    let frame = serde_json::to_vec(&request).unwrap();
    assert_eq!(field(decode_pull_request(&frame)), "frame");

    assert!(PullCookie::new("c".repeat(MAX_PULL_COOKIE_BYTES)).is_ok());
    assert_eq!(
        field(PullCookie::new("c".repeat(MAX_PULL_COOKIE_BYTES + 1))),
        "cookie"
    );

    let mut request = self::request(0);
    request.max_bytes = MAX_PULL_TEXT_BYTES as u32;
    let quarter = MAX_PULL_TEXT_BYTES / MAX_PULL_ITEMS;
    let items: Vec<_> = (0..MAX_PULL_ITEMS)
        .map(|_| PullItem::new("memory.brief", "\"".repeat(quarter)).unwrap())
        .collect();
    let mut reply = PullReplyV1::for_request(
        &request,
        PullStatus::Ok,
        items,
        PullCookieUpdate::Keep,
        PullDiag::new("ok", 1),
    );
    // Fully escaped maximal text still fits the reply frame.
    let encoded = encode_pull_reply(&reply).unwrap();
    assert!(encoded.len() <= MAX_PULL_REPLY_BYTES);
    assert_eq!(decode_pull_reply(&encoded, &request).unwrap(), reply);
    reply.items[0] = PullItem::new("memory.brief", "\"".repeat(quarter + 1)).unwrap();
    assert_eq!(field(reply.validate()), "items");
    assert_eq!(field(encode_pull_reply(&reply)), "items");

    let oversized = format!(
        "{{\"protocol\":\"bridge.pull.v1\",\"request_id\":\"ev-0001:producer-a\",\"status\":\"empty\",\"diag\":{{\"code\":\"ok\",\"ms\":1}}{}}}",
        " ".repeat(MAX_PULL_REPLY_BYTES)
    );
    assert_eq!(
        field(decode_pull_reply(oversized.as_bytes(), &request)),
        "frame"
    );

    let mut diag = PullDiag::new("ok", 1);
    for name in ["code", "ms"] {
        diag.counters = [(name.to_string(), 1)].into();
        assert_eq!(field(diag.validate()), "diag");
    }
    assert_eq!(
        field(PullItem::new(
            "memory.brief",
            "x".repeat(MAX_PULL_TEXT_BYTES + 1)
        )),
        "items.text"
    );
}

/// Debug and errors never disclose item text, cookies or native values.
#[test]
fn diagnostics_are_payload_free() {
    let secret = "never-log-this-value";
    let mut request = request(0);
    request
        .native
        .insert("cwd".into(), Value::String(secret.into()));
    request.last_delivered = Some(PullLastDelivered {
        cookie: Some(PullCookie::new(secret).unwrap()),
        same_context: true,
    });
    let reply = PullReplyV1::for_request(
        &request,
        PullStatus::Ok,
        vec![PullItem::new("memory.brief", secret).unwrap()],
        PullCookieUpdate::Replace(PullCookie::new(secret).unwrap()),
        PullDiag::new("ok", 1),
    );
    for text in [format!("{request:?}"), format!("{reply:?}")] {
        assert!(!text.contains(secret), "{text}");
    }
    // Opaque request IDs and the native session address are identity, not
    // diagnostics: none of their parts may appear in Debug output.
    request.request_id = "rid-marker-7f3a".into();
    request.actor.address = "local/codex/store-marker-7f3a/session-marker-7f3a".into();
    request.validate().unwrap();
    let reply = PullReplyV1::for_request(
        &request,
        PullStatus::Empty,
        Vec::new(),
        PullCookieUpdate::Keep,
        PullDiag::new("ok", 1),
    );
    for text in [
        format!("{request:?}"),
        format!("{:?}", request.actor),
        format!("{reply:?}"),
    ] {
        for marker in ["rid-marker", "store-marker", "session-marker"] {
            assert!(!text.contains(marker), "{text}");
        }
    }
    assert!(format!("{:?}", request.actor).contains("codex"));
    let bad = format!("{{\"protocol\":\"{secret}\"}}");
    let error = decode_pull_request(bad.as_bytes()).unwrap_err();
    assert!(!format!("{error:?}{error}").contains(secret));
    let mut wrong = request.clone();
    wrong.request_id = secret.into();
    let error = reply.validate_for(&wrong).unwrap_err();
    assert!(!format!("{error:?}{error}").contains(secret));
}

/// LF-terminated request bytes for fixture request `index`.
fn request_line(index: usize) -> Vec<u8> {
    let mut line = encode_pull_request(&request(index)).unwrap();
    line.push(b'\n');
    line
}

/// serve_once reads one request, calls the handler once with it and writes one
/// validated, correlated LF-terminated reply with a measured `ms`.
#[test]
fn serve_once_writes_one_correlated_reply() {
    for strip_newline in [false, true] {
        let mut input = request_line(0);
        if strip_newline {
            input.pop();
        }
        let mut output = Vec::new();
        let calls = Cell::new(0);
        let status = serve_once(input.as_slice(), &mut output, |request| {
            calls.set(calls.get() + 1);
            assert_eq!(request.request_id, "ev-0001:producer-a");
            PullAnswer::ok(vec![PullItem::new("memory.brief", "brief").unwrap()], "ok")
                .with_cookie(PullCookieUpdate::Replace(PullCookie::new("next").unwrap()))
                .with_counter("notes", 3)
        })
        .unwrap();
        assert_eq!((status, calls.get()), (PullStatus::Ok, 1));
        assert_eq!(output.iter().filter(|b| **b == b'\n').count(), 1);
        assert_eq!(output.last(), Some(&b'\n'));
        let reply = decode_pull_reply(&output[..output.len() - 1], &request(0)).unwrap();
        assert_eq!(reply.diag.code, "ok");
        assert_eq!(reply.diag.counters["notes"], 3);
        assert_eq!(reply.items.len(), 1);
    }
    let mut output = Vec::new();
    let status = serve_once(request_line(3).as_slice(), &mut output, |request| {
        assert_eq!(request.mode, PullMode::Shadow);
        PullAnswer::empty("unchanged").with_cookie(PullCookieUpdate::Clear)
    })
    .unwrap();
    assert_eq!(status, PullStatus::Empty);
    let wire: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(wire["cookie"], Value::Null);
}

/// Invalid input never reaches the handler; an invalid answer writes nothing.
#[test]
fn serve_once_refuses_without_output() {
    let never = |_: &PullRequestV1| -> PullAnswer { panic!("handler must not run") };
    for input in [
        b"".to_vec(),
        b"\n".to_vec(),
        b"{}\r\n".to_vec(),
        [request_line(0), request_line(0)].concat(),
        [request_line(0), b"\n".to_vec()].concat(),
    ] {
        let mut output = Vec::new();
        assert!(matches!(
            serve_once(input.as_slice(), &mut output, never),
            Err(PullServeError::InvalidRequest(_))
        ));
        assert!(output.is_empty());
    }
    // Endless input stops at the frame bound instead of blocking or growing.
    let mut output = Vec::new();
    assert_eq!(
        serve_once(io::repeat(b' '), &mut output, never),
        Err(PullServeError::InvalidRequest(ProtocolError::new(
            "frame",
            "invalid frame size or framing"
        )))
    );

    let answers = [
        PullAnswer::ok(Vec::new(), "ok"),
        PullAnswer::unavailable("down").with_cookie(PullCookieUpdate::Clear),
        PullAnswer::empty("Bad"),
        PullAnswer::ok(
            vec![PullItem::new("memory.brief", "123456789").unwrap()],
            "ok",
        ),
    ];
    for answer in answers {
        let mut output = Vec::new();
        let result = serve_once(request_line(3).as_slice(), &mut output, |_| answer);
        assert!(matches!(result, Err(PullServeError::InvalidReply(_))));
        assert!(output.is_empty());
    }
}

/// Reader and writer I/O failures surface only their kind.
#[test]
fn serve_once_reports_io_kinds() {
    /// Reader failing with a fixed kind.
    struct FailRead;
    impl io::Read for FailRead {
        /// Always fails without producing bytes.
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }
    /// Writer failing with a fixed kind.
    struct FailWrite;
    impl io::Write for FailWrite {
        /// Always fails without accepting bytes.
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        /// Nothing is buffered.
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    assert_eq!(
        serve_once(FailRead, Vec::new(), |_| PullAnswer::empty("x")),
        Err(PullServeError::Read(io::ErrorKind::BrokenPipe))
    );
    assert_eq!(
        serve_once(request_line(0).as_slice(), FailWrite, |_| {
            PullAnswer::empty("x")
        }),
        Err(PullServeError::Write(io::ErrorKind::BrokenPipe))
    );
}

/// Environment variable that selects the child role of a re-run test.
const CHILD_ROLE: &str = "BRIDGE_PULL_SERVE_STDIO_CHILD";
/// Synthetic request deadline for the child processes, in milliseconds.
const CHILD_DEADLINE_MS: u32 = 300;
/// How long a child keeps running after `serve_stdio` returned, well past the
/// deadline, to prove that the watchdog stopped.
const CHILD_LINGER: Duration = Duration::from_millis(900);

/// Kills and reaps a child that is still running when the guard drops.
struct Reap(Child);
impl Drop for Reap {
    /// Best-effort kill and wait, so no test child outlives its test.
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

/// Fully qualified libtest name of `test` in this module, without the crate.
fn test_name(test: &str) -> String {
    let module = module_path!()
        .split_once("::")
        .map_or(module_path!(), |(_, module)| module);
    format!("{module}::{test}")
}

/// Re-runs only `test` of this binary with `role`, writes request 0 with the
/// synthetic deadline to its stdin, closes stdin, and waits (bounded) for exit.
/// Returns the exit status, stdout and the elapsed time since spawning.
fn run_child(test: &str, role: &str) -> (ExitStatus, Vec<u8>, Duration) {
    let mut request = request(0);
    request.deadline_ms = CHILD_DEADLINE_MS;
    let mut line = encode_pull_request(&request).unwrap();
    line.push(b'\n');
    let started = Instant::now();
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &test_name(test), "--test-threads=1", "-q"])
        .env(CHILD_ROLE, role)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut child = Reap(child);
    let mut stdin = child.0.stdin.take().unwrap();
    stdin.write_all(&line).unwrap();
    drop(stdin);
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        assert!(started.elapsed() < Duration::from_secs(30), "child hung");
        thread::sleep(Duration::from_millis(10));
    };
    let elapsed = started.elapsed();
    let mut stdout = Vec::new();
    child
        .0
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut stdout)
        .unwrap();
    (status, stdout, elapsed)
}

/// The reply line written by a child, located among libtest's own output.
fn reply_line(stdout: &[u8]) -> Option<&[u8]> {
    let marker = b"{\"protocol\"";
    let start = stdout
        .windows(marker.len())
        .position(|window| window == marker)?;
    let len = stdout[start..].iter().position(|byte| *byte == b'\n')?;
    Some(&stdout[start..start + len])
}

/// A dedicated serve_stdio process whose handler outlives the deadline exits
/// with the deadline status and never writes the late handler result.
#[test]
fn serve_stdio_exits_at_deadline_without_late_reply() {
    if std::env::var_os(CHILD_ROLE).is_some() {
        let _ = serve_stdio(|_| {
            thread::sleep(Duration::from_secs(20));
            PullAnswer::ok(vec![PullItem::new("late.item", "late").unwrap()], "late")
        });
        panic!("the deadline watchdog did not terminate the process");
    }
    let (status, stdout, elapsed) = run_child(
        "serve_stdio_exits_at_deadline_without_late_reply",
        "timeout",
    );
    assert_eq!(status.code(), Some(PULL_DEADLINE_EXIT_CODE));
    assert!(reply_line(&stdout).is_none());
    assert!(!stdout.windows(4).any(|window| window == b"late"));
    assert!(elapsed >= Duration::from_millis(u64::from(CHILD_DEADLINE_MS)));
    assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
}

/// After a successful reply, and after a handler panic, serve_stdio has stopped
/// its watchdog: the child keeps running past the deadline and exits normally.
#[test]
fn serve_stdio_stops_watchdog_after_success_and_panic() {
    match std::env::var(CHILD_ROLE).as_deref() {
        Ok("success") => {
            let status = serve_stdio(|_| {
                PullAnswer::ok(vec![PullItem::new("memory.brief", "brief").unwrap()], "ok")
            });
            assert_eq!(status, Ok(PullStatus::Ok));
            thread::sleep(CHILD_LINGER);
            return;
        }
        Ok("panic") => {
            let unwound = std::panic::catch_unwind(|| {
                serve_stdio(|_| -> PullAnswer { panic!("synthetic handler panic") })
            });
            assert!(unwound.is_err());
            thread::sleep(CHILD_LINGER);
            return;
        }
        _ => (),
    }
    let test = "serve_stdio_stops_watchdog_after_success_and_panic";
    let (status, stdout, elapsed) = run_child(test, "success");
    assert!(status.success(), "{status:?}");
    assert!(elapsed >= CHILD_LINGER);
    let mut request = request(0);
    request.deadline_ms = CHILD_DEADLINE_MS;
    let reply = decode_pull_reply(reply_line(&stdout).unwrap(), &request).unwrap();
    assert_eq!(reply.status, PullStatus::Ok);

    let (status, stdout, elapsed) = run_child(test, "panic");
    assert!(status.success(), "{status:?}");
    assert!(elapsed >= CHILD_LINGER);
    assert!(reply_line(&stdout).is_none());
}
