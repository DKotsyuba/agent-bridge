//! Hook-token caller proof over real processes: the real channel, the real
//! `bridge-hook` and the registry, with a profile-only stand-in harness.

use crate::common;

use bridge_core::Harness;
use common::*;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

/// A missing channel produces a diagnostic while preserving the native hook contract.
#[test]
fn hook_failure_reports_without_blocking_or_writing_stdout() {
    let lab = Lab::new("htf");
    let mut harness = Harnessed::start(GENERIC, &lab.generic_store);
    let missing = lab.socket.with_file_name("missing.sock");
    let reply = harness.hook(&missing, GENERIC, hook("SessionStart", "hf-1"));
    assert_eq!(reply["status"], 0);
    assert_eq!(reply["stdout"], "");
    assert_eq!(
        reply["stderr"],
        "bridge-hook: Bridge channel exchange failed — the host can continue.\n"
    );
    harness.stop();
}

/// Built-in hosts can display warnings without permission or continuation directives.
#[test]
fn hook_failure_reports_a_native_warning() {
    let lab = Lab::new("htw");
    let missing = lab.socket.with_file_name("missing.sock");
    for (kind, store) in [
        (Harness::CLAUDE_CODE, &lab.claude_store),
        (Harness::CODEX, &lab.codex_store),
    ] {
        let mut harness = Harnessed::start(kind, store);
        let reply = harness.hook(&missing, kind, hook("SessionStart", "hf-2"));
        assert_eq!(reply["status"], 0);
        assert_eq!(
            reply["stderr"],
            "bridge-hook: Bridge channel exchange failed — the host can continue.\n"
        );
        let output: Value = serde_json::from_str(reply["stdout"].as_str().unwrap()).unwrap();
        assert_eq!(
            output,
            json!({
                "systemMessage": "bridge-hook: Bridge channel exchange failed — the host can continue."
            })
        );
        harness.stop();
    }
}

/// A `PreToolUse` payload of `tool` with its own input.
fn pre_tool_use(session: &str, call: &str, tool: &str) -> Value {
    json!({
        "hook_event_name": "PreToolUse", "session_id": session,
        "tool_use_id": call, "tool_name": tool,
        "tool_input": {"address": "x", "message": "hello"}
    })
}

/// The token a hook reply carries in `updatedInput`, with the reply's input.
fn issued(reply: &Value) -> Option<(String, Value)> {
    let stdout = reply["stdout"].as_str()?.trim();
    let output: Value = serde_json::from_str(stdout).ok()?;
    assert_eq!(output["hookSpecificOutput"]["hookEventName"], "PreToolUse");
    let input = output["hookSpecificOutput"]["updatedInput"].clone();
    Some((input["bridge_call_token"].as_str()?.to_string(), input))
}

/// A profile-only harness gets a single-use token only at the `PreToolUse` of
/// a Bridge root tool; the original input is preserved; a descendant frontend
/// attests the root caller once with it; a replay is a duplicate and an
/// unissued token joins nothing; another MCP tool gets no token.
#[test]
fn hook_token_attests_a_profile_only_caller_once() {
    let lab = Lab::new("ht1");
    let mut harness = Harnessed::start(GENERIC, &lab.generic_store);
    let started = harness.hook(&lab.socket, GENERIC, hook("SessionStart", "zs-1"));
    assert_eq!(started["status"], 0, "{started}");

    let other = harness.hook(
        &lab.socket,
        GENERIC,
        pre_tool_use("zs-1", "call-0", "mcp__agent-ide__prepare"),
    );
    assert_eq!(other["stdout"], "", "no token for another server: {other}");

    let reply = harness.hook(
        &lab.socket,
        GENERIC,
        pre_tool_use("zs-1", "call-1", "mcp__agent-bridge-root__bridge_me"),
    );
    let (token, input) = issued(&reply).expect("a token reply");
    assert_eq!(token.len(), 64);
    assert_eq!(input["address"], "x");
    assert_eq!(input["message"], "hello");

    assert_eq!(
        harness.mcp(&lab.socket, json!({"bridge_call_token": "0".repeat(64)}))["err"],
        "missing"
    );
    let accepted = harness.mcp(&lab.socket, json!({"bridge_call_token": token}));
    assert_eq!(accepted["ok"]["role"], "root", "{accepted}");
    assert_eq!(accepted["ok"]["native_id"], "zs-1");
    assert_eq!(
        accepted["ok"]["address"],
        lab.generic_address("zs-1").to_canonical_string()
    );
    assert_eq!(accepted["ok"]["may_act_as_address"], true);
    assert_eq!(
        harness.mcp(&lab.socket, json!({"bridge_call_token": token}))["err"],
        "duplicate"
    );
    harness.stop();
}

/// A built-in harness keeps its `_meta` proof by default: no token is issued
/// for its Bridge root tool calls, so its hooks print nothing new.
#[test]
fn built_in_harness_gets_no_token_by_default() {
    let lab = Lab::new("ht2");
    let mut harness = Harnessed::start(Harness::CLAUDE_CODE, &lab.claude_store);
    harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        hook("SessionStart", "cs-1"),
    );
    let reply = harness.hook(
        &lab.socket,
        Harness::CLAUDE_CODE,
        pre_tool_use("cs-1", "call-1", "mcp__agent-bridge-root__bridge_me"),
    );
    assert_eq!(reply["stdout"], "", "{reply}");
    harness.stop();
}

/// Default intermediate paths accept the real shell alias and preserve the
/// qualified harness's single-use caller token.
#[test]
fn default_shell_alias_preserves_hook_caller_attestation() {
    use bridge_adapters::registry::Registry;
    use bridge_adapters::server::{ChannelServer, Custody, private_directory};
    use bridge_core::dispatch::DispatchTiming;

    let mut lab = Lab::new("default-shell");
    lab.channel.take().unwrap().stop();
    let mut config = serde_json::to_value(&lab.config).unwrap();
    config.as_object_mut().unwrap().remove("intermediates");
    lab.config = serde_json::from_value(config).unwrap();
    let uid = private_directory(lab.socket.parent().unwrap()).unwrap();
    lab.registry = Arc::new(Mutex::new(Registry::new(lab.config.clone(), uid).unwrap()));
    lab.channel = Some(
        ChannelServer::start(
            &lab.socket,
            Arc::clone(&lab.registry),
            Arc::clone(&lab.storage) as Arc<dyn Custody>,
            DispatchTiming::default(),
        )
        .unwrap(),
    );

    let mut harness = Harnessed::start(GENERIC, &lab.generic_store);
    let started = harness.hook(&lab.socket, GENERIC, hook("SessionStart", "shell-default"));
    assert_eq!(started["status"], 0, "{started}");
    let reply = harness.hook(
        &lab.socket,
        GENERIC,
        pre_tool_use(
            "shell-default",
            "shell-call",
            "mcp__agent-bridge-root__bridge_me",
        ),
    );
    let (token, _) = issued(&reply).expect("qualified shell hook issues a token");
    let attested = harness.mcp(&lab.socket, json!({"bridge_call_token": token}));
    assert_eq!(attested["ok"]["native_id"], "shell-default");
    assert_eq!(
        harness.mcp(&lab.socket, json!({"bridge_call_token": token}))["err"],
        "duplicate"
    );
    harness.stop();
}

/// Synthetic hook-local values that must never appear in an outgoing frame.
const WIRE_SENTINELS: [&str; 8] = [
    "SYNTHETIC_PROMPT_SENTINEL",
    "/synthetic/CWD_SENTINEL",
    "RAW_TOOL_INPUT_SENTINEL",
    "NESTED_INPUT_SENTINEL",
    "RAW_TOOL_RESPONSE_SENTINEL",
    "TURN_ID_SENTINEL",
    "/synthetic/CHILD_TRANSCRIPT_SENTINEL",
    "AGENT_TYPE_SENTINEL",
];

/// A `PreToolUse` input with every registry and hook-local field populated.
fn rich_hook_input(tool_input: Value) -> Value {
    json!({
        "hook_event_name": "PreToolUse",
        "session_id": "session-synthetic-1",
        "agent_id": "agent-synthetic-1",
        "tool_use_id": "call-synthetic-1",
        "tool_name": "mcp__agent-bridge-root__bridge_me",
        "notification_type": "permission_prompt",
        "transcript_path": "/synthetic/root-transcript.jsonl",
        "source": "startup",
        "agent_transcript_path": "/synthetic/CHILD_TRANSCRIPT_SENTINEL.jsonl",
        "prompt": "SYNTHETIC_PROMPT_SENTINEL",
        "cwd": "/synthetic/CWD_SENTINEL",
        "turn_id": "TURN_ID_SENTINEL",
        "agent_type": "AGENT_TYPE_SENTINEL",
        "tool_input": tool_input,
        "tool_response": {"content": "RAW_TOOL_RESPONSE_SENTINEL"}
    })
}

/// The registry-only payload allowed to leave the hook for `rich_hook_input`.
fn rich_registry_payload() -> Value {
    json!({
        "hook_event_name": "PreToolUse",
        "session_id": "session-synthetic-1",
        "agent_id": "agent-synthetic-1",
        "tool_use_id": "call-synthetic-1",
        "tool_name": "mcp__agent-bridge-root__bridge_me",
        "notification_type": "permission_prompt",
        "transcript_path": "/synthetic/root-transcript.jsonl",
        "source": "startup",
        "agent_transcript_path": true
    })
}

/// Runs the real `bridge-hook` against a private synthetic Unix socket and
/// returns its output and every raw request line the scripted peer received.
fn scripted_hook(
    harness: &str,
    extra_args: &[&str],
    input: &Value,
    replies: Vec<String>,
) -> (std::process::Output, Vec<String>) {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let dir = TempDir::new("wire");
    let channel_dir = dir.0.join("c");
    bridge_adapters::server::private_directory(&channel_dir).unwrap();
    // One-character directory and socket names stay under the Unix socket limit.
    let socket = channel_dir.join("s");
    let listener = UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    listener.set_nonblocking(true).unwrap();

    let server = std::thread::spawn(move || {
        let mut frames = Vec::new();
        for reply in replies {
            let deadline = Instant::now() + Duration::from_secs(10);
            let stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("hook socket accept failed: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut line = String::new();
            BufReader::new(stream).read_line(&mut line).unwrap();
            assert!(!line.trim_end().is_empty(), "hook sent an empty frame");
            frames.push(line.trim_end().to_owned());
            writer.write_all(format!("{reply}\n").as_bytes()).unwrap();
            writer.flush().unwrap();
        }
        frames
    });

    let mut child = Command::new(hook_exe())
        .arg(&socket)
        .arg(harness)
        .args(extra_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input.to_string().as_bytes()).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    let frames = server.join().unwrap();
    (output, frames)
}

/// Fails if any hook-local sentinel appears in a captured request line.
fn assert_no_sentinels(frames: &[String]) {
    for frame in frames {
        for sentinel in WIRE_SENTINELS {
            assert!(
                !frame.contains(sentinel),
                "hook-local sentinel {sentinel} leaked in frame: {frame}"
            );
        }
    }
}

/// Parses one captured frame and checks its outer hook request shape.
fn frame_with_keys(raw: &str, keys: &[&str]) -> Value {
    let frame: Value = serde_json::from_str(raw).unwrap();
    assert_eq!(frame["op"], "hook", "{frame}");
    let mut actual: Vec<&str> = frame
        .as_object()
        .expect("frame is an object")
        .keys()
        .map(String::as_str)
        .collect();
    actual.sort_unstable();
    let mut expected = keys.to_vec();
    expected.sort_unstable();
    assert_eq!(actual, expected, "{frame}");
    frame
}

/// Plain hooks, opted-in pulls, typed busy retries, and unsupported offers
/// send only the registry allowlist and the unchanged outer/pull shape.
#[test]
fn bridge_hook_initial_frames_carry_only_registry_payload() {
    let input = rich_hook_input(json!({
        "address": "synthetic-address",
        "message": "RAW_TOOL_INPUT_SENTINEL",
        "nested": {"note": "NESTED_INPUT_SENTINEL"}
    }));
    let busy =
        r#"{"result":"refused","class":"unavailable","detail":"capacity_exhausted"}"#.to_owned();
    let ok = r#"{"result":"ok"}"#.to_owned();

    for (harness, wire_harness, extra, offered, busy_retry) in [
        ("claude-code", "ClaudeCode", &[][..], false, true),
        ("codex", "Codex", &["--pull-gen", "7"][..], true, true),
        (
            "opencode",
            "OpenCode",
            &["--pull-gen", "7"][..],
            true,
            false,
        ),
    ] {
        let mut expected = rich_registry_payload();
        if harness == "codex" {
            // The synthetic child has no matching rollout. Never use the parent.
            expected["transcript_path"] = Value::Null;
        }
        let replies = if busy_retry {
            vec![busy.clone(), ok.clone()]
        } else {
            vec![ok.clone()]
        };
        let (output, frames) = scripted_hook(harness, extra, &input, replies);
        assert_eq!(
            output.status.code(),
            Some(0),
            "{harness}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.stdout.is_empty(),
            "{harness} printed {:?}",
            output.stdout
        );
        assert!(
            output.stderr.is_empty(),
            "{harness} wrote {:?}",
            output.stderr
        );
        assert_eq!(frames.len(), if busy_retry { 2 } else { 1 });
        assert_no_sentinels(&frames);

        let keys: &[&str] = if offered {
            &["op", "harness", "payload", "pull"]
        } else {
            &["op", "harness", "payload"]
        };
        let first = frame_with_keys(&frames[0], keys);
        assert_eq!(first["harness"], wire_harness);
        assert_eq!(first["payload"], expected, "{first}");
        if offered {
            assert_eq!(first["pull"], json!({"v": 1, "gen": 7}), "{first}");
        } else {
            assert!(first.get("pull").is_none(), "{first}");
        }

        if busy_retry {
            let retry = frame_with_keys(&frames[1], keys);
            assert_eq!(retry["harness"], wire_harness);
            assert_eq!(retry["payload"], expected, "{retry}");
            if offered {
                let spent = retry["pull"]["spent_ms"]
                    .as_u64()
                    .expect("retried pull reports spent_ms");
                assert!(spent > 0, "{retry}");
                let mut pull = retry["pull"].clone();
                pull.as_object_mut().unwrap().remove("spent_ms");
                assert_eq!(pull, first["pull"], "{retry}");
            } else {
                assert_eq!(frames[0], frames[1], "plain retry repeats the frame");
            }
        }
    }
}

/// Known registry fields keep their original JSON values and types, even when
/// malformed or missing, and a null child marker is not turned into `true`.
#[test]
fn bridge_hook_wire_reduction_preserves_known_field_types() {
    let malformed = json!({
        "hook_event_name": 7,
        "session_id": false,
        "agent_id": {"bad": true},
        "tool_use_id": 9,
        "tool_name": {"bad": true},
        "notification_type": ["not", "string"],
        "transcript_path": 3.5,
        "source": true,
        "agent_transcript_path": null,
        "prompt": "SYNTHETIC_PROMPT_SENTINEL",
        "cwd": "/synthetic/CWD_SENTINEL",
        "turn_id": "TURN_ID_SENTINEL",
        "agent_type": "AGENT_TYPE_SENTINEL",
        "tool_input": {"message": "RAW_TOOL_INPUT_SENTINEL"},
        "tool_response": {"content": "RAW_TOOL_RESPONSE_SENTINEL"}
    });
    let expected = json!({
        "hook_event_name": 7,
        "session_id": false,
        "agent_id": {"bad": true},
        "tool_use_id": 9,
        "tool_name": {"bad": true},
        "notification_type": ["not", "string"],
        "transcript_path": 3.5,
        "source": true
    });
    let ok = r#"{"result":"ok"}"#.to_owned();
    let (output, frames) = scripted_hook("claude-code", &[], &malformed, vec![ok.clone()]);
    assert_eq!(output.status.code(), Some(0));
    assert_no_sentinels(&frames);
    let frame = frame_with_keys(&frames[0], &["op", "harness", "payload"]);
    assert_eq!(frame["payload"], expected, "{frame}");
    assert!(
        frame["payload"].get("agent_transcript_path").is_none(),
        "{frame}"
    );

    let required_only = json!({
        "hook_event_name": "PreToolUse",
        "session_id": "session-required-only",
        "prompt": "SYNTHETIC_PROMPT_SENTINEL",
        "tool_input": {"message": "RAW_TOOL_INPUT_SENTINEL"}
    });
    let (output, frames) = scripted_hook("claude-code", &[], &required_only, vec![ok]);
    assert_eq!(output.status.code(), Some(0));
    assert_no_sentinels(&frames);
    let frame = frame_with_keys(&frames[0], &["op", "harness", "payload"]);
    assert_eq!(
        frame["payload"],
        json!({"hook_event_name": "PreToolUse", "session_id": "session-required-only"}),
        "{frame}"
    );
}

/// A token reply preserves the original local `tool_input` in `updatedInput`
/// while the socket frame carries only the reduced registry payload.
#[test]
fn bridge_hook_token_reply_roundtrips_original_local_input() {
    let local_input = json!({
        "address": "synthetic-address",
        "message": "RAW_TOOL_INPUT_SENTINEL",
        "nested": {"keep": true, "items": [1, "two", "NESTED_INPUT_SENTINEL"]}
    });
    let input = rich_hook_input(local_input.clone());
    let token = "a".repeat(64);
    let reply = json!({"result": "call_token", "token": token}).to_string();

    for (harness, extra, offered) in [
        ("claude-code", &[][..], false),
        ("codex", &["--pull-gen", "7"][..], true),
    ] {
        let mut expected = rich_registry_payload();
        if harness == "codex" {
            // The synthetic child has no matching rollout. Never use the parent.
            expected["transcript_path"] = Value::Null;
        }
        let (output, frames) = scripted_hook(harness, extra, &input, vec![reply.clone()]);
        assert_eq!(
            output.status.code(),
            Some(0),
            "{harness}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.stderr.is_empty(),
            "{harness} wrote {:?}",
            output.stderr
        );
        assert_eq!(frames.len(), 1);
        assert_no_sentinels(&frames);
        let keys: &[&str] = if offered {
            &["op", "harness", "payload", "pull"]
        } else {
            &["op", "harness", "payload"]
        };
        let frame = frame_with_keys(&frames[0], keys);
        assert_eq!(frame["payload"], expected, "{frame}");
        if offered {
            assert_eq!(frame["pull"], json!({"v": 1, "gen": 7}), "{frame}");
        } else {
            assert!(frame.get("pull").is_none(), "{frame}");
        }

        let stdout: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(stdout["hookSpecificOutput"]["hookEventName"], "PreToolUse");
        let mut updated = local_input.as_object().unwrap().clone();
        updated.insert("bridge_call_token".into(), Value::String(token.clone()));
        assert_eq!(
            stdout["hookSpecificOutput"]["updatedInput"],
            Value::Object(updated),
            "{stdout}"
        );
    }
}

/// Runs the real `bridge-hook` against a private synthetic Unix listener left
/// open until the hook exits, returning any request frames it attempted.
fn unanswered_hook(
    harness: &str,
    extra_args: &[&str],
    input: &Value,
) -> (std::process::Output, Vec<String>) {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    let dir = TempDir::new("wire");
    let channel_dir = dir.0.join("c");
    bridge_adapters::server::private_directory(&channel_dir).unwrap();
    let socket = channel_dir.join("s");
    let listener = UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut child = Command::new(hook_exe())
        .arg(&socket)
        .arg(harness)
        .args(extra_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input.to_string().as_bytes()).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    let mut frames = Vec::new();
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let mut line = String::new();
                let _ = BufReader::new(stream).read_line(&mut line);
                frames.push(line.trim_end().to_owned());
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("hook socket accept failed: {error}"),
        }
    }
    (output, frames)
}

/// A large opted-in eligible Run `PostToolUse` is accepted locally while its
/// registry frame stays under the old 64 KiB bound with no raw sentinels; an
/// input over 1 MiB is refused before any socket exchange.
#[test]
fn bridge_hook_large_opted_in_run_post_tool_use_is_projected_and_bounded() {
    const AGENT: &str = "ag-20261221-155958-d15d3979e7";
    const TASK_MARKER: &str = "SYNTHETIC_LARGE_RUN_TASK_SENTINEL_81";
    const RESPONSE_MARKER: &str = "SYNTHETIC_RUN_TOOL_RESPONSE_SENTINEL_82";
    let run_payload = |task_bytes: usize| -> Value {
        let task = format!(
            "{TASK_MARKER}{}",
            "x".repeat(task_bytes - TASK_MARKER.len())
        );
        json!({
            "hook_event_name": "PostToolUse",
            "session_id": "session-run-large",
            "tool_use_id": "call-run-large",
            "tool_name": "mcp__agent-run__start",
            "tool_input": {"task": task},
            "tool_response": {
                "content": [{"type": "text", "text": RESPONSE_MARKER}],
                "structuredContent": {"agent_id": AGENT, "sequence": 1},
                "isError": false
            }
        })
    };
    let large = run_payload(80 * 1024);
    assert!(large.to_string().len() > 64 * 1024);
    let (output, frames) = scripted_hook(
        "codex",
        &["--pull-gen", "12"],
        &large,
        vec![r#"{"result":"ok"}"#.into()],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stdout.is_empty(),
        "large input printed {:?}",
        output.stdout
    );
    assert!(
        output.stderr.is_empty(),
        "large input wrote {:?}",
        output.stderr
    );
    assert_eq!(frames.len(), 1);
    assert!(
        frames[0].len() < 64 * 1024,
        "registry frame must stay under old bound: {} bytes",
        frames[0].len()
    );
    let frame = frame_with_keys(&frames[0], &["op", "harness", "payload", "pull"]);
    assert_eq!(frame["harness"], "Codex");
    assert_eq!(frame["pull"], json!({"v": 1, "gen": 12}));
    assert_eq!(
        frame["payload"],
        json!({
            "hook_event_name": "PostToolUse",
            "session_id": "session-run-large",
            "tool_use_id": "call-run-large",
            "tool_name": "mcp__agent-run__start"
        }),
        "{frame}"
    );
    for sentinel in [TASK_MARKER, RESPONSE_MARKER, AGENT] {
        assert!(
            !frames[0].contains(sentinel),
            "local sentinel {sentinel} leaked in frame: {}",
            frames[0]
        );
    }

    let over = run_payload(1024 * 1024 + 4096);
    assert!(over.to_string().len() > 1024 * 1024);
    let (output, frames) = unanswered_hook("codex", &["--pull-gen", "12"], &over);
    assert_eq!(output.status.code(), Some(0));
    assert!(
        frames.is_empty(),
        "over 1 MiB must be refused before exchange: {frames:?}"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stdout.contains("systemMessage"), "{stdout:?}");
    assert!(stderr.contains("bridge-hook:"), "{stderr:?}");
}

/// A large Codex command result passes an opted-in hook with only its registry
/// selectors on the wire.
#[test]
fn bridge_hook_large_opted_in_codex_tool_result_is_admitted() {
    const MARKER: &str = "SYNTHETIC_EXEC_RESULT_SENTINEL_83";
    for bytes in [73 * 1024, 163 * 1024, 2 * 1024 * 1024] {
        let payload = json!({
            "hook_event_name": "PostToolUse",
            "session_id": "session-exec-large",
            "tool_use_id": "call-exec-large",
            "tool_name": "exec",
            "tool_input": {"command": MARKER},
            "tool_response": format!("{MARKER}{}", "x\n".repeat(bytes / 2))
        });
        let (output, frames) = scripted_hook(
            "codex",
            &["--pull-gen", "12"],
            &payload,
            vec![r#"{"result":"ok"}"#.into()],
        );
        assert_eq!(output.status.code(), Some(0));
        assert!(output.stdout.is_empty(), "{:?}", output.stdout);
        assert!(output.stderr.is_empty(), "{:?}", output.stderr);
        assert_eq!(frames.len(), 1);
        let frame = frame_with_keys(&frames[0], &["op", "harness", "payload", "pull"]);
        assert_eq!(frame["pull"], json!({"v": 1, "gen": 12}));
        assert_eq!(
            frame["payload"],
            json!({
                "hook_event_name": "PostToolUse",
                "session_id": "session-exec-large",
                "tool_use_id": "call-exec-large",
                "tool_name": "exec"
            })
        );
    }
}

/// A large Codex tool call is admitted with and without Pull, keeping its input
/// local; a token reply to it is refused without printing the token or input.
#[test]
fn bridge_hook_large_codex_tool_input_is_admitted() {
    const MARKER: &str = "SYNTHETIC_TOOL_INPUT_SENTINEL_84";
    let token = "f".repeat(64);
    let offers: [&[&str]; 2] = [&[], &["--pull-gen", "12"]];
    for (args, bytes) in offers
        .into_iter()
        .flat_map(|args| [95, 209, 2048].map(|kib| (args, kib * 1024)))
    {
        let payload = json!({
            "hook_event_name": "PreToolUse",
            "session_id": "session-input-large",
            "tool_use_id": "call-input-large",
            "tool_name": "mcp__agent-memory__memory_note_update_batch",
            "tool_input": {"body": format!("{MARKER}{}", "x\n".repeat(bytes / 2))}
        });
        let (output, frames) =
            scripted_hook("codex", args, &payload, vec![r#"{"result":"ok"}"#.into()]);
        assert_eq!(output.status.code(), Some(0));
        assert!(output.stdout.is_empty(), "{:?}", output.stdout);
        assert!(output.stderr.is_empty(), "{:?}", output.stderr);
        assert_eq!(frames.len(), 1);
        let frame: Value = serde_json::from_str(&frames[0]).unwrap();
        assert_eq!(
            frame["payload"],
            json!({
                "hook_event_name": "PreToolUse",
                "session_id": "session-input-large",
                "tool_use_id": "call-input-large",
                "tool_name": "mcp__agent-memory__memory_note_update_batch"
            })
        );
        assert!(!frames[0].contains(MARKER));

        let (output, frames) = scripted_hook(
            "codex",
            args,
            &payload,
            vec![json!({"result": "call_token", "token": token}).to_string()],
        );
        assert_eq!(output.status.code(), Some(0));
        assert_eq!(frames.len(), 1);
        let printed = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(printed.contains("unexpected Bridge channel response"));
        for hidden in [token.as_str(), MARKER, "updatedInput"] {
            assert!(!printed.contains(hidden), "{hidden} printed");
        }
    }
}

/// Ordinary non-opted hooks keep the 64 KiB input bound: an input of exactly
/// 64 KiB is admitted with a reduced frame, and 64 KiB + 1 byte is refused
/// before any socket exchange.
#[test]
fn bridge_hook_preserves_plain_64_kib_input_bound() {
    const PADDING_MARKER: &str = "SYNTHETIC_PLAIN_PADDING_SENTINEL_91";
    const PROMPT_MARKER: &str = "SYNTHETIC_PLAIN_PROMPT_SENTINEL_92";
    let plain_payload = |total: usize| -> Value {
        let mut value = json!({
            "hook_event_name": "SessionStart",
            "session_id": "session-size-boundary",
            "cwd": "/synthetic/size-boundary",
            "source": "startup",
            "prompt": PROMPT_MARKER,
            "padding": ""
        });
        let base = value.to_string().len();
        let pad = total - base;
        assert!(pad > PADDING_MARKER.len());
        let padding = format!("{PADDING_MARKER}{}", "z".repeat(pad - PADDING_MARKER.len()));
        value["padding"] = Value::String(padding);
        assert_eq!(value.to_string().len(), total);
        value
    };
    let accepted = plain_payload(64 * 1024);
    let (output, frames) = scripted_hook(
        "claude-code",
        &[],
        &accepted,
        vec![r#"{"result":"ok"}"#.into()],
    );
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty(), "{:?}", output.stdout);
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    assert_eq!(frames.len(), 1);
    assert!(frames[0].len() < 64 * 1024);
    let frame = frame_with_keys(&frames[0], &["op", "harness", "payload"]);
    assert_eq!(frame["harness"], "ClaudeCode");
    assert_eq!(
        frame["payload"],
        json!({
            "hook_event_name": "SessionStart",
            "session_id": "session-size-boundary",
            "source": "startup"
        }),
        "{frame}"
    );
    for sentinel in [PADDING_MARKER, PROMPT_MARKER] {
        assert!(
            !frames[0].contains(sentinel),
            "plain sentinel {sentinel} leaked in frame: {}",
            frames[0]
        );
    }

    let refused = plain_payload(64 * 1024 + 1);
    let (output, frames) = unanswered_hook("claude-code", &[], &refused);
    assert_eq!(output.status.code(), Some(0));
    assert!(
        frames.is_empty(),
        "plain input over 64 KiB must be refused before exchange: {frames:?}"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stdout.contains("systemMessage"), "{stdout:?}");
    assert!(stderr.contains("bridge-hook:"), "{stderr:?}");
}

/// Large local results are discarded and the child gets only its own rollout.
#[test]
fn codex_large_result_and_child_path() {
    let mut value = json!({"hook_event_name":"PostToolUse","session_id":"root","agent_id":"child",
        "transcript_path":"/sessions/rollout-root.jsonl","tool_response":"x".repeat(350_156)});
    for path in [Value::Null, json!("/sessions/rollout-child.jsonl")] {
        value["agent_transcript_path"] = path.clone();
        let (output, frames) =
            scripted_hook("codex", &[], &value, vec![r#"{"result":"ok"}"#.into()]);
        assert!(output.status.success() && output.stdout.is_empty() && output.stderr.is_empty());
        assert_eq!(frames.len(), 1);
        assert!(frames[0].len() < 1024);
        let frame: Value = serde_json::from_str(&frames[0]).unwrap();
        assert_eq!(frame["payload"]["transcript_path"], path);
        assert!(frame["payload"].get("tool_response").is_none());
    }
    value["session_id"] = "s".repeat(65536).into();
    let (output, frames) = unanswered_hook("codex", &[], &value);
    assert!(frames.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("metadata exceeds"));
}
