//! Hook-local `run_bind_v1` projection: the selectors of one Agent Run
//! admission receipt, read from this hook's own `PostToolUse` payload and
//! handed only to the one trusted producer that reserved them.
//!
//! The receipt never reaches the daemon: the offer carries only registry
//! fields, the plan carries no receipt value, and `pull_complete` carries only
//! the producer's ordinary reply. Raw MCP text, the whole `tool_response` and
//! any human-readable line stay in the hook and are never logged.

use bridge_core::Harness;
use bridge_protocol::pull::PullRequestV1;
use bridge_protocol::{NativeAddress, decode_strict_object};
use serde_json::{Map, Value, json};

use crate::client::{MAX_HOOK_INPUT_BYTES, MAX_RUN_HOOK_INPUT_BYTES};

/// The field that reserves a normalized Run receipt as `native.tool_response`.
pub(super) const RUN_BIND_FIELD: &str = "tool_response.run_bind_v1";

/// Most jobs of one batch receipt, Run's own batch bound.
const MAX_BATCH_JOBS: usize = 20;

/// Largest encoded normalized receipt, in bytes; a larger one is omitted.
const MAX_RECEIPT_BYTES: usize = 2048;

/// Largest text content block parsed as a JSON receipt mirror, in bytes; a
/// longer block is never parsed.
const MAX_RECEIPT_TEXT_BYTES: usize = 4096;

/// Which Run tool produced the receipt.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Call {
    /// `start`: one execution, or a blocked-start receipt.
    Start,
    /// `resume`: one execution.
    Resume,
    /// `start_batch`: one entry per job, in batch order.
    Batch,
}

impl Call {
    /// Selects the receipt shape for one exact native tool name.
    fn for_tool(tool: &str) -> Option<Self> {
        match tool {
            "mcp__agent-run__start" | "mcp__agent_run__start" => Some(Self::Start),
            "mcp__agent-run__resume" | "mcp__agent_run__resume" => Some(Self::Resume),
            "mcp__agent-run__start_batch" | "mcp__agent_run__start_batch" => Some(Self::Batch),
            _ => None,
        }
    }
}

/// One normalized receipt read from one machine location.
#[derive(PartialEq, Eq)]
enum Receipt {
    /// An admitted execution: agent id and positive sequence.
    Single(String, u32),
    /// A blocked start: no agent was admitted; the restart to wait for.
    Restart(u64),
    /// Batch entries in their original order; `None` marks an entry whose
    /// selectors are not exact.
    Batch(Vec<Option<(String, u32)>>),
}

/// A receipt refused whole: nothing of it is projected.
struct Refused;

/// Matches the native fields of a primary Run receipt event. Harness and
/// daemon-attested actor checks belong to the caller.
pub(in crate::client) fn is_receipt_event(payload: &Value) -> bool {
    payload["hook_event_name"] == "PostToolUse"
        && payload["tool_name"]
            .as_str()
            .and_then(Call::for_tool)
            .is_some()
        && payload["tool_use_id"]
            .as_str()
            .is_some_and(|id| !id.trim().is_empty())
        && ["agent_id", "agent_transcript_path"]
            .iter()
            .all(|key| payload[*key].is_null())
}

/// Decodes a bounded native JSON object with recursive duplicate rejection.
/// Converts line breaks to spaces for the strict single-frame decoder,
/// preserving token boundaries and rejecting raw line breaks in strings.
pub(in crate::client) fn strict_hook_object(input: &[u8], limit: usize) -> Option<Value> {
    if input.len() > limit {
        return None;
    }
    if !input.contains(&b'\n') && !input.contains(&b'\r') {
        return decode_strict_object(input, limit).ok();
    }
    // Validate the original because changing line breaks would otherwise
    // turn forbidden raw line breaks inside a JSON string into valid spaces.
    serde_json::from_slice::<Value>(input).ok()?;
    let compact: Vec<_> = input
        .iter()
        .map(|&byte| {
            if matches!(byte, b'\n' | b'\r') {
                b' '
            } else {
                byte
            }
        })
        .collect();
    decode_strict_object(&compact, limit).ok()
}

/// Suppresses admission evidence when the opt-in Run event contains duplicate
/// keys. The caller has already parsed valid JSON, possibly with line breaks.
pub(in crate::client) fn discard_ambiguous_receipt(input: &[u8], payload: &mut Value) {
    if payload["hook_event_name"] != "PostToolUse"
        || payload["tool_name"]
            .as_str()
            .and_then(Call::for_tool)
            .is_none()
    {
        return;
    }
    if strict_hook_object(input, MAX_HOOK_INPUT_BYTES).is_none()
        && let Some(object) = payload.as_object_mut()
    {
        object.remove("tool_response");
    }
}

/// The `run_bind_v1` portion of a planned producer whose sorted tool fields
/// were `[matched, RUN_BIND_FIELD]`. Returns the matched tool and the
/// normalized receipt to project as `native.tool_response` (`None` when there
/// is no exact positive receipt).
///
/// The plan's fields must be exactly `matched` (`tool_match:` and one of the
/// six Run tool names), [`RUN_BIND_FIELD`], `session_id`, `hook_event_name`,
/// `tool_name`, `tool_use_id` and optionally `turn_id`, each once. The event
/// must be a root `PostToolUse` of Claude Code or Codex: request and payload
/// event `PostToolUse`, request actor of this harness with role `root` and
/// the payload's nonblank `session_id` as its address session, no child
/// marker (non-null `agent_id` or `agent_transcript_path`), a nonblank
/// string `tool_use_id`, a string `turn_id` when one is present, and a payload
/// `tool_name` equal to the matched tool.
///
/// # Errors
///
/// A static, value-free reason when the fields or the event do not match; the
/// caller refuses the whole plan.
pub(super) fn projection<'plan>(
    matched: &'plan str,
    fields: &[String],
    harness: Harness,
    request: &PullRequestV1,
    payload: &Value,
) -> Result<(&'plan str, Option<Value>), &'static str> {
    let tool = matched
        .strip_prefix("tool_match:")
        .ok_or("plan tool fields are not an exact supported set")?;
    let call = Call::for_tool(tool).ok_or("plan tool fields are not an exact supported set")?;
    let mut ordinary: Vec<&str> = fields
        .iter()
        .map(String::as_str)
        .filter(|field| *field != matched && *field != RUN_BIND_FIELD)
        .collect();
    ordinary.sort_unstable();
    let exact = matches!(
        ordinary[..],
        ["hook_event_name", "session_id", "tool_name", "tool_use_id"]
            | [
                "hook_event_name",
                "session_id",
                "tool_name",
                "tool_use_id",
                "turn_id"
            ]
    );
    if !exact || fields.len() != ordinary.len() + 2 {
        return Err("plan run bind fields are not the exact set");
    }
    let text = |field: &str| payload.get(field).and_then(Value::as_str);
    let nonblank = |field: &str| text(field).filter(|value| !value.trim().is_empty());
    let session = NativeAddress::parse(&request.actor.address)
        .ok()
        .filter(|address| address.harness.as_str() == harness.as_str())
        .map(|address| address.session);
    if !matches!(harness, Harness::CLAUDE_CODE | Harness::CODEX)
        || request.event.name != "PostToolUse"
        || !is_receipt_event(payload)
        || request.actor.role != "root"
        || request.actor.harness != harness.as_str()
        || nonblank("session_id").is_none_or(|id| session.as_deref() != Some(id))
        || payload
            .get("turn_id")
            .is_some_and(|turn| !turn.is_null() && !turn.is_string())
        || text("tool_name") != Some(tool)
    {
        return Err("plan run bind does not match the hook event");
    }
    Ok((
        tool,
        payload
            .get("tool_response")
            .and_then(|value| receipt(call, value)),
    ))
}

/// A JSON-encoded result or a parsed MCP response. Codex encodes the whole MCP
/// result; Claude Code passes only its structured content, as one JSON string.
/// All recognized mirrors must agree. Text blocks can supply a batch or restart marker;
/// single admissions require structured content.
fn receipt(call: Call, response: &Value) -> Option<Value> {
    let decoded;
    let response = if let Some(text) = response.as_str() {
        decoded = decode_strict_object(text.as_bytes(), MAX_RUN_HOOK_INPUT_BYTES).ok()?;
        &decoded
    } else {
        response
    };
    let (structured, blocks) = locations(response)?;
    let mut found = structured
        .map(|value| machine_receipt(call, value, false))
        .transpose()
        .ok()?
        .flatten();
    let structured_present = found.is_some();
    for block in blocks {
        let Some(text) = block.get("text").and_then(Value::as_str).filter(|text| {
            block.get("type").and_then(Value::as_str) == Some("text")
                && text.trim_start().starts_with('{')
        }) else {
            continue;
        };
        let value = decode_strict_object(text.as_bytes(), MAX_RECEIPT_TEXT_BYTES).ok()?;
        let Some(mirror) = machine_receipt(call, &value, true).ok()? else {
            continue;
        };
        if found.as_ref().is_some_and(|known| *known != mirror) {
            return None;
        }
        found = Some(mirror);
    }
    let found = found?;
    if !structured_present && matches!(found, Receipt::Single(..)) {
        return None;
    }
    let value = found.to_value();
    (serde_json::to_vec(&value).ok()?.len() <= MAX_RECEIPT_BYTES).then_some(value)
}

/// Returns the structured content and blocks of a direct response or MCP
/// success envelope. Error envelopes and unknown envelope fields are refused.
fn locations(response: &Value) -> Option<(Option<&Value>, &[Value])> {
    const ENVELOPE: [&str; 4] = ["content", "structuredContent", "isError", "is_error"];
    match response {
        Value::Array(blocks) => Some((None, blocks)),
        Value::Object(object) if ENVELOPE.iter().any(|key| object.contains_key(*key)) => {
            if object
                .keys()
                .any(|key| key != "_meta" && !ENVELOPE.contains(&key.as_str()))
                || ["isError", "is_error"].iter().any(|key| {
                    object
                        .get(*key)
                        .is_some_and(|flag| flag != &Value::Bool(false))
                })
            {
                return None;
            }
            let blocks = match object.get("content") {
                None => &[][..],
                Some(Value::Array(blocks)) => blocks,
                Some(_) => return None,
            };
            Some((object.get("structuredContent"), blocks))
        }
        Value::Object(_) => Some((Some(response), &[][..])),
        _ => None,
    }
}

/// Matches one machine location to the tool's allowlisted receipt shape.
/// Unrelated text objects can be ignored. A supplied structured value or a
/// text object with receipt or error fields must match the expected shape.
fn machine_receipt(call: Call, value: &Value, text: bool) -> Result<Option<Receipt>, Refused> {
    let object = value.as_object().ok_or(Refused)?;
    if blocked_start(object) {
        return restart(call, object).map(Some);
    }
    if matches!(call, Call::Start | Call::Resume)
        && object.len() == 2
        && let Some((id, sequence)) = selectors(object)
    {
        return Ok(Some(Receipt::Single(id, sequence)));
    }
    if call == Call::Batch {
        if text
            && object.len() == 1
            && let Some(jobs) = object.get("jobs")
        {
            return batch(jobs, false).map(Some);
        }
        if !text
            && object
                .keys()
                .all(|key| matches!(key.as_str(), "receipt" | "replayed" | "warnings"))
            && let Some(receipt) = object.get("receipt").and_then(Value::as_object)
            && receipt.keys().all(|key| {
                matches!(
                    key.as_str(),
                    "version" | "store_id" | "request_id" | "jobs" | "preconditions"
                )
            })
            && let Some(jobs) = receipt.get("jobs")
        {
            return batch(jobs, true).map(Some);
        }
    }
    let machine_fields = [
        "agent_id", "sequence", "receipt", "jobs", "accepted", "code", "error", "isError",
        "is_error",
    ];
    if text && !machine_fields.iter().any(|key| object.contains_key(*key)) {
        Ok(None)
    } else {
        Err(Refused)
    }
}

/// Whether `object` claims to be a blocked-start receipt.
fn blocked_start(object: &Map<String, Value>) -> bool {
    object.contains_key("agent_run_restart_id")
        || object.get("accepted") == Some(&Value::Bool(false))
}

/// The exact blocked-start receipt of a `start` call: `accepted` false, a
/// positive `agent_run_restart_id` within `i64`, an optional string
/// `message`, nothing else.
fn restart(call: Call, object: &Map<String, Value>) -> Result<Receipt, Refused> {
    let known = object.iter().all(|(key, value)| match key.as_str() {
        "accepted" => value == &Value::Bool(false),
        "agent_run_restart_id" => true,
        "message" => value.is_string(),
        _ => false,
    });
    let id = object
        .get("agent_run_restart_id")
        .and_then(Value::as_u64)
        .filter(|id| (1..=i64::MAX.unsigned_abs()).contains(id));
    match id {
        Some(id) if call == Call::Start && known && object.contains_key("accepted") => {
            Ok(Receipt::Restart(id))
        }
        _ => Err(Refused),
    }
}

/// Preserves batch order, rejecting invalid structured indexes. An unusable
/// selector pair is reduced to an empty slot for Run's per-job handling.
fn batch(jobs: &Value, indexed: bool) -> Result<Receipt, Refused> {
    let jobs = jobs.as_array().ok_or(Refused)?;
    if jobs.is_empty() || jobs.len() > MAX_BATCH_JOBS {
        return Err(Refused);
    }
    let entries = jobs
        .iter()
        .enumerate()
        .map(|(index, job)| {
            if indexed && job.get("index").and_then(Value::as_u64) != u64::try_from(index).ok() {
                return Err(Refused);
            }
            Ok(job
                .as_object()
                .filter(|job| {
                    if indexed {
                        job.keys().all(|key| {
                            matches!(
                                key.as_str(),
                                "index" | "agent_id" | "sequence" | "execution_ref" | "pin_id"
                            )
                        })
                    } else {
                        job.len() == 2
                    }
                })
                .and_then(selectors))
        })
        .collect::<Result<_, _>>()?;
    Ok(Receipt::Batch(entries))
}

/// The exact `agent_id` and positive `u32` `sequence` of `object`.
fn selectors(object: &Map<String, Value>) -> Option<(String, u32)> {
    let id = object
        .get("agent_id")
        .and_then(Value::as_str)
        .filter(|id| agent_id(id))?;
    let sequence = object
        .get("sequence")
        .and_then(Value::as_u64)
        .and_then(|sequence| u32::try_from(sequence).ok())
        .filter(|sequence| *sequence > 0)?;
    Some((id.to_owned(), sequence))
}

/// Run's 29-byte agent id grammar: `ag-YYYYMMDD-HHMMSS-` and ten lowercase
/// hex digits, with a real calendar date and time (no leap second).
fn agent_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    bytes.len() == 29
        && id.starts_with("ag-")
        && bytes[18] == b'-'
        && bytes[19..]
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
        && stamp(&bytes[3..18])
}

/// Whether the 15 bytes are a valid `YYYYMMDD-HHMMSS` date and time.
fn stamp(bytes: &[u8]) -> bool {
    let number = |range: std::ops::Range<usize>| {
        bytes[range].iter().try_fold(0_u32, |number, byte| {
            byte.is_ascii_digit()
                .then(|| number * 10 + u32::from(byte - b'0'))
        })
    };
    let parts = (
        number(0..4),
        number(4..6),
        number(6..8),
        number(9..11),
        number(11..13),
        number(13..15),
    );
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = parts else {
        return false;
    };
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    bytes[8] == b'-' && (1..=days).contains(&day) && hour < 24 && minute < 60 && second < 60
}

impl Receipt {
    /// The normalized `native.tool_response`: `{agent_id, sequence}`, the
    /// blocked-start marker, or `{"jobs": [...]}` with
    /// `{"invalid_agent_id": true}` at each marked position.
    fn to_value(&self) -> Value {
        let pair = |id: &str, sequence: u32| json!({"agent_id": id, "sequence": sequence});
        match self {
            Self::Single(id, sequence) => pair(id, *sequence),
            Self::Restart(id) => json!({"accepted": false, "agent_run_restart_id": id}),
            Self::Batch(entries) => {
                let jobs: Vec<Value> = entries
                    .iter()
                    .map(|entry| match entry {
                        Some((id, sequence)) => pair(id, *sequence),
                        None => json!({"invalid_agent_id": true}),
                    })
                    .collect();
                json!({ "jobs": jobs })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! Synthetic receipts shaped like Agent Run's MCP results; no live Run.
    use super::{receipt as project_receipt, *};

    /// Projects a response for an exact tool name.
    fn receipt(tool: &str, response: Option<&Value>) -> Option<Value> {
        project_receipt(Call::for_tool(tool)?, response?)
    }

    /// One admitted agent in the synthetic receipts.
    const ID: &str = "ag-20261221-155958-d15d3979e7";
    /// A distinct admitted agent in the synthetic receipts.
    const ID2: &str = "ag-20240229-235959-0123456789";
    /// The dashed start tool.
    const START: &str = "mcp__agent-run__start";
    /// The underscored resume tool.
    const RESUME: &str = "mcp__agent_run__resume";
    /// The dashed batch tool.
    const BATCH: &str = "mcp__agent-run__start_batch";

    /// One text content block.
    fn text(text: &str) -> Value {
        json!({"type": "text", "text": text})
    }

    /// A successful MCP result with `content` and optional structured content.
    fn result(content: Vec<Value>, structured: Option<Value>) -> Value {
        let mut result = json!({"content": content, "isError": false});
        if let Some(structured) = structured {
            result["structuredContent"] = structured;
        }
        result
    }

    /// The batch receipt pair Run's MCP emits for `jobs`: human text plus the
    /// compact JSON block, and the structured receipt with each job's index.
    fn batch_result(jobs: &[(&str, u64)]) -> Value {
        let compact: Vec<Value> = jobs
            .iter()
            .map(|(id, sequence)| json!({"agent_id": id, "sequence": sequence}))
            .collect();
        let receipt: Vec<Value> = jobs
            .iter()
            .enumerate()
            .map(|(index, (id, sequence))| {
                json!({"index": index, "agent_id": id, "sequence": sequence,
                       "execution_ref": "private-ref"})
            })
            .collect();
        result(
            vec![
                text("agent-run start_batch accepted\n- agent_id=ag-... private"),
                text(&json!({ "jobs": compact }).to_string()),
            ],
            Some(
                json!({"receipt": {"version": 1, "store_id": "private-store",
                "request_id": "private-request", "jobs": receipt}, "replayed": false}),
            ),
        )
    }

    /// The blocked-start result Run's MCP emits, mirrored in text and
    /// structured content.
    fn restart_result(id: u64) -> Value {
        let value = json!({"accepted": false, "agent_run_restart_id": id,
                           "message": "Agent Run is restarting."});
        result(vec![text(&value.to_string())], Some(value))
    }

    /// Start and resume read `{agent_id, sequence}` from structured content,
    /// in an MCP result or as the whole response object; human text is never
    /// read, and only the selectors are kept.
    #[test]
    fn single_receipts_come_only_from_structured_content() {
        let single = json!({"agent_id": ID, "sequence": 3});
        let human = text(&format!("ACCEPTED start {ID2} sequence 9"));
        for tool in [
            START,
            RESUME,
            "mcp__agent_run__start",
            "mcp__agent-run__resume",
        ] {
            let envelope = result(vec![human.clone()], Some(single.clone()));
            assert_eq!(
                receipt(tool, Some(&envelope)),
                Some(single.clone()),
                "{tool}"
            );
            assert_eq!(receipt(tool, Some(&single)), Some(single.clone()), "{tool}");
        }
        // Text alone, even an exact compact JSON block, is not a single receipt.
        for content in [
            vec![human.clone()],
            vec![text(&single.to_string())],
            vec![text(&format!("OUTCOME_UNKNOWN start\nTarget agent: {ID}"))],
        ] {
            assert_eq!(receipt(START, Some(&Value::Array(content.clone()))), None);
            assert_eq!(receipt(START, Some(&result(content, None))), None);
        }
        // The structured receipt wins over unrelated human text either way.
        let mirrored = result(vec![text(&single.to_string())], Some(single.clone()));
        assert_eq!(receipt(START, Some(&mirrored)), Some(single));
    }

    /// Codex can forward a complete JSON-encoded MCP result.
    #[test]
    fn codex_json_envelopes_keep_machine_receipts() {
        let single = json!({"agent_id": ID, "sequence": 3});
        let envelope = result(vec![text("presentation")], Some(single.clone()));
        assert_eq!(
            receipt(START, Some(&json!(envelope.to_string()))),
            Some(single)
        );
        let batch = batch_result(&[(ID, 3)]);
        assert_eq!(
            receipt(BATCH, Some(&json!(batch.to_string()))),
            Some(json!({"jobs": [{"agent_id": ID, "sequence": 3}]}))
        );
        assert_eq!(
            receipt(START, Some(&json!(restart_result(7).to_string()))),
            Some(json!({"accepted": false, "agent_run_restart_id": 7}))
        );
        let duplicate = json!(
            r#"{"isError":true,"isError":false,"structuredContent":{"accepted":false,"agent_run_restart_id":7}}"#
        );
        assert_eq!(receipt(START, Some(&duplicate)), None);
    }

    /// Competing machine values and error receipts cannot be bypassed by a
    /// valid selector elsewhere in the result.
    #[test]
    fn conflicting_machine_mirrors_fail_closed() {
        let single = json!({"agent_id": ID, "sequence": 3});
        let different = text(&json!({"agent_id": ID2, "sequence": 3}).to_string());
        assert_eq!(
            receipt(START, Some(&result(vec![different], Some(single)))),
            None
        );

        let batch = batch_result(&[(ID, 3)]);
        let mirror = batch["content"][1].clone();
        for structured in [json!({"code": "BatchOutcomeUnknown"}), json!({"jobs": []})] {
            assert_eq!(
                receipt(BATCH, Some(&result(vec![mirror.clone()], Some(structured)))),
                None
            );
        }
        let duplicate =
            text(r#"{"accepted":false,"agent_run_restart_id":1,"agent_run_restart_id":2}"#);
        assert_eq!(receipt(START, Some(&Value::Array(vec![duplicate]))), None);
    }

    /// Rechecking native JSON drops ambiguous receipts without altering
    /// valid multiline input or the registry fields.
    #[test]
    fn duplicate_native_keys_suppress_run_receipts() {
        let input = br#"{
            "hook_event_name":"PostToolUse", "tool_name":"mcp__agent-run__start",
            "session_id":"root", "tool_response":{"agent_id":"ag-20261221-155958-d15d3979e7",
            "sequence":1}
        }"#;
        let mut valid: Value = serde_json::from_slice(input).unwrap();
        discard_ambiguous_receipt(input, &mut valid);
        assert!(receipt(START, valid.get("tool_response")).is_some());
        let original = std::str::from_utf8(input).unwrap();
        for duplicate in [
            original.replace(
                r#""session_id":"root""#,
                r#""session_id":"other","session_id":"root""#,
            ),
            original.replace(r#""sequence":1"#, r#""sequence":2,"sequence":1"#),
            original.replace(
                r#""tool_response":{"#,
                r#""tool_response":null,"tool_response":{"#,
            ),
        ] {
            let mut payload: Value = serde_json::from_str(&duplicate).unwrap();
            assert_eq!(payload, valid);
            discard_ambiguous_receipt(duplicate.as_bytes(), &mut payload);
            assert_eq!(payload["session_id"], "root");
            assert!(payload.get("tool_response").is_none());
        }
    }

    /// Claude Code 2.1.354 passes the structured content of an MCP result as
    /// one JSON string; the shapes below were recorded from its real hook.
    #[test]
    fn claude_json_strings_keep_machine_receipts() {
        let string = |value: Value| json!(value.to_string());
        let single = json!({"agent_id": ID, "sequence": 3});
        for tool in [START, RESUME] {
            let response = string(single.clone());
            assert_eq!(receipt(tool, Some(&response)), Some(single.clone()));
        }
        let batch = json!({
            "receipt": {"version": 1, "store_id": "private-store", "request_id": "private-request",
                "jobs": [{"index": 0, "agent_id": ID, "sequence": 3, "execution_ref": "private-ref"}]},
            "replayed": false, "warnings": {ID: ["private warning"]}
        });
        assert_eq!(
            receipt(BATCH, Some(&string(batch))),
            Some(json!({"jobs": [single]}))
        );
        let restart = json!({"accepted": false, "agent_run_restart_id": 7, "message": "m"});
        assert_eq!(
            receipt(START, Some(&string(restart))),
            Some(json!({"accepted": false, "agent_run_restart_id": 7}))
        );
        for refused in [
            json!({"agent_id": ID, "sequence": 3, "run_id": "r"}),
            json!({"agent_id": ID, "sequence": 3, "isError": true}),
            json!({"code": "SequenceMismatch", "latest_sequence": 2}),
        ] {
            assert_eq!(receipt(START, Some(&string(refused))), None);
        }
        for text in [
            format!("started {ID} sequence 3"),
            format!(r#"{{"agent_id":"{ID}","sequence":3,"sequence":4}}"#),
        ] {
            assert_eq!(receipt(START, Some(&json!(text))), None);
        }
    }

    /// A large Codex envelope contributes only its normalized selectors.
    #[test]
    fn large_codex_envelope_projects_only_compact_receipt() {
        let structured = json!({"agent_id": ID, "sequence": 3});
        let envelope = result(
            vec![text(&"x".repeat(MAX_HOOK_INPUT_BYTES))],
            Some(structured.clone()),
        );
        let encoded = Value::String(envelope.to_string());
        assert_eq!(receipt(START, Some(&encoded)), Some(structured));
    }

    /// Failed, unknown or malformed results give no receipt: an error flag,
    /// failure codes, extra or invalid selectors, non-objects and absent
    /// responses.
    #[test]
    fn failed_or_inexact_results_give_no_receipt() {
        let single = json!({"agent_id": ID, "sequence": 3});
        let failed = |flag: (&str, Value)| {
            let mut value = result(vec![text("failed")], Some(single.clone()));
            value[flag.0] = flag.1;
            value
        };
        let refused = [
            failed(("isError", json!(true))),
            failed(("isError", json!("false"))),
            failed(("isError", Value::Null)),
            failed(("is_error", json!(true))),
            result(
                vec![],
                Some(json!({"code": "SequenceMismatch", "latest_sequence": 2})),
            ),
            result(vec![], Some(json!({"code": "BatchOutcomeUnknown"}))),
            result(
                vec![],
                Some(json!({"agent_id": ID, "sequence": 3, "run_id": "r"})),
            ),
            result(vec![], Some(json!({"agent_id": ID}))),
            result(vec![], Some(json!({"sequence": 3}))),
            json!({"content": "not blocks", "structuredContent": single}),
            Value::Null,
            json!(7),
        ];
        for response in &refused {
            assert_eq!(receipt(START, Some(response)), None, "{response}");
        }
        assert_eq!(receipt(START, None), None);
        assert_eq!(receipt("mcp__agent-run__cancel", Some(&single)), None);
        for sequence in [
            json!(0),
            json!(-1),
            json!(4_294_967_296_u64),
            json!("3"),
            json!(1.5),
        ] {
            let value = json!({"agent_id": ID, "sequence": sequence});
            assert_eq!(receipt(RESUME, Some(&value)), None, "{sequence}");
        }
    }

    /// Run's id grammar: 29 bytes, `ag-`, a real date and time, ten
    /// lowercase hex digits.
    #[test]
    fn agent_ids_follow_runs_grammar() {
        for valid in [ID, ID2, "ag-20000229-000000-abcdef0123"] {
            assert!(agent_id(valid), "{valid}");
        }
        for invalid in [
            "ag-20261221-155958-D15D3979E7",
            "ag-20261221-155958-d15d3979e",
            "ag-20261221-155958-d15d3979e77",
            "ag_20261221-155958-d15d3979e7",
            "ag-20261321-155958-d15d3979e7",
            "ag-20261200-155958-d15d3979e7",
            "ag-20250229-155958-d15d3979e7",
            "ag-19000229-155958-d15d3979e7",
            "ag-20261221-245958-d15d3979e7",
            "ag-20261221-156058-d15d3979e7",
            "ag-20261221-155960-d15d3979e7",
            "ag-20261221+155958-d15d3979e7",
            "ag-2026122a-155958-d15d3979e7",
            "ag-20261221-155958-d15d3979g7",
            "ag-20261221-155958-d15d3979\u{e9}",
            "",
        ] {
            assert!(!agent_id(invalid), "{invalid}");
        }
    }

    /// The blocked-start receipt of `start`, mirrored in text and structured
    /// content, is kept as exactly the marker; a mismatch, another tool, a
    /// malformed marker or a second receipt kind gives nothing.
    #[test]
    fn blocked_start_receipts_are_exact_and_agree() {
        let marker = json!({"accepted": false, "agent_run_restart_id": 7});
        assert_eq!(
            receipt(START, Some(&restart_result(7))),
            Some(marker.clone())
        );
        let text_only = Value::Array(vec![text(
            &json!({"accepted": false,
            "agent_run_restart_id": 7, "message": "m"})
            .to_string(),
        )]);
        assert_eq!(receipt(START, Some(&text_only)), Some(marker.clone()));
        let mut disagree = restart_result(7);
        disagree["structuredContent"]["agent_run_restart_id"] = json!(8);
        let mut extra = restart_result(7);
        extra["structuredContent"]["agent_id"] = json!(ID);
        let mut accepted = restart_result(7);
        accepted["structuredContent"]["accepted"] = json!(true);
        let mut no_flag = restart_result(7);
        no_flag["structuredContent"]
            .as_object_mut()
            .unwrap()
            .remove("accepted");
        let mixed = result(
            vec![text(&marker.to_string())],
            Some(json!({"agent_id": ID, "sequence": 1})),
        );
        let refused = [
            disagree,
            extra,
            accepted,
            no_flag,
            mixed,
            restart_result(0),
            restart_result(u64::MAX),
            result(vec![], Some(json!({"accepted": false}))),
        ];
        for response in &refused {
            assert_eq!(receipt(START, Some(response)), None, "{response}");
        }
        assert_eq!(receipt(RESUME, Some(&restart_result(7))), None);
        assert_eq!(receipt(BATCH, Some(&restart_result(7))), None);
    }

    /// A batch keeps its jobs in original order from agreeing mirrors, or
    /// from either one alone; an inexact entry becomes the closed marker at
    /// its index, never a selector.
    #[test]
    fn batch_receipts_keep_order_and_mark_inexact_entries() {
        let jobs = [(ID, 2), (ID2, 1)];
        let expected = json!({"jobs": [
            {"agent_id": ID, "sequence": 2}, {"agent_id": ID2, "sequence": 1}]});
        let both = batch_result(&jobs);
        assert_eq!(receipt(BATCH, Some(&both)), Some(expected.clone()));
        let mut structured_only = both.clone();
        structured_only["content"] = json!([both["content"][0]]);
        assert_eq!(
            receipt(BATCH, Some(&structured_only)),
            Some(expected.clone())
        );
        let text_only = both["content"].clone();
        assert_eq!(receipt(BATCH, Some(&text_only)), Some(expected.clone()));
        // The same inexact entry in both mirrors is marked at its index.
        let marked = batch_result(&[(ID, 2), ("ag-bad", 1), (ID2, 0)]);
        assert_eq!(
            receipt(BATCH, Some(&marked)),
            Some(json!({"jobs": [{"agent_id": ID, "sequence": 2},
                {"invalid_agent_id": true}, {"invalid_agent_id": true}]}))
        );
        // An empty job or one with extra keys is marked, not bound.
        let loose = Value::Array(vec![text(
            &json!({"jobs": [{},
            {"agent_id": ID, "sequence": 2, "run_id": "r"}, {"agent_id": ID2, "sequence": 1}]})
            .to_string(),
        )]);
        assert_eq!(
            receipt(BATCH, Some(&loose)),
            Some(
                json!({"jobs": [{"invalid_agent_id": true}, {"invalid_agent_id": true},
                {"agent_id": ID2, "sequence": 1}]})
            )
        );
    }

    /// Disagreeing mirrors, misplaced indexes, empty or oversized batches,
    /// another tool's shape and an unreadable receipt give no batch receipt.
    #[test]
    fn inexact_batches_give_no_receipt() {
        let jobs = [(ID, 2), (ID2, 1)];
        let mut swapped = batch_result(&jobs);
        swapped["content"][1] = text(
            &json!({"jobs": [
            {"agent_id": ID2, "sequence": 1}, {"agent_id": ID, "sequence": 2}]})
            .to_string(),
        );
        let mut misplaced = batch_result(&jobs);
        misplaced["structuredContent"]["receipt"]["jobs"][0]["index"] = json!(1);
        let mut shorter = batch_result(&jobs);
        shorter["content"][1] =
            text(&json!({"jobs": [{"agent_id": ID, "sequence": 2}]}).to_string());
        let mut no_jobs = batch_result(&jobs);
        no_jobs["structuredContent"]["receipt"]
            .as_object_mut()
            .unwrap()
            .remove("jobs");
        let many: Vec<(&str, u64)> = (0..=MAX_BATCH_JOBS).map(|_| (ID, 1)).collect();
        let refused = [
            swapped,
            misplaced,
            shorter,
            no_jobs,
            batch_result(&[]),
            batch_result(&many),
            Value::Array(vec![text(r#"{"jobs": "none"}"#)]),
            Value::Array(vec![text(
                &json!({"accepted": false, "agent_run_restart_id": 7}).to_string(),
            )]),
        ];
        for response in &refused {
            assert_eq!(receipt(BATCH, Some(response)), None, "{response}");
        }
        let full: Vec<(&str, u64)> = (0..MAX_BATCH_JOBS).map(|_| (ID, 1)).collect();
        assert!(receipt(BATCH, Some(&batch_result(&full))).is_some());
        // A batch mirror is another tool's shape for start.
        assert_eq!(receipt(START, Some(&batch_result(&jobs))), None);
        // A text block over the parse bound is never read.
        let padded = format!(
            "{{\"jobs\":[{{\"agent_id\":\"{ID}\",\"sequence\":2}}],\"pad\":\"{}\"}}",
            " ".repeat(MAX_RECEIPT_TEXT_BYTES)
        );
        assert_eq!(
            receipt(BATCH, Some(&Value::Array(vec![text(&padded)]))),
            None
        );
        let long = format!(
            "{}{}",
            json!({"jobs": [{"agent_id": ID, "sequence": 2}]}),
            " ".repeat(MAX_RECEIPT_TEXT_BYTES)
        );
        assert_eq!(receipt(BATCH, Some(&Value::Array(vec![text(&long)]))), None);
    }
}
