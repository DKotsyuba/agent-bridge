//! Hook-local `run_bind_v1` projection: the selectors of one Agent Run
//! admission receipt, read from this hook's own `PostToolUse` payload and
//! handed only to the one trusted producer that reserved them.
//!
//! The receipt never reaches the daemon: the offer carries only registry
//! fields, the plan carries no receipt value, and `pull_complete` carries only
//! the producer's ordinary reply. Raw MCP text, the whole `tool_response` and
//! any human-readable line stay in the hook and are never logged.

use bridge_core::Harness;
use bridge_protocol::NativeAddress;
use bridge_protocol::pull::PullRequestV1;
use serde_json::{Map, Value, json};

/// The field that reserves a normalized Run receipt as `native.tool_response`.
pub(super) const RUN_BIND_FIELD: &str = "tool_response.run_bind_v1";

/// Native tool names a `run_bind_v1` producer may match, one producer each.
const RUN_BIND_TOOLS: [&str; 6] = [
    "mcp__agent-run__start",
    "mcp__agent-run__resume",
    "mcp__agent-run__start_batch",
    "mcp__agent_run__start",
    "mcp__agent_run__resume",
    "mcp__agent_run__start_batch",
];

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
pub(super) fn projection(
    matched: &str,
    fields: &[String],
    harness: Harness,
    request: &PullRequestV1,
    payload: &Value,
) -> Result<(&'static str, Option<Value>), &'static str> {
    let tool = matched
        .strip_prefix("tool_match:")
        .and_then(|tool| RUN_BIND_TOOLS.into_iter().find(|known| *known == tool))
        .ok_or("plan tool fields are not an exact supported set")?;
    let mut ordinary: Vec<&str> = fields
        .iter()
        .map(String::as_str)
        .filter(|field| *field != matched && *field != RUN_BIND_FIELD)
        .collect();
    ordinary.sort_unstable();
    let exact = matches!(
        ordinary[..],
        ["hook_event_name", "session_id", "tool_name", "tool_use_id"]
            | ["hook_event_name", "session_id", "tool_name", "tool_use_id", "turn_id"]
    );
    if !exact || fields.len() != ordinary.len() + 2 {
        return Err("plan run bind fields are not the exact set");
    }
    let text = |field: &str| payload.get(field).and_then(Value::as_str);
    let nonblank = |field: &str| text(field).filter(|value| !value.trim().is_empty());
    let child_marked = ["agent_id", "agent_transcript_path"]
        .iter()
        .any(|key| payload.get(key).is_some_and(|value| !value.is_null()));
    let session = NativeAddress::parse(&request.actor.address)
        .ok()
        .filter(|address| address.harness.as_str() == harness.as_str())
        .map(|address| address.session);
    if !matches!(harness, Harness::CLAUDE_CODE | Harness::CODEX)
        || request.event.name != "PostToolUse"
        || text("hook_event_name") != Some("PostToolUse")
        || request.actor.role != "root"
        || request.actor.harness != harness.as_str()
        || child_marked
        || nonblank("session_id").is_none_or(|id| session.as_deref() != Some(id))
        || nonblank("tool_use_id").is_none()
        || payload
            .get("turn_id")
            .is_some_and(|turn| !turn.is_null() && !turn.is_string())
        || text("tool_name") != Some(tool)
    {
        return Err("plan run bind does not match the hook event");
    }
    Ok((tool, receipt(tool, payload.get("tool_response"))))
}

/// The normalized receipt of one Run tool call, or `None` unless every
/// machine location agrees on one exact positive receipt.
///
/// Locations: a `tool_response` that is a content-block array; an MCP result
/// object (`content`, `structuredContent`, `isError`), refused whole when it
/// is not explicitly successful; or any other object, read as the structured
/// content itself. Structured content gives `{agent_id, sequence}` (start,
/// resume), the blocked-start marker (start) or `receipt.jobs` (batch, each
/// entry's `index` its position). A text block is parsed only when it is one
/// complete JSON object of at most [`MAX_RECEIPT_TEXT_BYTES`]; only the
/// blocked-start marker and exactly `{"jobs":[{agent_id, sequence}, ...]}`
/// count, anything else (human text included) is ignored. Malformed markers,
/// shapes of another tool, disagreeing mirrors, more than [`MAX_BATCH_JOBS`]
/// jobs or more than [`MAX_RECEIPT_BYTES`] encoded give `None`.
fn receipt(tool: &str, response: Option<&Value>) -> Option<Value> {
    let call = match tool.rsplit("__").next()? {
        "start" => Call::Start,
        "resume" => Call::Resume,
        "start_batch" => Call::Batch,
        _ => return None,
    };
    let (structured, blocks) = locations(response?)?;
    let mut found = Vec::new();
    if let Some(structured) = structured {
        found.extend(from_structured(call, structured).ok()?);
    }
    for block in blocks {
        found.extend(from_text(call, block).ok()?);
    }
    let (first, rest) = found.split_first()?;
    if rest.iter().any(|other| other != first) {
        return None;
    }
    let value = first.to_value();
    let size = serde_json::to_vec(&value).ok()?.len();
    (size <= MAX_RECEIPT_BYTES).then_some(value)
}

/// The structured content and content blocks of `response` (see
/// [`receipt`]), or `None` when it is no successful result.
fn locations(response: &Value) -> Option<(Option<&Value>, &[Value])> {
    const ENVELOPE: [&str; 5] = [
        "content",
        "structuredContent",
        "isError",
        "structured_content",
        "is_error",
    ];
    match response {
        Value::Array(blocks) => Some((None, blocks)),
        Value::Object(object) if ENVELOPE.iter().any(|key| object.contains_key(*key)) => {
            let failed = ["isError", "is_error"]
                .iter()
                .any(|key| object.get(*key).is_some_and(|flag| flag != &Value::Bool(false)));
            if failed {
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

/// The receipt in structured content, `Ok(None)` when it holds none.
fn from_structured(call: Call, value: &Value) -> Result<Option<Receipt>, Refused> {
    let Some(object) = value.as_object() else {
        return Ok(None);
    };
    if blocked_start(object) {
        return restart(call, object).map(Some);
    }
    match call {
        Call::Start | Call::Resume => {
            if !object.contains_key("agent_id") && !object.contains_key("sequence") {
                return Ok(None);
            }
            let (id, sequence) = (object.len() == 2)
                .then(|| selectors(object))
                .flatten()
                .ok_or(Refused)?;
            Ok(Some(Receipt::Single(id, sequence)))
        }
        Call::Batch => {
            let Some(receipt) = object.get("receipt") else {
                return Ok(None);
            };
            let jobs = receipt
                .get("jobs")
                .and_then(Value::as_array)
                .ok_or(Refused)?;
            batch(jobs, |position, job| {
                job.get("index").and_then(Value::as_u64) == u64::try_from(position).ok()
            })
            .map(Some)
        }
    }
}

/// The receipt mirrored in one text content block, `Ok(None)` when the block
/// is not one of the two JSON receipt mirrors.
fn from_text(call: Call, block: &Value) -> Result<Option<Receipt>, Refused> {
    let text = block
        .as_object()
        .filter(|block| block.get("type").and_then(Value::as_str) == Some("text"))
        .and_then(|block| block.get("text"))
        .and_then(Value::as_str);
    let Some(text) = text.filter(|text| {
        text.len() <= MAX_RECEIPT_TEXT_BYTES && text.trim_start().starts_with('{')
    }) else {
        return Ok(None);
    };
    let Ok(Value::Object(object)) = serde_json::from_str::<Value>(text) else {
        return Ok(None);
    };
    if blocked_start(&object) {
        return restart(call, &object).map(Some);
    }
    match object.get("jobs") {
        Some(jobs) if object.len() == 1 => {
            let jobs = jobs
                .as_array()
                .filter(|_| call == Call::Batch)
                .ok_or(Refused)?;
            batch(jobs, |_, job| job.as_object().is_some_and(|job| job.len() == 2)).map(Some)
        }
        _ => Ok(None),
    }
}

/// Whether `object` claims to be a blocked-start receipt.
fn blocked_start(object: &Map<String, Value>) -> bool {
    object.contains_key("agent_run_restart_id") || object.get("accepted") == Some(&Value::Bool(false))
}

/// The exact blocked-start receipt of a `start` call: `accepted` false, a
/// positive `agent_run_restart_id` within `i64`, an optional string
/// `message`, nothing else.
fn restart(call: Call, object: &Map<String, Value>) -> Result<Receipt, Refused> {
    let known = object
        .iter()
        .all(|(key, value)| match key.as_str() {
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

/// Batch entries in order: an entry is kept when it is an object that `placed`
/// accepts and whose selectors are exact, and marked otherwise.
fn batch(jobs: &[Value], placed: impl Fn(usize, &Value) -> bool) -> Result<Receipt, Refused> {
    if jobs.is_empty() || jobs.len() > MAX_BATCH_JOBS {
        return Err(Refused);
    }
    let entries = jobs
        .iter()
        .enumerate()
        .map(|(position, job)| {
            job.as_object()
                .filter(|_| placed(position, job))
                .and_then(selectors)
        })
        .collect();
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
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = parts
    else {
        return false;
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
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
    use super::*;

    const ID: &str = "ag-20261221-155958-d15d3979e7";
    const ID2: &str = "ag-20240229-235959-0123456789";
    const START: &str = "mcp__agent-run__start";
    const RESUME: &str = "mcp__agent_run__resume";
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
            Some(json!({"receipt": {"version": 1, "store_id": "private-store",
                "request_id": "private-request", "jobs": receipt}, "replayed": false})),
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
        for tool in [START, RESUME, "mcp__agent_run__start", "mcp__agent-run__resume"] {
            let envelope = result(vec![human.clone()], Some(single.clone()));
            assert_eq!(receipt(tool, Some(&envelope)), Some(single.clone()), "{tool}");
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
            result(vec![], Some(json!({"code": "SequenceMismatch", "latest_sequence": 2}))),
            result(vec![], Some(json!({"code": "BatchOutcomeUnknown"}))),
            result(vec![], Some(json!({"agent_id": ID, "sequence": 3, "run_id": "r"}))),
            result(vec![], Some(json!({"agent_id": ID}))),
            result(vec![], Some(json!({"sequence": 3}))),
            json!({"content": "not blocks", "structuredContent": single}),
            json!(format!("{{\"agent_id\":\"{ID}\",\"sequence\":3}}")),
            Value::Null,
            json!(7),
        ];
        for response in &refused {
            assert_eq!(receipt(START, Some(response)), None, "{response}");
        }
        assert_eq!(receipt(START, None), None);
        assert_eq!(receipt("mcp__agent-run__cancel", Some(&single)), None);
        for sequence in [json!(0), json!(-1), json!(4_294_967_296_u64), json!("3"), json!(1.5)] {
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
        assert_eq!(receipt(START, Some(&restart_result(7))), Some(marker.clone()));
        let text_only = Value::Array(vec![text(&json!({"accepted": false,
            "agent_run_restart_id": 7, "message": "m"}).to_string())]);
        assert_eq!(receipt(START, Some(&text_only)), Some(marker.clone()));
        let mut disagree = restart_result(7);
        disagree["structuredContent"]["agent_run_restart_id"] = json!(8);
        let mut extra = restart_result(7);
        extra["structuredContent"]["agent_id"] = json!(ID);
        let mut accepted = restart_result(7);
        accepted["structuredContent"]["accepted"] = json!(true);
        let mut no_flag = restart_result(7);
        no_flag["structuredContent"].as_object_mut().unwrap().remove("accepted");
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
        assert_eq!(receipt(BATCH, Some(&structured_only)), Some(expected.clone()));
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
        let loose = Value::Array(vec![text(&json!({"jobs": [{},
            {"agent_id": ID, "sequence": 2, "run_id": "r"}, {"agent_id": ID2, "sequence": 1}]})
            .to_string())]);
        assert_eq!(
            receipt(BATCH, Some(&loose)),
            Some(json!({"jobs": [{"invalid_agent_id": true}, {"invalid_agent_id": true},
                {"agent_id": ID2, "sequence": 1}]}))
        );
    }

    /// Disagreeing mirrors, misplaced indexes, empty or oversized batches,
    /// another tool's shape and an unreadable receipt give no batch receipt.
    #[test]
    fn inexact_batches_give_no_receipt() {
        let jobs = [(ID, 2), (ID2, 1)];
        let mut swapped = batch_result(&jobs);
        swapped["content"][1] = text(&json!({"jobs": [
            {"agent_id": ID2, "sequence": 1}, {"agent_id": ID, "sequence": 2}]}).to_string());
        let mut misplaced = batch_result(&jobs);
        misplaced["structuredContent"]["receipt"]["jobs"][0]["index"] = json!(1);
        let mut shorter = batch_result(&jobs);
        shorter["content"][1] = text(&json!({"jobs": [{"agent_id": ID, "sequence": 2}]}).to_string());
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
            Value::Array(vec![text(&json!({"accepted": false, "agent_run_restart_id": 7})
                .to_string())]),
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
        assert_eq!(receipt(BATCH, Some(&Value::Array(vec![text(&padded)]))), None);
        let long = format!(
            "{}{}",
            json!({"jobs": [{"agent_id": ID, "sequence": 2}]}),
            " ".repeat(MAX_RECEIPT_TEXT_BYTES)
        );
        assert_eq!(receipt(BATCH, Some(&Value::Array(vec![text(&long)]))), None);
    }
}
