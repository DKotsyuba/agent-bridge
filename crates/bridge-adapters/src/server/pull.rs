//! Opt-in Pull, daemon side: plans producer runs for one admitted native hook,
//! checks what the hook reports back and assembles the delivered items ahead of
//! the push frames in that hook's single reply.
//!
//! Pull requires a trusted configuration ([`PullConfig::load`]) and a hook
//! offer with a configured generation. A system account worker plans in both
//! modes, over its own account's store, but only while it is active with a live
//! coordinator link.
//!
//! Exchange on the hook's own channel connection, one JSON line each:
//!
//! 1. hook: `{"op":"hook","harness":..,"payload":..,"pull":{"v":1,"gen":..}}`
//!    (`PullHookRequest`); a daemon without pull ignores `pull`;
//! 2. daemon: an ordinary channel reply, or `{"result":"pull_plan",..}`
//!    (`PullPlan`);
//! 3. hook, after a plan only: `{"op":"pull_complete",..}` with at most one
//!    `PullResult` per planned producer, due a short report margin after the
//!    plan deadline;
//! 4. daemon: the ordinary `inject` (pull items, then push frames) or `ok`;
//!    after `inject` the hook prints, flushes and answers `flushed` as for push.
//!    Before `flushed`, the confirmation read consumes at most two
//!    (`MAX_COMPLETION_REPEATS`) byte-identical repeats of the accepted
//!    completion line, under the confirmation's original deadline. A repeat
//!    changes nothing. Any other line there, including a further repeat or a
//!    conflicting completion, is a confirmation that does not match. A
//!    completion on another connection is refused.
//!
//! The host's hook timeout runs from before the daemon accepts the connection,
//! so a plan gets only what admission left of its event's ceiling. A hook that
//! retries after a typed busy refusal reports the time its refused attempts
//! took (`spent_ms`, retries only), and that is not planned again. A completion
//! that is late or abandoned delivers no item and writes no cookie. A standalone
//! plan then leaves Push queued. System shadow can still drain Push after a
//! complete line while the peer is present and the drain and reply fit the
//! host window. An incomplete line leaves Push queued so its confirmation
//! cannot be preceded by an outstanding completion.
//!
//! In a system worker Push is drained by an RPC to the coordinator, so a plan of
//! either mode whose hook may also drain Push leaves that RPC's full time out of
//! its producer budget. A deliver reply that can no longer fit the RPC skips
//! it: the pulled items are still delivered and Push stays queued. Items are
//! account-local, so a refused drain RPC does not take them away; a lost link,
//! a fenced worker or a changed binding epoch does, without a cookie write.
//!
//! The daemon never starts a producer: the hook runs the plan's argv as its own
//! user, and that argv comes only from the trusted configuration. The daemon
//! holds no registry or storage lock while it waits, and it never logs or
//! stores item text or projected native fields.
//!
//! Tool input reaches only a producer configured with `tool_projection =
//! "search_v1"`, at a Claude Code or Codex `PreToolUse` of one of that
//! harness's exact search tools (`Projection::tools`), for a root or a child
//! actor as its `roles` say. For that plan entry the daemon names the reserved
//! selectors of the current tool (`SEARCH_TOOLS`) next to `tool_name`, and the
//! hook alone fills them from its own payload; the daemon never reads, stores or
//! logs tool input, and configured `fields` can never name a tool selector.
//! A Claude Code root plan spells them `tool_match:`/`tool_input.`; every other
//! plan spells them `search_match:`/`search_input.`, which a hook that predates
//! Codex and child projection ignores, so its producer runs without tool input
//! instead of the hook refusing the whole plan.
//!
//! In the same way, a tool response receipt reaches only a producer configured
//! with `tool_projection = "run_bind_v1"`, at a root Claude Code or Codex
//! `PostToolUse` of one of its exact Agent Run start tools (`RUN_BIND_TOOLS`).
//! The configured fields are exactly the ordinary selectors of
//! `RUN_BIND_FIELDS` (and optionally `turn_id`). The plan entry adds only
//! `tool_match:<tool>` and `tool_response.run_bind_v1`. The hook alone selects
//! the compact receipt from its own payload, and the daemon never parses it.
//! A hook that predates this projection refuses the whole plan, so nothing runs
//! and push stays queued. The projection must therefore be configured only
//! when every listed generation is a hook that implements it.
//!
//! A deliver cookie belongs to one address, actor and producer and lives only in
//! the daemon's store (`pull_cookies`); context generations, tool-call
//! deduplication, waiting plans and slots stay in bounded memory. Every
//! deliver-enabled daemon start durably opens a new run, and every generation
//! and cookie version is `(run << 32) | tick`, so no cookie stored by an earlier
//! run reports the same context: a restart makes producers deliver again (at
//! least once) rather than lose a state block. A cookie is written by
//! compare-and-set, only while the binding epoch, the context generation and the
//! row version are still those the plan read, and `same_context` reports whether
//! the stored cookie's epoch and generation are the current ones. An `ok`
//! reply's cookie is written only after the matching `flushed` of the reply that
//! carried all its items; an `empty` reply's cookie is written at once; shadow
//! plans write nothing. A cookie that cannot be read plans as
//! absent, and one that cannot be written stays as it was. No registry or memory
//! lock is held while the store is used.
//!
//! Items go ahead of Push, so for a harness with a context limit Push gets a
//! turn of its own (`PushTurn`): after `PUSH_TURN_AFTER` deliver plans
//! without a Push drain that had the whole reply, the next hook that may drain
//! and whose producers all offer their text again (`Producer::repeats`)
//! drains Push before it plans. Frames taken there make up the whole reply and
//! no producer runs, so every cookie stays as it was; without a frame the hook
//! is planned as usual. The count is in memory only, and a shadow plan never
//! adds to it.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io::{BufReader, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use bridge_core::Harness;
use bridge_core::dispatch::AttemptRecord;
use bridge_core::framing::hook_context_bytes;
use bridge_core::pull_cookies::{PullCookieWrite, StoredPullCookie};
use bridge_core::service::log_event;
use bridge_protocol::pull::{
    MAX_PULL_DEADLINE_MS, PullActor, PullCookie, PullCookieUpdate, PullEvent, PullLastDelivered,
    PullMode, PullProtocol, PullReplyV1, PullRequestV1, PullStatus,
};
use serde::{Deserialize, Serialize};

use super::{
    ChannelRequest, ChannelResponse, ChannelState, Custody, DeliveryRef, client_gone,
    lock_registry, read_line, sha256_hex, with_custody,
};
use crate::registry::{ActorRole, HookAdmission, HookKind, HookPayload};

/// The only pull offer version this daemon understands.
pub(crate) const PULL_OFFER_V1: u32 = 1;

/// Most producers one plan names; the hook runs them in parallel.
pub(crate) const MAX_PLAN_PULLS: usize = 5;

/// Time beyond a completion's due time the daemon still reads a late
/// `pull_complete`, so the hook gets an ordinary `ok`; a late completion
/// delivers nothing and changes nothing.
pub(crate) const PULL_COMPLETE_GRACE_MS: u64 = 1000;

/// Most byte-identical repeats of the accepted `pull_complete` line that the
/// flush confirmation read consumes on the same connection.
pub(crate) const MAX_COMPLETION_REPEATS: usize = 2;

/// Time after a plan's deadline for the hook to stop its runs and send
/// `pull_complete`, so a producer timeout never makes the completion late.
const REPORT_MARGIN_MS: u64 = 250;

/// Default and largest total item text of one event. Escaped twice it stays
/// within the hook reply's wire bound beside the largest push frame. It does not
/// protect Push from the smaller text limit of Claude Code and Codex, which
/// items are served from first: see [`hook_context_bytes`].
const MAX_BUDGET_BYTES: u32 = 24 * 1024;

/// Host hook time kept back beyond an event's ceiling: the hook's start before
/// accept, the report margin, assembly, printing and confirmation.
const HOST_MARGIN_MS: u32 = 1500;

/// Time outside the shadow reply window for hook startup and final output.
const SHADOW_REPLY_MARGIN_MS: u32 = 250;

/// Full time of a system worker's drain RPC, including the coordinator's 2.4 s
/// drain window.
pub(crate) const SYSTEM_DRAIN_RPC: Duration = Duration::from_secs(3);

/// Time for the worker to process a completion before starting Push.
const SYSTEM_DRAIN_SLACK_MS: u32 = 250;

/// Shortest plan deadline worth starting; a hook with less of its plan's time
/// left starts no producer.
pub(crate) const MIN_PLAN_MS: u32 = 100;

/// Longest native host hook timeout the configuration accepts.
const MAX_HOST_TIMEOUT_MS: u32 = 600_000;

/// Most plans waiting for their hooks; beyond it hooks are served without pull.
const MAX_ACTIVE_PLANS: usize = 64;

/// Most addresses whose context generation is remembered.
const MAX_ADDRESSES: usize = 1024;

/// Most tool calls remembered for one-shot deduplication.
const MAX_SEEN_CALLS: usize = 4096;

/// Deliver plans of one address without a full-room Push drain after which the
/// next suitable hook drains Push first.
const PUSH_TURN_AFTER: u8 = 3;

/// Most producers in one configuration.
const MAX_PRODUCERS: usize = 16;

/// Most generations in each of the deliver and shadow sets.
const MAX_GENERATIONS: usize = 16;

/// The only native fields a producer may project, each only as a JSON string.
/// `prompt`, `tool_input`, `tool_response` and every other native field are
/// never projected.
const SELECTOR_FIELDS: [&str; 11] = [
    "session_id",
    "hook_event_name",
    "source",
    "cwd",
    "transcript_path",
    "turn_id",
    "tool_name",
    "tool_use_id",
    "agent_id",
    "agent_transcript_path",
    "agent_type",
];

/// Most argv entries of one producer command.
const MAX_ARGS: usize = 32;

/// Largest argv entry in bytes.
const MAX_ARG_BYTES: usize = 1024;

/// Most tool names of one producer and harness.
const MAX_TOOLS: usize = 32;

/// The opt-in tool input projection, `tool_projection = "search_v1"`.
const SEARCH_V1: &str = "search_v1";

/// The `search_v1` tools and, for each, the `tool_input` keys the hook may
/// project (required key first); the daemon only names them.
const SEARCH_TOOLS: [(&str, &[&str]); 2] = [("Bash", &["command"]), ("Grep", &["pattern", "path"])];

/// The opt-in tool response receipt projection, `tool_projection =
/// "run_bind_v1"`.
const RUN_BIND_V1: &str = "run_bind_v1";

/// The exact native names of the Agent Run start tools a `run_bind_v1`
/// producer may serve, under both MCP server name spellings.
const RUN_BIND_TOOLS: [&str; 6] = [
    "mcp__agent-run__start",
    "mcp__agent-run__resume",
    "mcp__agent-run__start_batch",
    "mcp__agent_run__start",
    "mcp__agent_run__resume",
    "mcp__agent_run__start_batch",
];

/// The ordinary selectors every `run_bind_v1` producer configures; `turn_id`
/// is the only other field it may add.
const RUN_BIND_FIELDS: [&str; 4] = ["session_id", "hook_event_name", "tool_name", "tool_use_id"];

/// The reserved selector a `run_bind_v1` plan entry names; the hook alone
/// fills it with the compact receipt it selects from its own payload.
const RUN_BIND_SELECTOR: &str = "tool_response.run_bind_v1";

/// Largest pull configuration file in bytes.
const MAX_CONFIG_BYTES: u64 = 256 * 1024;

/// A hook's opt-in offer to run a pull plan for its event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PullOffer {
    /// Offer version; only [`PULL_OFFER_V1`] is understood.
    pub v: u32,
    /// Hook-set generation rendered into the native hook command; wire key `gen`.
    #[serde(rename = "gen")]
    pub generation: u64,
    /// On a retry after a typed busy refusal only: milliseconds of the hook's
    /// own monotonic clock from the start of its first attempt to just before
    /// this connection. Absent on a first offer, whose wire shape is unchanged;
    /// a daemon without this field refuses the offer and serves the hook
    /// without pull.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spent_ms: Option<u64>,
}

/// First request line of a hook offering pull. It serializes with `"op":"hook"`,
/// so a daemon without pull serves it as a plain hook.
#[derive(Debug, Serialize)]
#[serde(tag = "op", rename = "hook")]
#[allow(
    dead_code,
    reason = "hook-side API for the hook client wiring that follows"
)]
pub(crate) struct PullHookRequest {
    /// Harness that ran the hook.
    pub harness: Harness,
    /// The native hook payload as the harness wrote it.
    pub payload: serde_json::Value,
    /// The offer.
    pub pull: PullOffer,
}

/// The producers a hook must run for one event, in delivery order.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PullPlan {
    /// Per-event correlation key; `pull_complete` echoes it.
    pub event_key: String,
    /// Time for all runs, in milliseconds from receipt of the plan.
    pub deadline_ms: u32,
    /// One to [`MAX_PLAN_PULLS`] producer runs.
    pub pulls: Vec<PlannedPull>,
}

/// One producer run of a plan.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlannedPull {
    /// Configured producer name.
    pub producer: String,
    /// Absolute command from the trusted configuration, executed directly (never
    /// through a shell) after the hook re-checks `argv[0]` with
    /// [`trusted_executable`].
    pub argv: Vec<String>,
    /// Top-level native payload fields the hook copies into `request.native` with
    /// [`project_native`]; for a `search_v1` or `run_bind_v1` producer also the
    /// reserved selectors of the current tool, which the hook alone fills.
    pub fields: Vec<String>,
    /// The complete request except `native`, which is empty.
    pub request: PullRequestV1,
}

/// Wire envelope of a plan: `{"result":"pull_plan",..}`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
enum PlanReply {
    /// The plan.
    PullPlan(PullPlan),
}

/// What the daemon answered a hook that offered pull.
#[derive(Debug)]
#[allow(
    dead_code,
    reason = "hook-side API for the hook client wiring that follows"
)]
pub(crate) enum HookReply {
    /// An ordinary reply, handled exactly as without pull.
    Channel(ChannelResponse),
    /// Run the plan, then send `pull_complete` on the same connection.
    Plan(PullPlan),
}

/// Decodes the daemon's first reply to a hook that offered pull.
///
/// # Errors
///
/// The line is not JSON, or neither a plan nor an ordinary channel reply.
#[allow(
    dead_code,
    reason = "hook-side API for the hook client wiring that follows"
)]
pub(crate) fn decode_hook_reply(line: &str) -> Result<HookReply, serde_json::Error> {
    let value: serde_json::Value = serde_json::from_str(line)?;
    if value.get("result").and_then(serde_json::Value::as_str) == Some("pull_plan") {
        let PlanReply::PullPlan(plan) = serde_json::from_value(value)?;
        return Ok(HookReply::Plan(plan));
    }
    serde_json::from_value(value).map(HookReply::Channel)
}

/// Closed reason a planned run produced no usable reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PullFailure {
    /// `argv[0]` failed the hook's trust check; nothing was started.
    Untrusted,
    /// The command could not be started.
    SpawnFailed,
    /// The deadline passed; the run was killed.
    Timeout,
    /// The run exited unsuccessfully or by a signal.
    ExitNonzero,
    /// No reply line, an undecodable reply or a correlation mismatch.
    ReplyInvalid,
    /// The reply line or its item text exceeded its bound.
    ReplyOversize,
}

impl PullFailure {
    /// Stable diagnostic code, equal to the wire name.
    fn code(self) -> &'static str {
        match self {
            PullFailure::Untrusted => "untrusted",
            PullFailure::SpawnFailed => "spawn_failed",
            PullFailure::Timeout => "timeout",
            PullFailure::ExitNonzero => "exit_nonzero",
            PullFailure::ReplyInvalid => "reply_invalid",
            PullFailure::ReplyOversize => "reply_oversize",
        }
    }
}

/// What one planned run produced, as the hook observed it. Exactly one of
/// `reply` and `failure` is present; anything else counts as an invalid reply.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PullResult {
    /// The planned producer name.
    pub producer: String,
    /// Wall time of the run measured by the hook, in milliseconds.
    pub ms: u64,
    /// The reply decoded against its request; absent when the run failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply: Option<PullReplyV1>,
    /// Why there is no reply; absent when `reply` is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<PullFailure>,
}

/// Copies the listed top-level native fields of `payload` into a request's
/// `native` object, hook-locally, whatever the plan lists: only supported
/// selector fields whose value is a string. Absent, unsupported or non-string
/// fields stay out; `prompt`, `tool_input` and `tool_response` are never copied.
#[allow(
    dead_code,
    reason = "hook-side API for the hook client wiring that follows"
)]
pub(crate) fn project_native(
    payload: &serde_json::Value,
    fields: &[String],
) -> serde_json::Map<String, serde_json::Value> {
    fields
        .iter()
        .filter_map(|field| {
            let value = payload.get(field)?;
            (SELECTOR_FIELDS.contains(&field.as_str()) && value.is_string())
                .then(|| (field.clone(), value.clone()))
        })
        .collect()
}

/// Checks that `path` is the canonical absolute path of an executable regular
/// file that only `uid` or root can replace (see [`trusted_path`]). The daemon
/// applies it to every configured command at load; the hook re-applies it
/// immediately before it starts one.
///
/// # Errors
///
/// A value-free reason the path is not trusted.
pub(crate) fn trusted_executable(path: &Path, uid: u32) -> Result<(), &'static str> {
    trusted_path(path, uid, true)
}

/// Checks that `path` names, by its canonical absolute path, a regular file
/// (with an execute bit when `executable`) that only `uid` or root can replace:
/// the file and every ancestor directory are owned by `uid` or root and are
/// neither group- nor world-writable.
fn trusted_path(path: &Path, uid: u32, executable: bool) -> Result<(), &'static str> {
    if !path.is_absolute() || std::fs::canonicalize(path).ok().as_deref() != Some(path) {
        return Err("path must be absolute and canonical");
    }
    let trusted = |metadata: &std::fs::Metadata| {
        (metadata.uid() == uid || metadata.uid() == 0) && metadata.mode() & 0o022 == 0
    };
    let metadata = std::fs::metadata(path).map_err(|_| "path is unreadable")?;
    if !metadata.is_file() || (executable && metadata.mode() & 0o111 == 0) {
        return Err("path is not an executable or regular file");
    }
    if !trusted(&metadata) {
        return Err("file owner or mode is not trusted");
    }
    for directory in path.ancestors().skip(1) {
        let metadata = std::fs::metadata(directory).map_err(|_| "directory is unreadable")?;
        if !trusted(&metadata) {
            return Err("directory owner or mode is not trusted");
        }
    }
    Ok(())
}

/// What a `hook` request line asks of Pull: its valid offer, whether its
/// native payload marks a child context, and when its connection was accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PullAsk {
    /// The offer.
    offer: PullOffer,
    /// The payload carries a non-null `agent_id` or `agent_transcript_path`,
    /// whatever fields any producer projects.
    child_marked: bool,
    /// When the daemon accepted the hook's connection: the plan's budget counts
    /// from here, after the offer's `spent_ms`, so time spent before planning,
    /// on this connection or on refused earlier ones, is never planned again.
    accepted: Instant,
}

/// The Pull ask of a parsed `hook` request line whose connection was accepted
/// at `accepted`, or `None` without a valid offer (served as without pull).
pub(super) fn ask_of(request: &serde_json::Value, accepted: Instant) -> Option<PullAsk> {
    let offer = offer_of(request)?;
    let payload = request.get("payload");
    let child_marked = ["agent_id", "agent_transcript_path"].iter().any(|key| {
        payload
            .and_then(|payload| payload.get(key))
            .is_some_and(|value| !value.is_null())
    });
    Some(PullAsk {
        offer,
        child_marked,
        accepted,
    })
}

/// The pull offer of a parsed `hook` request line. An absent offer is silent;
/// a malformed one is logged and ignored, so the hook is served as without pull.
fn offer_of(request: &serde_json::Value) -> Option<PullOffer> {
    let offer = request.get("pull")?;
    match serde_json::from_value::<PullOffer>(offer.clone()) {
        Ok(offer) if offer.v == PULL_OFFER_V1 => Some(offer),
        _ => {
            log_event("warn", "pull_offer_invalid", &[]);
            None
        }
    }
}

/// Raw pull configuration file; every table refuses unknown keys.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    /// Schema version; only 1.
    version: u32,
    /// Offer generations that receive deliver plans.
    #[serde(default)]
    deliver_generations: Vec<u64>,
    /// Offer generations that receive shadow plans.
    #[serde(default)]
    shadow_generations: Vec<u64>,
    /// Total item text of one event.
    #[serde(default = "default_budget")]
    budget_bytes: u32,
    /// Pull events and host hook timeouts by harness.
    #[serde(default)]
    harness: BTreeMap<String, RawHarness>,
    /// Producers.
    #[serde(default)]
    producer: Vec<RawProducer>,
}

/// Raw `[harness.<name>]` table.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHarness {
    /// Native events pull may run on.
    events: Vec<String>,
    /// The native host hook timeout of every listed event.
    host_timeout_ms: BTreeMap<String, u32>,
}

/// Raw `[[producer]]` entry.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProducer {
    /// Producer name.
    name: String,
    /// Delivery order; ties by name.
    order: u32,
    /// Native events the producer answers.
    events: Vec<String>,
    /// Actor roles the producer answers.
    #[serde(default = "default_roles")]
    roles: Vec<String>,
    /// Exact native tool names (or `*`) by harness, for tool events.
    #[serde(default)]
    tools: BTreeMap<String, Vec<String>>,
    /// Projected top-level native fields.
    fields: Vec<String>,
    /// Requested answer time.
    deadline_ms: u32,
    /// Largest item text of one reply.
    max_bytes: u32,
    /// Whether the producer is planned at all.
    #[serde(default = "enabled_by_default")]
    enabled: bool,
    /// Command by harness.
    argv: BTreeMap<String, Vec<String>>,
    /// Opt-in reserved tool selectors; only [`SEARCH_V1`] or [`RUN_BIND_V1`].
    #[serde(default)]
    tool_projection: Option<String>,
    /// Whether text that was not delivered is offered again at a later event;
    /// see [`Producer::repeats`].
    #[serde(default)]
    repeats: Option<bool>,
}

/// The default event budget.
fn default_budget() -> u32 {
    MAX_BUDGET_BYTES
}

/// Producers answer root actors unless they opt into children.
fn default_roles() -> Vec<String> {
    vec!["root".into()]
}

/// Producers are enabled unless they say otherwise.
fn enabled_by_default() -> bool {
    true
}

/// An opt-in reserved tool projection (`tool_projection`): a producer of one
/// tool event and exact tools, whose plan entries name reserved selectors that
/// the hook alone fills from its own payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Projection {
    /// `search_v1`: the reserved `tool_input` keys of a Claude Code or Codex
    /// `PreToolUse` of exact search tools ([`SEARCH_TOOLS`]), for root and
    /// child actors.
    SearchV1,
    /// `run_bind_v1`: the receipt selector [`RUN_BIND_SELECTOR`] of a root
    /// Claude Code or Codex `PostToolUse` of exact Agent Run start tools
    /// ([`RUN_BIND_TOOLS`]).
    RunBindV1,
}

impl Projection {
    /// The one event this projection serves.
    fn event(self) -> HookKind {
        match self {
            Self::SearchV1 => HookKind::PreToolUse,
            Self::RunBindV1 => HookKind::PostToolUse,
        }
    }

    /// The exact native tool names this projection serves on `harness`; none
    /// means it does not serve that harness. Codex has one search tool, its
    /// shell, which its hooks name `Bash`.
    fn tools(self, harness: &str) -> &'static [&'static str] {
        let claude = harness == Harness::CLAUDE_CODE.as_str();
        if !claude && harness != Harness::CODEX.as_str() {
            return &[];
        }
        match self {
            Self::SearchV1 if claude => &["Bash", "Grep"],
            Self::SearchV1 => &["Bash"],
            Self::RunBindV1 => &RUN_BIND_TOOLS,
        }
    }

    /// Whether this projection serves only root actors.
    fn root_only(self) -> bool {
        self == Self::RunBindV1
    }
}

/// One validated, enabled producer.
#[derive(Debug, Clone)]
struct Producer {
    /// Unique name, `[a-z][a-z0-9-]{0,63}`.
    name: String,
    /// Delivery order.
    order: u32,
    /// Pull events it answers.
    events: Vec<HookKind>,
    /// Answers root actors.
    root: bool,
    /// Answers child actors (explicit opt-in).
    child: bool,
    /// Exact tool names (or `*`) by harness, for tool events.
    tools: BTreeMap<String, Vec<String>>,
    /// Projected native fields.
    fields: Vec<String>,
    /// Requested answer time, clamped per event.
    deadline_ms: u32,
    /// Largest item text of one reply.
    max_bytes: u32,
    /// Trusted command by harness.
    argv: BTreeMap<String, Vec<String>>,
    /// Opt-in reserved tool selectors of the current tool; such a producer
    /// serves only its projection's one event and exact tools.
    projection: Option<Projection>,
    /// The configured promise that undelivered text is offered again; absent
    /// means the default of [`Self::repeats`].
    repeats: Option<bool>,
}

impl Producer {
    /// Whether this producer can miss a hook of `kind` without losing text: it
    /// offers the text again at a later event. Assumed at `UserPromptSubmit`,
    /// whose requests never carry the prompt. A tool event may have one result
    /// for one call, so there the configuration must say so, and a tool
    /// projection never does.
    fn repeats(&self, kind: HookKind) -> bool {
        self.projection.is_none() && self.repeats.unwrap_or(kind == HookKind::UserPromptSubmit)
    }

    /// Whether this producer answers `kind` of an actor of `harness` (`root` or
    /// child); tool events also need a configured tool name.
    fn serves(&self, harness: &str, kind: HookKind, root: bool, tool: Option<&str>) -> bool {
        self.events.contains(&kind)
            && self.argv.contains_key(harness)
            && if root { self.root } else { self.child }
            && (!is_tool_event(kind)
                || tool.is_some_and(|tool| {
                    self.tools
                        .get(harness)
                        .is_some_and(|names| names.iter().any(|name| name == "*" || name == tool))
                }))
    }

    /// The fields of this producer's plan entry for an event of `tool` by a
    /// `root` or child actor of `harness`: the configured selectors, then the
    /// reserved selectors of exactly that tool for a projecting producer. A
    /// `search_v1` entry adds `tool_name` once, a match selector and one
    /// selector per input key: `tool_match:<tool>` and `tool_input.<key>` for a
    /// Claude Code root, else `search_match:<tool>` and `search_input.<key>`,
    /// which an older hook ignores. A `run_bind_v1` entry (which configures
    /// `tool_name` itself) adds `tool_match:<tool>` and [`RUN_BIND_SELECTOR`].
    /// Planning guarantees a projecting producer serves only its exact tools;
    /// every added name is a constant, never a value.
    fn plan_fields(&self, harness: Harness, root: bool, tool: Option<&str>) -> Vec<String> {
        let mut fields = self.fields.clone();
        let search = SEARCH_TOOLS
            .iter()
            .find(|(name, _)| self.projection == Some(Projection::SearchV1) && tool == Some(*name));
        if let Some((name, keys)) = search {
            if !fields.iter().any(|field| field == "tool_name") {
                fields.push("tool_name".into());
            }
            let family = if root && harness == Harness::CLAUDE_CODE {
                "tool"
            } else {
                "search"
            };
            fields.push(format!("{family}_match:{name}"));
            fields.extend(keys.iter().map(|key| format!("{family}_input.{key}")));
        }
        let run_bind = RUN_BIND_TOOLS
            .iter()
            .find(|name| self.projection == Some(Projection::RunBindV1) && tool == Some(**name));
        if let Some(name) = run_bind {
            fields.push(format!("tool_match:{name}"));
            fields.push(RUN_BIND_SELECTOR.into());
        }
        fields
    }
}

/// Validated opt-in Pull configuration for a native channel.
#[derive(Debug, Clone)]
pub struct PullConfig {
    /// Offer generations that receive deliver plans.
    deliver: BTreeSet<u64>,
    /// Offer generations that receive shadow plans.
    shadow: BTreeSet<u64>,
    /// Total item text of one event.
    budget: u32,
    /// Pull events and their host time minus the host margin, by harness.
    events: BTreeMap<String, Vec<(HookKind, u32)>>,
    /// Enabled producers in delivery order.
    producers: Vec<Producer>,
}

impl PullConfig {
    /// Reads the pull configuration at `path` for a daemon running as `uid`.
    ///
    /// The file must be trusted like a configured command (see
    /// `trusted_executable`, without the execute bit) and at most 256 KiB.
    ///
    /// # Errors
    ///
    /// A value-free reason the file is untrusted, unreadable or invalid.
    pub fn load(path: &Path, uid: u32) -> Result<Self, &'static str> {
        Self::parse(&Self::read(path, uid)?, uid)
    }

    /// The protected, bounded text of the file [`Self::load`] parses.
    fn read(path: &Path, uid: u32) -> Result<String, &'static str> {
        trusted_path(path, uid, false)?;
        let mut text = String::new();
        std::fs::File::open(path)
            .and_then(|file| file.take(MAX_CONFIG_BYTES + 1).read_to_string(&mut text))
            .map_err(|_| "pull configuration is unreadable")?;
        if text.len() as u64 > MAX_CONFIG_BYTES {
            return Err("pull configuration is too large");
        }
        Ok(text)
    }

    /// Read-only diagnostics of the file at `path` for a daemon running as
    /// `uid`: the verdict is [`Self::load`]'s own, and the executables of
    /// every enabled producer are each checked by the daemon's load rule and
    /// the hook's start rule. Nothing is started or written.
    ///
    /// The summary and executable results are also returned when the only
    /// fault is an untrusted executable, so the operator learns which one.
    /// They are empty for a file that fails any other rule.
    pub fn inspect(path: &Path, uid: u32) -> PullInspection {
        let verdict = Self::load(path, uid).map(|_| ());
        let mut executables = Vec::new();
        let parsed = Self::read(path, uid).and_then(|text| {
            Self::parse_with(&text, &mut |producer, harness, program| {
                let problem = if !program.exists() {
                    Some("executable is missing")
                } else if let Err(reason) = trusted_executable(program, uid) {
                    Some(reason)
                } else {
                    crate::client::pull::trusted_program(program, uid)
                        .err()
                        .map(|_| "the hook refuses a setuid or setgid executable")
                };
                executables.push(PullExecutable {
                    producer: producer.into(),
                    harness: harness.into(),
                    problem,
                });
                Ok(())
            })
        });
        let summary = parsed.ok().map(|config| config.summary());
        if summary.is_none() {
            executables.clear();
        }
        PullInspection {
            verdict,
            summary,
            executables,
        }
    }

    /// The effective settings, without commands, tool names or fields.
    fn summary(&self) -> PullSummary {
        PullSummary {
            deliver: self.deliver.iter().copied().collect(),
            shadow: self.shadow.iter().copied().collect(),
            events: self
                .events
                .iter()
                .flat_map(|(harness, kinds)| {
                    kinds.iter().map(|(kind, ceiling)| PullEventBudget {
                        harness: harness.clone(),
                        event: kind.as_str(),
                        host_timeout_ms: ceiling + HOST_MARGIN_MS,
                        reserved_ms: HOST_MARGIN_MS,
                        system_producer_ms: if kind.is_context_point() {
                            ceiling.saturating_sub(drain_reserve_ms(SYSTEM_DRAIN_RPC))
                        } else {
                            *ceiling
                        }
                        .min(MAX_PULL_DEADLINE_MS),
                        producer_ms: (*ceiling).min(MAX_PULL_DEADLINE_MS),
                    })
                })
                .collect(),
            producers: self
                .producers
                .iter()
                .map(|producer| PullProducerSummary {
                    name: producer.name.clone(),
                    harnesses: producer.argv.keys().cloned().collect(),
                    events: producer.events.iter().map(|kind| kind.as_str()).collect(),
                    deadline_ms: producer.deadline_ms,
                    max_bytes: producer.max_bytes,
                })
                .collect(),
        }
    }

    /// Parses and validates pull configuration text for a daemon running as
    /// `uid`, including the trust of every enabled command.
    ///
    /// # Errors
    ///
    /// A value-free reason; configuration values are never quoted.
    pub fn parse(text: &str, uid: u32) -> Result<Self, &'static str> {
        Self::parse_with(text, &mut |_, _, program| {
            trusted_executable(program, uid).map_err(|_| "pull producer executable is not trusted")
        })
    }

    /// [`Self::parse`] with the executable rule supplied by the caller, which
    /// receives the producer name, harness and `argv[0]`.
    fn parse_with(text: &str, check: &mut ExecutableCheck<'_>) -> Result<Self, &'static str> {
        let raw: RawConfig = toml::from_str(text)
            .map_err(|_| "pull configuration is invalid; the message is withheld")?;
        if raw.version != 1 {
            return Err("pull version must be 1");
        }
        let deliver: BTreeSet<u64> = raw.deliver_generations.iter().copied().collect();
        let shadow: BTreeSet<u64> = raw.shadow_generations.iter().copied().collect();
        if deliver.len() != raw.deliver_generations.len()
            || shadow.len() != raw.shadow_generations.len()
            || deliver.len() > MAX_GENERATIONS
            || shadow.len() > MAX_GENERATIONS
            || !deliver.is_disjoint(&shadow)
        {
            return Err("pull generations must be distinct, disjoint and at most 16 each");
        }
        if raw.budget_bytes == 0 || raw.budget_bytes > MAX_BUDGET_BYTES {
            return Err("pull budget_bytes must be 1..=24576");
        }
        let mut events = BTreeMap::new();
        for (harness, table) in &raw.harness {
            let opencode = harness == Harness::OPENCODE.as_str();
            if !opencode
                && harness != Harness::CLAUDE_CODE.as_str()
                && harness != Harness::CODEX.as_str()
            {
                return Err("pull harness must be claude-code, codex or opencode");
            }
            if !distinct(&table.events) || table.host_timeout_ms.len() != table.events.len() {
                return Err("pull harness events and host_timeout_ms must match one to one");
            }
            let mut kinds = Vec::new();
            for name in &table.events {
                let kind = pull_event(name).ok_or(
                    "pull events must be SessionStart, UserPromptSubmit, PreToolUse or PostToolUse",
                )?;
                if opencode && !kind.is_context_point() {
                    return Err("pull events of opencode must be UserPromptSubmit or PostToolUse");
                }
                let host = *table
                    .host_timeout_ms
                    .get(name)
                    .ok_or("pull harness events and host_timeout_ms must match one to one")?;
                let ceiling = host
                    .checked_sub(HOST_MARGIN_MS)
                    .filter(|ceiling| *ceiling >= MIN_PLAN_MS && host <= MAX_HOST_TIMEOUT_MS)
                    .ok_or("pull host_timeout_ms must be 1600..=600000")?;
                kinds.push((kind, ceiling));
            }
            events.insert(harness.clone(), kinds);
        }
        if raw.producer.len() > MAX_PRODUCERS {
            return Err("at most 16 pull producers");
        }
        let mut names = BTreeSet::new();
        let mut producers = Vec::new();
        for entry in raw.producer {
            if !names.insert(entry.name.clone()) {
                return Err("pull producer names must be distinct");
            }
            if let Some(producer) = producer(entry, &events, raw.budget_bytes, check)? {
                producers.push(producer);
            }
        }
        producers.sort_by(|a, b| (a.order, &a.name).cmp(&(b.order, &b.name)));
        // The hook fills one tool's reserved selectors for at most one
        // producer of the event.
        for producer in producers.iter().filter(|p| p.projection.is_some()) {
            for (harness, tools) in &producer.tools {
                let claimed = |kind: &HookKind, tool: &String| {
                    producers
                        .iter()
                        .filter(|p| {
                            p.projection.is_some()
                                && [true, false]
                                    .iter()
                                    .any(|root| p.serves(harness, *kind, *root, Some(tool)))
                        })
                        .count()
                        > 1
                };
                if producer
                    .events
                    .iter()
                    .any(|kind| tools.iter().any(|tool| claimed(kind, tool)))
                {
                    return Err(
                        "at most one pull tool_projection producer per harness, event and tool",
                    );
                }
            }
        }
        for (harness, kinds) in &events {
            for (kind, _) in kinds {
                let (count, bytes) = producers
                    .iter()
                    .filter(|producer| {
                        producer.argv.contains_key(harness) && producer.events.contains(kind)
                    })
                    .fold((0, 0), |(count, bytes), producer| {
                        (count + 1, bytes + u64::from(producer.max_bytes))
                    });
                if count > MAX_PLAN_PULLS || bytes > u64::from(raw.budget_bytes) {
                    return Err("pull producers of one event exceed 5 or budget_bytes");
                }
            }
        }
        Ok(PullConfig {
            deliver,
            shadow,
            budget: raw.budget_bytes,
            events,
            producers,
        })
    }
}

/// The executable rule of [`PullConfig::parse_with`].
type ExecutableCheck<'a> = dyn FnMut(&str, &str, &Path) -> Result<(), &'static str> + 'a;

/// Result of [`PullConfig::inspect`].
#[derive(Debug, Clone)]
pub struct PullInspection {
    /// [`PullConfig::load`]'s verdict, with its value-free reason.
    pub verdict: Result<(), &'static str>,
    /// The effective settings, when the file is valid apart from executables.
    pub summary: Option<PullSummary>,
    /// One result per enabled producer and harness.
    pub executables: Vec<PullExecutable>,
}

/// Value-free effective Pull settings.
#[derive(Debug, Clone, Serialize)]
pub struct PullSummary {
    /// Generations that receive deliver plans.
    pub deliver: Vec<u64>,
    /// Generations that receive shadow plans.
    pub shadow: Vec<u64>,
    /// Enabled events and their time budgets by harness.
    pub events: Vec<PullEventBudget>,
    /// Enabled producers in delivery order.
    pub producers: Vec<PullProducerSummary>,
}

/// The time budget of one harness event.
#[derive(Debug, Clone, Serialize)]
pub struct PullEventBudget {
    /// Harness name.
    pub harness: String,
    /// Native event name.
    pub event: &'static str,
    /// Configured native host hook timeout.
    pub host_timeout_ms: u32,
    /// Part of it Bridge keeps for itself.
    pub reserved_ms: u32,
    /// Most a plan can give its producers, before admission time.
    pub producer_ms: u32,
    /// The same in an account of the Linux system service, whose hook that may
    /// drain Push also keeps time for the coordinator.
    pub system_producer_ms: u32,
}

/// One enabled producer, without its command.
#[derive(Debug, Clone, Serialize)]
pub struct PullProducerSummary {
    /// Producer name.
    pub name: String,
    /// Harnesses it has a command for.
    pub harnesses: Vec<String>,
    /// Events it answers.
    pub events: Vec<&'static str>,
    /// Configured answer time.
    pub deadline_ms: u32,
    /// Largest item text of one reply.
    pub max_bytes: u32,
}

/// Trust of one producer command.
#[derive(Debug, Clone)]
pub struct PullExecutable {
    /// Producer name.
    pub producer: String,
    /// Harness of the command.
    pub harness: String,
    /// Why the daemon or the hook would refuse it; `None` when trusted.
    pub problem: Option<&'static str>,
}

/// Validates one producer entry against the configured harness `events`, the
/// event `budget` and the executable `check`; a disabled entry is checked for shape
/// only and dropped.
fn producer(
    raw: RawProducer,
    events: &BTreeMap<String, Vec<(HookKind, u32)>>,
    budget: u32,
    check: &mut ExecutableCheck<'_>,
) -> Result<Option<Producer>, &'static str> {
    if !name_ok(&raw.name, b'-') {
        return Err("pull producer name must match [a-z][a-z0-9-]{0,63}");
    }
    let kinds: Vec<HookKind> = raw
        .events
        .iter()
        .map(|name| pull_event(name))
        .collect::<Option<_>>()
        .filter(|kinds: &Vec<HookKind>| !kinds.is_empty() && distinct(&raw.events))
        .ok_or("pull producer events must be distinct pull events")?;
    if raw.roles.is_empty()
        || !distinct(&raw.roles)
        || raw
            .roles
            .iter()
            .any(|role| role != "root" && role != "child")
    {
        return Err("pull producer roles must be distinct root or child");
    }
    if !distinct(&raw.fields)
        || raw
            .fields
            .iter()
            .any(|field| !SELECTOR_FIELDS.contains(&field.as_str()))
    {
        return Err("pull producer fields must be distinct supported native fields");
    }
    if raw.deadline_ms == 0 || raw.deadline_ms > MAX_PULL_DEADLINE_MS {
        return Err("pull producer deadline_ms must be 1..=60000");
    }
    if raw.max_bytes == 0 || raw.max_bytes > budget {
        return Err("pull producer max_bytes must be 1..=budget_bytes");
    }
    if raw.argv.is_empty() || raw.argv.keys().any(|harness| !events.contains_key(harness)) {
        return Err("pull producer argv must name configured harnesses");
    }
    if raw.argv.values().any(|argv| {
        argv.is_empty()
            || argv.len() > MAX_ARGS
            || argv
                .iter()
                .any(|arg| arg.len() > MAX_ARG_BYTES || arg.contains('\0'))
    }) {
        return Err("pull producer argv must hold 1..=32 entries of at most 1024 bytes");
    }
    if kinds.iter().any(|kind| is_tool_event(*kind)) {
        if raw.tools.keys().ne(raw.argv.keys())
            || raw.tools.values().any(|names| {
                names.is_empty()
                    || names.len() > MAX_TOOLS
                    || names.iter().any(|name| !label_ok(name))
            })
        {
            return Err("pull producer tool events need tools for exactly its argv harnesses");
        }
    } else if !raw.tools.is_empty() {
        return Err("pull producer tools need a tool event");
    }
    // A tool projection is opt-in and narrow: its one event only, of exact,
    // distinct tools of its own (no wildcard) on each harness it serves, and
    // root actors only for a receipt. The tools match the argv harnesses
    // (checked above).
    let projection = match raw.tool_projection.as_deref() {
        None => None,
        Some(SEARCH_V1) => Some(Projection::SearchV1),
        Some(RUN_BIND_V1) => Some(Projection::RunBindV1),
        Some(_) => return Err("pull producer tool_projection must be search_v1 or run_bind_v1"),
    };
    if let Some(projection) = projection
        && (kinds != [projection.event()]
            || (projection.root_only() && raw.roles != ["root"])
            || raw.tools.iter().any(|(harness, names)| {
                let allowed = projection.tools(harness);
                !distinct(names) || names.iter().any(|name| !allowed.contains(&name.as_str()))
            }))
    {
        return Err(match projection {
            Projection::SearchV1 => {
                "pull search_v1 producer must be PreToolUse of distinct Bash or Grep tools on claude-code or Bash on codex"
            }
            Projection::RunBindV1 => {
                "pull run_bind_v1 producer must be root PostToolUse of distinct Agent Run start tools"
            }
        });
    }
    if projection.is_some() && raw.repeats == Some(true) {
        return Err("a pull tool_projection producer answers one call and cannot set repeats");
    }
    // A receipt producer gets the ordinary selectors of its call and nothing
    // else (no raw field).
    if projection == Some(Projection::RunBindV1)
        && (RUN_BIND_FIELDS
            .iter()
            .any(|field| !raw.fields.iter().any(|configured| configured == field))
            || raw
                .fields
                .iter()
                .any(|field| field != "turn_id" && !RUN_BIND_FIELDS.contains(&field.as_str())))
    {
        return Err(
            "pull run_bind_v1 producer fields must be session_id, hook_event_name, tool_name, tool_use_id and optionally turn_id",
        );
    }
    if !raw.enabled {
        return Ok(None);
    }
    for (harness, argv) in &raw.argv {
        check(&raw.name, harness, Path::new(&argv[0]))?;
    }
    Ok(Some(Producer {
        name: raw.name,
        order: raw.order,
        events: kinds,
        root: raw.roles.iter().any(|role| role == "root"),
        child: raw.roles.iter().any(|role| role == "child"),
        tools: raw.tools,
        fields: raw.fields,
        deadline_ms: raw.deadline_ms,
        max_bytes: raw.max_bytes,
        argv: raw.argv,
        projection,
        repeats: raw.repeats,
    }))
}

/// The pull event named `name`; only these four events ever pull.
fn pull_event(name: &str) -> Option<HookKind> {
    [
        HookKind::SessionStart,
        HookKind::UserPromptSubmit,
        HookKind::PreToolUse,
        HookKind::PostToolUse,
    ]
    .into_iter()
    .find(|kind| kind.as_str() == name)
}

/// Whether `kind` is a tool event, deduplicated by its native call id.
fn is_tool_event(kind: HookKind) -> bool {
    matches!(kind, HookKind::PreToolUse | HookKind::PostToolUse)
}

/// Whether `name` matches `[a-z][a-z0-9<extra>]{0,63}`.
fn name_ok(name: &str, extra: u8) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == extra)
}

/// Whether `label` is 1–64 bytes without control characters.
fn label_ok(label: &str) -> bool {
    !label.is_empty() && label.len() <= 64 && !label.chars().any(char::is_control)
}

/// Whether every entry of `items` is distinct.
fn distinct(items: &[String]) -> bool {
    items.iter().collect::<BTreeSet<_>>().len() == items.len()
}

/// Lowercase hex of `bytes`.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// One actor event: address, native actor id, event name and tool call id
/// (empty for events without one).
type ActorEvent = (String, String, &'static str, String);

/// Largest tick of one run: the low half of a generation or cookie version.
const CLOCK_LIMIT: u64 = u32::MAX as u64;

/// Bounded in-memory pull bookkeeping; never persisted, never holds item text.
#[derive(Default)]
struct Memory {
    /// Plans waiting for their hooks.
    active: usize,
    /// Every actor event with a waiting plan.
    busy: HashSet<ActorEvent>,
    /// Planned tool calls in arrival order, for one-shot deduplication.
    seen_order: VecDeque<ActorEvent>,
    /// The same tool calls for lookup.
    seen: HashSet<ActorEvent>,
    /// Context generation by canonical address.
    addresses: HashMap<String, AddressMemory>,
    /// The durable run of this daemon start; zero without a deliver store.
    run: u64,
    /// Monotonic counter for generations, cookie versions and recency.
    clock: u64,
    /// Set once the clock can no longer advance: a generation could repeat,
    /// so nothing more is planned or written.
    exhausted: bool,
}

impl Memory {
    /// Advances the clock and returns it under this run, `(run << 32) | tick`,
    /// which stays within a signed 64-bit integer for any run the store issues.
    /// A spent clock marks the memory exhausted and repeats its last value.
    fn tick(&mut self) -> u64 {
        if self.clock >= CLOCK_LIMIT {
            self.exhausted = true;
        } else {
            self.clock += 1;
        }
        (self.run << 32) | self.clock
    }

    /// The memory of `address`, created at the current clock (evicting the least
    /// recently used address beyond the bound) and touched.
    fn address(&mut self, address: &str) -> &mut AddressMemory {
        let now = self.tick();
        if !self.addresses.contains_key(address) && self.addresses.len() >= MAX_ADDRESSES {
            let oldest = self
                .addresses
                .iter()
                .min_by_key(|(_, memory)| memory.used)
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                self.addresses.remove(&oldest);
            }
        }
        let memory = self
            .addresses
            .entry(address.to_owned())
            .or_insert_with(|| AddressMemory {
                generation: now,
                used: now,
                prompt: PushTurn::default(),
                tool: PushTurn::default(),
            });
        memory.used = now;
        memory
    }

    /// Remembers one planned tool call, forgetting the oldest beyond the bound.
    fn remember_call(&mut self, call: ActorEvent) {
        if self.seen_order.len() >= MAX_SEEN_CALLS
            && let Some(oldest) = self.seen_order.pop_front()
        {
            self.seen.remove(&oldest);
        }
        self.seen.insert(call.clone());
        self.seen_order.push_back(call);
    }
}

/// What Bridge remembers about one address.
struct AddressMemory {
    /// Context generation: the clock at first sight or at the last root
    /// `SessionStart`, whichever is later.
    generation: u64,
    /// Recency for eviction.
    used: u64,
    /// Push turns at `UserPromptSubmit`.
    prompt: PushTurn,
    /// Push turns at `PostToolUse`, counted apart because only this event
    /// takes urgent messages.
    tool: PushTurn,
}

/// When Push goes before the producers at one event of one address.
#[derive(Clone, Copy, Default)]
struct PushTurn {
    /// Deliver plans, of any event that may drain, since Push last had a whole
    /// reply at this event.
    plans: u8,
    /// Push took the last turn at this event, so the producers get the next.
    yielded: bool,
}

impl AddressMemory {
    /// The turn of `kind`, one of the two events that drain Push.
    fn turn(&mut self, kind: HookKind) -> &mut PushTurn {
        if kind == HookKind::PostToolUse {
            &mut self.tool
        } else {
            &mut self.prompt
        }
    }
}

/// One cookie write, applied by compare-and-set on what its plan read.
#[derive(Debug)]
pub(crate) struct Commit {
    /// Canonical address.
    address: String,
    /// Native actor id.
    actor: String,
    /// Producer name.
    producer: String,
    /// Cookie version read at planning; `None` when none was stored.
    read: Option<u64>,
    /// `Replace` or `Clear`; `Keep` is never committed.
    update: PullCookieUpdate,
    /// Binding epoch at planning.
    epoch: u64,
    /// Context generation at planning.
    generation: u64,
}

/// Daemon pull state: the immutable configuration, its cookie store and its
/// bounded memory.
pub(crate) struct PullState {
    /// The validated configuration.
    config: PullConfig,
    /// The daemon's store of deliver cookies; in a system worker, the store of
    /// its one account.
    custody: Arc<dyn Custody>,
    /// Deliver bookkeeping behind one short lock, never held across I/O or a
    /// store call.
    memory: Mutex<Memory>,
    /// Independent planning and context history for observational requests.
    shadow: Mutex<Memory>,
    /// System worker admission gate and full RPC window, when coordinator-routed.
    system: Option<SystemRoute>,
}

/// Host time a system plan keeps for a drain RPC of `rpc`.
fn drain_reserve_ms(rpc: Duration) -> u32 {
    u32::try_from(rpc.as_millis())
        .unwrap_or(u32::MAX)
        .saturating_add(SYSTEM_DRAIN_SLACK_MS)
}

/// Live system-worker admission and the full time required to start a drain RPC.
struct SystemRoute {
    /// True only when the worker and its coordinator link admit new plans.
    active: Box<dyn Fn() -> bool + Send + Sync>,
    /// The fixed worker RPC timeout, including coordinator processing.
    drain_budget: Duration,
}

impl PullState {
    /// Fresh state for `config` over the daemon's store. With a deliver
    /// generation configured it durably opens a new run first, and fails when
    /// that cannot be recorded.
    pub(crate) fn new(config: PullConfig, custody: Arc<dyn Custody>) -> Result<Self, String> {
        let run = if config.deliver.is_empty() {
            0
        } else {
            with_custody(custody.as_ref(), |storage| storage.begin_pull_run())
                .ok_or_else(|| "custody unavailable".to_string())?
                .map_err(|error| error.to_string())?
        };
        Ok(Self::build(config, custody, run))
    }

    /// `deliver` with any deliver generation, else `shadow` with any shadow
    /// generation, else `off`.
    pub(super) fn label(&self) -> &'static str {
        if !self.config.deliver.is_empty() {
            "deliver"
        } else if !self.config.shadow.is_empty() {
            "shadow"
        } else {
            "off"
        }
    }

    /// A state of `run` with empty memory.
    fn build(config: PullConfig, custody: Arc<dyn Custody>, run: u64) -> Self {
        let memory = || {
            Mutex::new(Memory {
                run,
                ..Memory::default()
            })
        };
        PullState {
            config,
            custody,
            memory: memory(),
            shadow: memory(),
            system: None,
        }
    }

    /// [`Self::new`] for a system account worker over that account's own store:
    /// it plans only while `active`, and reserves `drain_budget` for the
    /// coordinator RPC that drains Push.
    #[cfg(target_os = "linux")]
    pub(crate) fn system(
        config: PullConfig,
        custody: Arc<dyn Custody>,
        drain_budget: Duration,
        active: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<Self, String> {
        let mut state = Self::new(config, custody)?;
        state.system = Some(SystemRoute {
            active: Box::new(active),
            drain_budget,
        });
        Ok(state)
    }

    /// A state over its own in-memory store.
    #[cfg(test)]
    fn in_memory(config: PullConfig) -> Self {
        let storage = bridge_core::Storage::open_in_memory(bridge_core::Limits::new(64)).unwrap();
        Self::new(config, Arc::new(Mutex::new(storage))).unwrap()
    }

    /// Selects, loads and plans in the order `serve` does.
    #[cfg(test)]
    fn plan_now(
        &self,
        harness: Harness,
        admission: &HookAdmission,
        payload: &HookPayload,
        ask: PullAsk,
        epoch: u64,
    ) -> Option<Planned<'_>> {
        let (mode, _) = self.select(harness, admission, payload, ask)?;
        let stored = match mode {
            PullMode::Deliver => self.load_cookies(admission),
            PullMode::Shadow => Vec::new(),
        };
        self.plan(harness, admission, payload, ask, epoch, &stored)
    }

    /// The stored cookie rows of the admitted actor. A store that cannot be
    /// read yields none, so producers are asked again and their commits cannot
    /// overwrite a row they did not read.
    fn load_cookies(&self, admission: &HookAdmission) -> Vec<StoredPullCookie> {
        let address = admission.address.to_canonical_string();
        let loaded = with_custody(self.custody.as_ref(), |storage| {
            storage.pull_cookies(&address, &admission.native_id)
        });
        match loaded {
            Some(Ok(rows)) => rows,
            _ => {
                log_event("warn", "pull_store_unavailable", &[("code", "read")]);
                Vec::new()
            }
        }
    }

    /// The memory for one mode, isolated from the other mode's slots and
    /// generations.
    fn mode_memory(&self, mode: PullMode) -> MutexGuard<'_, Memory> {
        match mode {
            PullMode::Deliver => self.memory(),
            PullMode::Shadow => self.shadow.lock().unwrap_or_else(PoisonError::into_inner),
        }
    }

    /// The host time less its margin, before the protocol or RPC caps.
    fn event_ceiling(&self, harness: Harness, kind: HookKind) -> Option<u32> {
        self.config
            .events
            .get(harness.as_str())?
            .iter()
            .find_map(|(event, ceiling)| (*event == kind).then_some(*ceiling))
    }

    /// Whether this channel can start another plan.
    fn active(&self) -> bool {
        self.system.as_ref().is_none_or(|system| (system.active)())
    }

    /// The native host deadline for an exchanged system shadow plan, accounting for time
    /// spent on this connection and earlier busy retries. Reserve a margin for
    /// writing the response and for time before the initial connection.
    fn shadow_window(
        &self,
        harness: Harness,
        kind: HookKind,
        ask: PullAsk,
    ) -> Option<ShadowWindow> {
        if !self.config.shadow.contains(&ask.offer.generation) {
            return None;
        }
        let drain_budget = self.system.as_ref()?.drain_budget;
        let ceiling = self.event_ceiling(harness, kind)?;
        let extra = u64::from(HOST_MARGIN_MS - SHADOW_REPLY_MARGIN_MS);
        let reply_by = ask.accepted
            + Duration::from_millis(u64::from(ceiling) + extra)
                .saturating_sub(Duration::from_millis(ask.offer.spent_ms.unwrap_or(0)));
        Some(ShadowWindow {
            reply_by,
            drain_budget,
        })
    }

    /// Whether Push goes before `producers` at this hook: it may drain, its
    /// harness limits the reply, [`PUSH_TURN_AFTER`] deliver plans went first,
    /// the producers ran since the last such turn at this event, and each of
    /// them offers its text again.
    fn push_turn(
        &self,
        harness: Harness,
        admission: &HookAdmission,
        producers: &[&Producer],
    ) -> bool {
        admission.drain.is_some()
            && hook_context_bytes(harness).is_some()
            && producers
                .iter()
                .all(|producer| producer.repeats(admission.kind))
            && self
                .memory()
                .addresses
                .get_mut(&admission.address.to_canonical_string())
                .map(|address| *address.turn(admission.kind))
                .is_some_and(|turn| turn.plans >= PUSH_TURN_AFTER && !turn.yielded)
    }

    /// Counts a deliver plan sent to a hook that may drain Push.
    fn plan_sent(&self, admission: &HookAdmission) {
        if admission.drain.is_none() {
            return;
        }
        let mut memory = self.memory();
        let address = memory.address(&admission.address.to_canonical_string());
        for turn in [&mut address.prompt, &mut address.tool] {
            turn.plans = turn.plans.saturating_add(1);
        }
        address.turn(admission.kind).yielded = false;
    }

    /// Restarts the count after a Push drain that had the whole reply. A tool
    /// boundary takes every kind of queued message, a prompt no urgent one.
    /// `first`: the frames took the producers' turn.
    fn push_served(&self, admission: &HookAdmission, first: bool) {
        let mut memory = self.memory();
        let key = admission.address.to_canonical_string();
        let Some(address) = memory.addresses.get_mut(&key) else {
            return;
        };
        address.prompt.plans = 0;
        if admission.kind == HookKind::PostToolUse {
            address.tool.plans = 0;
        }
        address.turn(admission.kind).yielded |= first;
    }

    /// The memory; a poisoned lock still guards consistent bounded data.
    fn memory(&self) -> MutexGuard<'_, Memory> {
        self.memory.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records a root `SessionStart` (any source) as a context replacement, so no
    /// earlier cookie of its address reports the same context again.
    pub(crate) fn observe(&self, admission: &HookAdmission) {
        if admission.kind == HookKind::SessionStart && admission.role == ActorRole::Root {
            let address = admission.address.to_canonical_string();
            for mode in [PullMode::Deliver, PullMode::Shadow] {
                let mut memory = self.mode_memory(mode);
                let generation = memory.tick();
                memory.address(&address).generation = generation;
            }
        }
    }

    /// The mode and producers of one admitted hook, in plan order, or `None`
    /// when the offer's generation is not configured, a root payload marks a
    /// child context, planning is inactive or the harness, event, role or tool
    /// has no producer.
    fn select(
        &self,
        harness: Harness,
        admission: &HookAdmission,
        payload: &HookPayload,
        ask: PullAsk,
    ) -> Option<(PullMode, Vec<&Producer>)> {
        if admission.role == ActorRole::Root && ask.child_marked {
            log_event("warn", "pull_skipped", &[("code", "child_marker_mismatch")]);
            return None;
        }
        let mode = if self.config.deliver.contains(&ask.offer.generation) {
            PullMode::Deliver
        } else if self.config.shadow.contains(&ask.offer.generation) {
            PullMode::Shadow
        } else {
            log_event("warn", "pull_skipped", &[("code", "generation_mismatch")]);
            return None;
        };
        if !self.active() {
            return None;
        }
        self.event_ceiling(harness, admission.kind)?;
        let root = admission.role == ActorRole::Root;
        let selected: Vec<&Producer> = self
            .config
            .producers
            .iter()
            .filter(|producer| {
                producer.serves(
                    harness.as_str(),
                    admission.kind,
                    root,
                    payload.tool_name.as_deref(),
                )
                    // The hook fills reserved selectors only for a nonblank
                    // call id and refuses the whole plan otherwise.
                    && (producer.projection.is_none()
                        || payload
                            .tool_use_id
                            .as_deref()
                            .is_some_and(|call| !call.trim().is_empty()))
            })
            .take(MAX_PLAN_PULLS)
            .collect();
        (!selected.is_empty()).then_some((mode, selected))
    }

    /// Plans pull for one admitted hook whose binding grants inject at `epoch`,
    /// or returns `None` to serve the hook as without pull: the offer's
    /// generation is not configured, the harness, event, role or tool has no
    /// producer, a tool event lacks its call id, less than the shortest plan
    /// is left of the event's ceiling since accept and after the offer's
    /// reported `spent_ms` (which only ever shrinks a plan), the plan capacity is
    /// exhausted, the same actor event already waits, or the tool call was
    /// planned before. A root admission whose payload marks a child context
    /// gets no plan, so a child session never reaches a root-only producer.
    /// A projecting (`search_v1` or `run_bind_v1`) producer is planned only
    /// with a nonblank call id, and its entry names the reserved selectors of
    /// the current tool. Payload content is never compared. `stored` holds the
    /// actor's cookie rows loaded before this call (none for a shadow plan).
    pub(crate) fn plan(
        &self,
        harness: Harness,
        admission: &HookAdmission,
        payload: &HookPayload,
        ask: PullAsk,
        epoch: u64,
        stored: &[StoredPullCookie],
    ) -> Option<Planned<'_>> {
        let (mode, selected) = self.select(harness, admission, payload, ask)?;
        let harness_name = harness.as_str();
        let ceiling = self.event_ceiling(harness, admission.kind)?;
        let route = self.system.as_ref().filter(|_| admission.drain.is_some());
        let drain_budget = route.map_or(Duration::ZERO, |system| system.drain_budget);
        let drain_ms = route.map_or(0, |system| drain_reserve_ms(system.drain_budget));
        let ceiling = ceiling.saturating_sub(drain_ms).min(MAX_PULL_DEADLINE_MS);
        let root = admission.role == ActorRole::Root;
        // A tool event without its call id cannot be deduplicated, and its
        // one-shot texts must never repeat.
        let call = if is_tool_event(admission.kind) {
            payload.tool_use_id.clone()?
        } else {
            String::new()
        };
        // The host timeout already ran during admission and, on a busy retry,
        // on the refused connections before it (reported once, up to this
        // connection, so no interval counts twice): the runs get only what is
        // left of the ceiling, and a nearly spent hook is served without pull
        // (before its slot or tool call is taken).
        let spent = Duration::from_millis(ask.offer.spent_ms.unwrap_or(0));
        let elapsed = ask.accepted.elapsed().saturating_add(spent);
        let budget = ceiling.saturating_sub(u32::try_from(elapsed.as_millis()).unwrap_or(u32::MAX));
        if budget < MIN_PLAN_MS {
            log_event("warn", "pull_skipped", &[("code", "budget_elapsed")]);
            return None;
        }
        let event_key = format!("ev-{}", hex(&crate::os::random_bytes().ok()?[..8]));
        let address = admission.address.to_canonical_string();
        let event = admission.kind.as_str();
        let slot = self.take_slot(
            mode,
            (address.clone(), admission.native_id.clone(), event, call),
        )?;
        let mut pulls = Vec::new();
        let mut versions = Vec::new();
        let mut memory = self.mode_memory(mode);
        let generation = memory.address(&address).generation;
        let exhausted = memory.exhausted;
        drop(memory);
        if exhausted {
            log_event("warn", "pull_skipped", &[("code", "clock_exhausted")]);
            return None;
        }
        for producer in selected {
            let row = stored.iter().find(|row| row.producer == producer.name);
            // A tombstone or an invalid row reads as no cookie but keeps its
            // version for the compare-and-set.
            let cookie = row
                .and_then(|row| row.cookie.as_deref())
                .and_then(|text| PullCookie::new(text).ok());
            let request = PullRequestV1 {
                protocol: PullProtocol::V1,
                request_id: format!("{event_key}:{}", producer.name),
                mode,
                deadline_ms: producer.deadline_ms.min(budget),
                max_bytes: producer.max_bytes,
                event: PullEvent {
                    name: event.into(),
                    source: payload.source.clone().filter(|source| label_ok(source)),
                },
                actor: PullActor {
                    address: address.clone(),
                    harness: harness_name.into(),
                    role: if root { "root" } else { "child" }.into(),
                    context_gen: generation,
                },
                last_delivered: row.zip(cookie).map(|(row, cookie)| PullLastDelivered {
                    cookie: Some(cookie),
                    same_context: row.epoch == epoch && row.generation == generation,
                }),
                native: serde_json::Map::new(),
            };
            if request.validate().is_ok() {
                versions.push(row.map(|row| row.version));
                pulls.push(PlannedPull {
                    producer: producer.name.clone(),
                    argv: producer.argv[harness_name].clone(),
                    fields: producer.plan_fields(harness, root, payload.tool_name.as_deref()),
                    request,
                });
            }
        }
        let deadline_ms = pulls.iter().map(|pull| pull.request.deadline_ms).max()?;
        Some(Planned {
            slot,
            plan: PullPlan {
                event_key,
                deadline_ms,
                pulls,
            },
            versions,
            mode,
            address,
            actor: admission.native_id.clone(),
            session_digest: sha256_hex(payload.session_id.as_bytes()),
            tool_digest: payload
                .tool_use_id
                .as_deref()
                .filter(|_| is_tool_event(admission.kind))
                .map_or_else(|| "none".into(), |call| sha256_hex(call.as_bytes())),
            harness,
            event,
            generation,
            epoch,
            budget_end: ask.accepted
                + Duration::from_millis(u64::from(ceiling)).saturating_sub(spent),
            // Shadow drains Push in its own host window (`ShadowWindow`).
            drain_reserve: match mode {
                PullMode::Deliver => Duration::from_millis(u64::from(drain_ms)),
                PullMode::Shadow => Duration::ZERO,
            },
            drain_budget,
        })
    }

    /// Takes a plan slot for one actor event, or refuses (logged, value-free):
    /// at capacity, while the same actor event already waits for its hook, or
    /// for a tool call planned before.
    fn take_slot(&self, mode: PullMode, key: ActorEvent) -> Option<Slot<'_>> {
        let mut memory = self.mode_memory(mode);
        let refusal = if memory.active >= MAX_ACTIVE_PLANS {
            Some("pull_capacity")
        } else if memory.busy.contains(&key) || memory.seen.contains(&key) {
            Some("duplicate")
        } else {
            None
        };
        if let Some(code) = refusal {
            drop(memory);
            log_event("info", "pull_skipped", &[("code", code)]);
            return None;
        }
        if !key.3.is_empty() {
            memory.remember_call(key.clone());
        }
        memory.busy.insert(key.clone());
        memory.active += 1;
        Some(Slot {
            state: self,
            mode,
            key: Some(key),
        })
    }

    /// Writes cookies by compare-and-set: each only while the binding epoch
    /// (`current_epoch`, read now), the address's context generation and the
    /// stored row's version are still those its plan read. A conflict leaves
    /// the stored cookie as it is, so the producer answers again later; so does
    /// a store that cannot be written. All `commits` are of one address. The
    /// memory lock is released before the store is used, and each row keeps the
    /// epoch and generation it was earned in, so a late write never reports the
    /// same context.
    pub(crate) fn commit(&self, commits: Vec<Commit>, current_epoch: Option<u64>) {
        let total = commits.len();
        let mut address = None;
        let mut writes = Vec::with_capacity(total);
        let mut memory = self.memory();
        for commit in commits {
            let version = memory.tick();
            let current = !memory.exhausted
                && current_epoch == Some(commit.epoch)
                && memory
                    .addresses
                    .get(&commit.address)
                    .is_some_and(|entry| entry.generation == commit.generation);
            if !current {
                continue;
            }
            let cookie = match commit.update {
                PullCookieUpdate::Replace(cookie) => Some(cookie.as_str().to_owned()),
                PullCookieUpdate::Clear => None,
                PullCookieUpdate::Keep => continue,
            };
            address = Some(commit.address);
            writes.push(PullCookieWrite {
                actor: commit.actor,
                producer: commit.producer,
                read: commit.read,
                cookie,
                epoch: commit.epoch,
                generation: commit.generation,
                version,
            });
        }
        drop(memory);
        let mut conflicts = total - writes.len();
        if let Some(address) = address {
            let written = with_custody(self.custody.as_ref(), |storage| {
                storage.commit_pull_cookies(&address, &writes)
            });
            match written {
                Some(Ok(refused)) => conflicts += refused,
                _ => log_event("warn", "pull_store_unavailable", &[("code", "write")]),
            }
        }
        if conflicts > 0 {
            log_event(
                "info",
                "pull_cookie_conflict",
                &[("count", &conflicts.to_string())],
            );
        }
    }
}

/// A taken plan slot; dropping it frees the slot and its actor-event guard.
struct Slot<'a> {
    /// The owning state.
    state: &'a PullState,
    /// The bookkeeping mode for this event.
    mode: PullMode,
    /// The guarded actor event.
    key: Option<ActorEvent>,
}

impl Drop for Slot<'_> {
    /// Releases the slot however the exchange ended.
    fn drop(&mut self) {
        let mut memory = self.state.mode_memory(self.mode);
        memory.active = memory.active.saturating_sub(1);
        if let Some(key) = self.key.take() {
            memory.busy.remove(&key);
        }
    }
}

/// A plan waiting for its hook.
pub(crate) struct Planned<'a> {
    /// Released when the exchange ends.
    slot: Slot<'a>,
    /// The plan sent to the hook.
    plan: PullPlan,
    /// Cookie version read for each planned pull.
    versions: Vec<Option<u64>>,
    /// SHA-256 of the native session id, for the result log line.
    session_digest: String,
    /// SHA-256 of a tool event's call id, else `none`, for the result log line.
    tool_digest: String,
    /// Deliver or shadow.
    mode: PullMode,
    /// Canonical address.
    address: String,
    /// Native actor id.
    actor: String,
    /// The hook's harness.
    harness: Harness,
    /// Event name, for diagnostics.
    event: &'static str,
    /// Context generation the requests carried.
    generation: u64,
    /// Binding inject epoch at planning.
    epoch: u64,
    /// Latest end of the runs: the accept time plus the event's ceiling, so
    /// the host margin stays for the reply.
    budget_end: Instant,
    /// Host time a system deliver plan kept out of its budget for the drain
    /// RPC, which the reply may still use; zero otherwise.
    drain_reserve: Duration,
    /// Full time of that drain RPC; zero when the drain is local.
    drain_budget: Duration,
}

impl Planned<'_> {
    /// The plan as sent.
    #[cfg(test)]
    fn plan(&self) -> &PullPlan {
        &self.plan
    }

    /// The latest timely completion: the budget end plus [`REPORT_MARGIN_MS`].
    fn report_by(&self) -> Instant {
        self.budget_end + Duration::from_millis(REPORT_MARGIN_MS)
    }

    /// The latest safe start of the hook's reply: [`Self::report_by`] plus the
    /// time reserved for the drain RPC, so the reply keeps the host margin.
    fn reply_by(&self) -> Instant {
        self.report_by() + self.drain_reserve
    }

    /// Sends the plan and reads its `pull_complete`, then checks every result
    /// against its own request and assembles the deliverable items.
    /// Runs a standalone exchange for tests that exercise the Pull result directly.
    #[cfg(test)]
    pub(crate) fn exchange(
        self,
        reader: &mut BufReader<UnixStream>,
        writer: &mut UnixStream,
        current_epoch: impl FnOnce() -> Option<u64>,
    ) -> Option<Pulled> {
        self.write_plan(writer).ok()?;
        let mut received = Received::default();
        let pulled = self.receive_completion(reader, current_epoch, &mut received)?;
        Some(pulled.accepted(received.completion))
    }

    /// Sends the plan on the admitted hook connection.
    fn write_plan(&self, writer: &mut UnixStream) -> std::io::Result<()> {
        let mut line = serde_json::to_vec(&PlanReply::PullPlan(self.plan.clone()))
            .map_err(std::io::Error::other)?;
        line.push(b'\n');
        writer.write_all(&line)?;
        writer.flush()
    }

    /// Reads the completion and records in `received` whether a whole line was
    /// consumed and, once it is valid and timely, the accepted line itself.
    /// `current_epoch` reads the binding's inject epoch after the wait, without
    /// any lock held before.
    ///
    /// The completion is due [`REPORT_MARGIN_MS`] after the plan deadline,
    /// counted from sending and never past the plan's budget end. Its arrival,
    /// taken when the full line is in and before any registry access, decides
    /// whether it is late; a later one is still read for
    /// [`PULL_COMPLETE_GRACE_MS`], but it is stale. After the epoch read, which
    /// may wait for a busy registry, the hook must still be connected and the
    /// reply must still be able to start by [`Self::reply_by`].
    ///
    /// `None` (nothing delivered, no cookie written): the hook did not complete
    /// the plan by its due time (write failure, EOF, timeout, a late or
    /// malformed line, a foreign key, an unknown or repeated producer), it
    /// left, or the safe reply time ran out during the epoch read.
    fn receive_completion(
        self,
        reader: &mut BufReader<UnixStream>,
        current_epoch: impl FnOnce() -> Option<u64>,
        received: &mut Received,
    ) -> Option<Pulled> {
        let report = Duration::from_millis(REPORT_MARGIN_MS);
        let reply_by = self.reply_by();
        let deadline = Instant::now() + Duration::from_millis(u64::from(self.plan.deadline_ms));
        let due = (deadline + report).min(self.report_by());
        let wait = (due + Duration::from_millis(PULL_COMPLETE_GRACE_MS))
            .saturating_duration_since(Instant::now());
        let line = read_line(reader, wait);
        let arrived = Instant::now();
        received.line = line.is_some();
        let accepted = line.and_then(|line| {
            let results = match serde_json::from_str::<ChannelRequest>(&line).ok()? {
                ChannelRequest::PullComplete { event_key, results }
                    if event_key == self.plan.event_key =>
                {
                    self.by_producer(results)?
                }
                _ => return None,
            };
            Some((line, results))
        });
        let Some((line, results)) = accepted else {
            return self.abandon("incomplete");
        };
        // A late completion's reply could outlive the host's hook timeout;
        // registry contention after a timely one never makes it late.
        if arrived > due {
            return self.abandon("late");
        }
        received.completion = Some(Completion(line));
        let epoch = current_epoch();
        // A client that left can confirm nothing, and a reply started after
        // `reply_by` could outlive the host's hook timeout: reserving push
        // frames then would only make them unknown outcomes.
        if client_gone(reader) {
            return self.abandon("client_gone");
        }
        if Instant::now() > reply_by {
            return self.abandon("budget_spent");
        }
        Some(self.assemble(results, epoch))
    }

    /// Rechecks the peer and authority before sending an already prepared plan.
    /// Positive departure evidence ends the hook without reserving Push.
    fn serve(
        self,
        reader: &mut BufReader<UnixStream>,
        writer: &mut UnixStream,
        current_epoch: impl Fn() -> Option<u64>,
        shadow: Option<ShadowWindow>,
    ) -> Step {
        if client_gone(reader) {
            return Step::Abandoned;
        }
        if current_epoch().is_none() {
            return Step::Plain;
        }
        self.exchange_step(reader, writer, current_epoch, shadow)
    }

    /// Selects the reply path after sending a plan. System shadow requires a
    /// whole completion line before Push can use the host window.
    fn exchange_step(
        self,
        reader: &mut BufReader<UnixStream>,
        writer: &mut UnixStream,
        current_epoch: impl FnOnce() -> Option<u64>,
        shadow: Option<ShadowWindow>,
    ) -> Step {
        if self.write_plan(writer).is_err() {
            self.abandon("incomplete");
            return Step::Abandoned;
        }
        let mut received = Received::default();
        let mut check_epoch = Some(current_epoch);
        let mut observed_epoch = None;
        let result = self.receive_completion(
            reader,
            || {
                let epoch = check_epoch.take().and_then(|check| check());
                observed_epoch = Some(epoch);
                epoch
            },
            &mut received,
        );
        match shadow {
            Some(_) if !received.line => Step::Abandoned,
            Some(_)
                if observed_epoch
                    .unwrap_or_else(|| check_epoch.and_then(|check| check()))
                    .is_none() =>
            {
                Step::Held
            }
            Some(window) => Step::Shadow(window, received.completion),
            None => result.map_or(Step::Abandoned, |pulled| {
                Step::Pulled(pulled.accepted(received.completion))
            }),
        }
    }

    /// Logs, value-free, why the plan delivers nothing; dropping the plan then
    /// releases its slot.
    fn abandon(&self, code: &str) -> Option<Pulled> {
        log_event(
            "warn",
            "pull_abandoned",
            &[("hook_event", self.event), ("code", code)],
        );
        None
    }

    /// Orders `results` like the planned pulls; `None` for an unknown or
    /// repeated producer. A missing result stays `None` (a failed run).
    fn by_producer(&self, results: Vec<PullResult>) -> Option<Vec<Option<PullResult>>> {
        let mut ordered: Vec<Option<PullResult>> = self.plan.pulls.iter().map(|_| None).collect();
        for result in results {
            let index = self
                .plan
                .pulls
                .iter()
                .position(|pull| pull.producer == result.producer)?;
            if ordered[index].replace(result).is_some() {
                return None;
            }
        }
        Some(ordered)
    }

    /// Assembles deliverable items in plan order and logs one value-free line
    /// per producer. Delivers only in deliver mode with the binding still at
    /// the planning epoch, a valid `ok` reply and room for all its items in the
    /// event budget and, with their separators, in the harness's hook reply; an `empty` reply's cookie is committed at once. The
    /// result keeps the plan's safe reply start.
    fn assemble(self, results: Vec<Option<PullResult>>, current_epoch: Option<u64>) -> Pulled {
        let deliver = self.mode == PullMode::Deliver;
        let fresh = current_epoch == Some(self.epoch);
        let budget = self.slot.state.config.budget as usize;
        let ceiling = hook_context_bytes(self.harness).unwrap_or(usize::MAX);
        let mode = if deliver { "deliver" } else { "shadow" };
        let (mut text, mut used) = (String::new(), 0);
        let (mut pending, mut immediate) = (Vec::new(), Vec::new());
        for ((pull, read), result) in self.plan.pulls.iter().zip(&self.versions).zip(results) {
            let ms = result.as_ref().map_or(0, |result| result.ms);
            let reply = match &result {
                None => Err("missing"),
                Some(PullResult {
                    reply: Some(reply),
                    failure: None,
                    ..
                }) => reply
                    .validate_for(&pull.request)
                    .map(|()| reply)
                    .map_err(|_| "reply_invalid"),
                Some(PullResult {
                    reply: None,
                    failure: Some(failure),
                    ..
                }) => Err(failure.code()),
                Some(_) => Err("reply_invalid"),
            };
            let commit = |update: &PullCookieUpdate| {
                (!update.is_keep()).then(|| Commit {
                    address: self.address.clone(),
                    actor: self.actor.clone(),
                    producer: pull.producer.clone(),
                    read: *read,
                    update: update.clone(),
                    epoch: self.epoch,
                    generation: self.generation,
                })
            };
            let bytes = reply.as_ref().map_or(0, |reply| reply.text_bytes());
            let items = reply.as_ref().map_or(0, |reply| reply.items.len());
            // One blank line before each item but the reply's first.
            let separators = 2 * items.saturating_sub(usize::from(text.is_empty()));
            // What `scripts/pull-shadow-report.py` compares with the text a
            // direct hook injected: trailing whitespace is not part of it.
            let digests = reply.as_ref().map_or_else(
                |_| Vec::new(),
                |reply| {
                    reply
                        .items
                        .iter()
                        .map(|item| sha256_hex(item.text.as_str().trim_end().as_bytes()))
                        .collect()
                },
            );
            let digests = if digests.is_empty() {
                "none".into()
            } else {
                digests.join(",")
            };
            let code = match reply {
                Err(code) => code,
                Ok(reply) if reply.status == PullStatus::Unavailable => "unavailable",
                Ok(reply) if !deliver => {
                    if reply.status == PullStatus::Ok {
                        "ok"
                    } else {
                        "empty"
                    }
                }
                Ok(_) if !fresh => "stale_epoch",
                Ok(reply) if reply.status == PullStatus::Empty => {
                    immediate.extend(commit(&reply.cookie));
                    "empty"
                }
                Ok(_) if used + bytes > budget || text.len() + bytes + separators > ceiling => {
                    "dropped_budget"
                }
                Ok(reply) => {
                    used += bytes;
                    for item in &reply.items {
                        if !text.is_empty() {
                            text.push_str("\n\n");
                        }
                        text.push_str(item.text.as_str());
                    }
                    pending.extend(commit(&reply.cookie));
                    "ok"
                }
            };
            log_event(
                "info",
                "pull_result",
                &[
                    ("producer", &pull.producer),
                    ("hook_event", self.event),
                    ("harness", self.harness.as_str()),
                    ("mode", mode),
                    ("code", code),
                    ("ms", &ms.to_string()),
                    ("bytes", &bytes.to_string()),
                    ("session_digest", &self.session_digest),
                    ("tool_use_digest", &self.tool_digest),
                    ("item_digests", &digests),
                ],
            );
        }
        if !immediate.is_empty() {
            self.slot.state.commit(immediate, current_epoch);
        }
        Pulled {
            text,
            pending,
            reply_by: self.reply_by(),
            drain_budget: self.drain_budget,
            completion: None,
        }
    }
}

/// What the completion read took from the hook connection.
#[derive(Default)]
struct Received {
    /// A whole line arrived.
    line: bool,
    /// That line, once accepted as a valid and timely completion of the plan.
    completion: Option<Completion>,
}

/// The exact bytes, newline included, of the one `pull_complete` line a plan
/// accepted on its hook connection. It is bounded by the channel's request
/// size, lives only as long as that connection's reply, and is never logged
/// or stored.
pub(super) struct Completion(String);

impl Completion {
    /// Whether `line` repeats the accepted completion byte for byte.
    pub(super) fn repeated_by(&self, line: &str) -> bool {
        self.0 == line
    }
}

/// Pull context validated for one hook reply, the cookie writes that wait for
/// that reply's matching `flushed`, and the latest safe start of that reply.
pub(crate) struct Pulled {
    /// Item texts in delivery order, separated by blank lines.
    text: String,
    /// Cookie writes of the delivered producers.
    pending: Vec<Commit>,
    /// The plan's safe reply start: a reply started later could outlive the
    /// host's hook timeout.
    reply_by: Instant,
    /// Full time of a coordinator drain RPC; zero when the drain is local.
    drain_budget: Duration,
    /// The accepted completion line, whose repeats the confirmation read
    /// consumes.
    completion: Option<Completion>,
}

impl Pulled {
    /// This result with the completion line it was accepted from.
    fn accepted(self, completion: Option<Completion>) -> Self {
        Self { completion, ..self }
    }

    /// The accepted completion line, whose repeats the confirmation read
    /// consumes.
    pub(super) fn completion(&self) -> Option<&Completion> {
        self.completion.as_ref()
    }

    /// The assembled item text; empty when nothing is delivered.
    pub(crate) fn text(&self) -> &str {
        &self.text
    }

    /// Whether a reply starting now would start after the plan's safe reply
    /// time, so the host could end the hook before it prints and confirms.
    /// The hook then gets no reply carrying these items or push frames.
    pub(crate) fn reply_late(&self) -> bool {
        Instant::now() > self.reply_by
    }

    /// Whether draining Push now still leaves the reply its safe start even if
    /// the coordinator RPC takes its full time; always true for a local drain.
    pub(crate) fn can_drain(&self) -> bool {
        self.drain_budget.is_zero() || Instant::now() + self.drain_budget < self.reply_by
    }

    /// Hook reply bytes to keep from push frames: the text and the separator
    /// before push, escaped twice (each JSON escape at most doubles text whose
    /// only controls are tab, LF and CR) the way core measures a push frame.
    pub(crate) fn reserved_wire_bytes(&self) -> usize {
        if self.text.is_empty() {
            0
        } else {
            (2 * (self.text.len() + 2) + 2) * 2
        }
    }
}

/// Time left to perform ordinary Push after sending a system shadow plan.
#[derive(Clone, Copy)]
pub(super) struct ShadowWindow {
    /// Latest safe start of the reply on the native hook connection.
    reply_by: Instant,
    /// Full time needed for the drain, including its unchanged RPC timeout.
    drain_budget: Duration,
}

impl ShadowWindow {
    /// Whether Push can still start while preserving its full drain budget.
    pub(super) fn can_drain(self) -> bool {
        Instant::now() + self.drain_budget < self.reply_by
    }

    /// Whether a reserved reply would now outlive the native hook's safe window.
    pub(super) fn reply_late(self) -> bool {
        Instant::now() >= self.reply_by
    }
}

/// What the pull part of one hook decided.
pub(super) enum Step {
    /// No plan: serve the hook exactly as without pull.
    Plain,
    /// Push had its turn before the producers: hand out these reserved frames
    /// alone. No producer runs.
    PushFirst(Vec<(DeliveryRef, AttemptRecord)>),
    /// The plan completed; deliver its items ahead of push if the reply still
    /// starts by the plan's safe reply time.
    Pulled(Pulled),
    /// After a complete system shadow response line, Push can use the host
    /// window. Carries the line when it was an accepted completion.
    Shadow(ShadowWindow, Option<Completion>),
    /// The exchanged system plan lost its inject fence or active worker link.
    Held,
    /// The hook did not complete its plan in time, or left: reply `ok`, reserve
    /// no push frame and write no cookie.
    Abandoned,
}

/// Drains Push before planning, on its turn ([`PullState::push_turn`]), with the
/// whole reply and under the same checks as a hook without Pull. `None` when no
/// message is eligible: the hook is then planned as usual, with what the drain
/// left of its time.
fn push_first(
    state: &ChannelState,
    pull: &PullState,
    admission: &HookAdmission,
    reader: &mut BufReader<UnixStream>,
) -> Option<Step> {
    let attestation = admission.drain.as_ref()?;
    if !system_drain_allowed(state, admission, attestation.endpoint_epoch()) {
        return Some(Step::Held);
    }
    if client_gone(reader) {
        return Some(Step::Abandoned);
    }
    let tool_boundary = admission.kind == HookKind::PostToolUse;
    let now = bridge_core::service::current_unix_millis();
    match state
        .delivery
        .drain_hook(attestation, now, &state.timing, tool_boundary)
    {
        Ok(selection) => {
            let frames = selection.into_frames();
            if frames.is_empty() {
                pull.push_served(admission, false);
                return None;
            }
            log_event(
                "info",
                "pull_skipped",
                &[
                    ("hook_event", admission.kind.as_str()),
                    ("code", "push_turn"),
                ],
            );
            Some(Step::PushFirst(frames))
        }
        Err(_) => {
            log_event("warn", "drain_refused", &[]);
            None
        }
    }
}

/// Restarts the count of plans ahead of Push once a drain with the whole reply
/// ended: nothing was eligible, or its frames left. `first` as in
/// [`PullState::push_served`].
pub(super) fn push_served(state: &ChannelState, admission: &HookAdmission, first: bool) {
    if let Some(pull) = state.pull.as_deref() {
        pull.push_served(admission, first);
    }
}

/// Runs the pull part of one admitted hook on its connection: plans when the configuration, the offer and the binding's
/// inject capability allow it, and exchanges the plan, unless Push takes its
/// turn first. Holds no registry or storage lock while it waits.
pub(super) fn serve(
    state: &ChannelState,
    harness: Harness,
    admission: &HookAdmission,
    payload: &HookPayload,
    offer: Option<(PullAsk, Option<u64>)>,
    reader: &mut BufReader<UnixStream>,
    writer: &mut UnixStream,
) -> Step {
    let Some(pull) = state.pull.as_deref() else {
        return Step::Plain;
    };
    let Some((ask, admitted_epoch @ Some(_))) = offer else {
        return Step::Plain;
    };
    // The store is read between the two registry locks, never under one.
    let Some((mode, producers)) = pull.select(harness, admission, payload, ask) else {
        return Step::Plain;
    };
    if mode == PullMode::Deliver
        && pull.push_turn(harness, admission, &producers)
        && let Some(step) = push_first(state, pull, admission, reader)
    {
        return step;
    }
    let stored = match mode {
        PullMode::Deliver => pull.load_cookies(admission),
        PullMode::Shadow => Vec::new(),
    };
    let registry = lock_registry(&state.registry);
    let Some(planned) = registry
        .current_inject_epoch(&admission.address, admitted_epoch)
        .and_then(|epoch| pull.plan(harness, admission, payload, ask, epoch, &stored))
    else {
        return Step::Plain;
    };
    drop(registry);
    if mode == PullMode::Deliver {
        pull.plan_sent(admission);
    }
    planned.serve(
        reader,
        writer,
        || {
            lock_registry(&state.registry)
                .current_inject_epoch(&admission.address, admitted_epoch)
                .filter(|_| pull.active())
        },
        pull.shadow_window(harness, admission.kind, ask),
    )
}

/// Rechecks the exact Push attestation on system channels with Pull. A held or
/// renewed binding and a fenced or disconnected worker cannot start an RPC.
pub(super) fn system_drain_allowed(
    state: &ChannelState,
    admission: &HookAdmission,
    epoch: u64,
) -> bool {
    let Some(pull) = state.pull.as_deref().filter(|pull| pull.system.is_some()) else {
        return true;
    };
    lock_registry(&state.registry)
        .current_inject_epoch(&admission.address, Some(epoch))
        .is_some()
        && pull.active()
}

/// Commits the cookies of a reply whose matching `flushed` was verified.
pub(super) fn commit_flushed(state: &ChannelState, admission: &HookAdmission, pulled: Pulled) {
    if let Some(pull) = state.pull.as_deref()
        && !pulled.pending.is_empty()
    {
        let epoch = lock_registry(&state.registry).inject_epoch(&admission.address);
        pull.commit(pulled.pending, epoch);
    }
}

#[cfg(test)]
mod tests {
    //! Daemon-side Pull: wire shapes and old-daemon compatibility, strict
    //! value-free configuration, executable trust, planning, the exchange's
    //! budget, deduplication, authority and cookie semantics over a socket pair,
    //! and the hook time budget with the push frames it protects.

    use super::super::{
        BUSY_CLASS, BUSY_CODE, Custody, DeliveryRef, DeliverySink, HookSelection, LateCustody,
        Limits, LocalDelivery, reply_hook, sha256_hex, write_response,
    };
    use super::*;
    use crate::client::{ChannelClient, HookRun};
    use crate::registry::{Registry, RegistryConfig};
    use bridge_core::dispatch::{Attestation, Capabilities, DispatchTiming, Lifecycle, Outcome};
    use bridge_core::recovery::{DeliveryState, EvidenceTier};
    use bridge_protocol::pull::{PullDiag, PullItem};
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

    /// A canonical root-owned system executable trusted for any user.
    fn system_executable() -> String {
        std::fs::canonicalize("/usr/bin/env")
            .unwrap()
            .to_string_lossy()
            .into_owned()
    }

    /// A configuration literal: memory (order 10, SS and UPS, cookie user),
    /// quota (order 30, UPS), nudge (order 40, PreToolUse on Grep, root and
    /// child) for both harnesses; deliver generation 12, shadow 11.
    fn config() -> PullConfig {
        let argv = |name: &str| {
            [Harness::CLAUDE_CODE, Harness::CODEX]
                .iter()
                .map(|harness| (harness.as_str().to_owned(), vec![format!("/bin/{name}")]))
                .collect::<BTreeMap<_, _>>()
        };
        let events = vec![
            (HookKind::SessionStart, 6500),
            (HookKind::UserPromptSubmit, 6500),
            (HookKind::PreToolUse, 3500),
            (HookKind::PostToolUse, 28_500),
        ];
        let producer = |name: &str, order, events: Vec<HookKind>, max_bytes| Producer {
            name: name.into(),
            order,
            events,
            root: true,
            child: false,
            tools: BTreeMap::new(),
            fields: vec!["session_id".into(), "cwd".into()],
            deadline_ms: 2500,
            max_bytes,
            argv: argv(name),
            projection: None,
            repeats: None,
        };
        let mut nudge = producer("nudge", 40, vec![HookKind::PreToolUse], 1024);
        nudge.child = true;
        nudge.tools = [Harness::CLAUDE_CODE, Harness::CODEX]
            .iter()
            .map(|harness| (harness.as_str().to_owned(), vec!["Grep".to_owned()]))
            .collect();
        PullConfig {
            deliver: [12].into(),
            shadow: [11].into(),
            budget: 24 * 1024,
            events: [Harness::CLAUDE_CODE, Harness::CODEX]
                .iter()
                .map(|harness| (harness.as_str().to_owned(), events.clone()))
                .collect(),
            producers: vec![
                producer(
                    "memory",
                    10,
                    vec![HookKind::SessionStart, HookKind::UserPromptSubmit],
                    16 * 1024,
                ),
                producer("quota", 30, vec![HookKind::UserPromptSubmit], 4096),
                nudge,
            ],
        }
    }

    /// An admitted Claude hook of `kind` by `actor` on session `s1`.
    fn admission(kind: HookKind, actor: &str) -> HookAdmission {
        HookAdmission {
            kind,
            address: bridge_core::NativeAddress::new(
                "host".to_owned(),
                Harness::CLAUDE_CODE,
                "store".to_owned(),
                "s1".to_owned(),
            )
            .unwrap(),
            role: if actor == "s1" {
                ActorRole::Root
            } else {
                ActorRole::Child
            },
            native_id: actor.into(),
            renewed: None,
            drain: None,
            token: None,
        }
    }

    /// A native payload for `kind`, with a tool call `call` of tool `Grep`.
    fn payload(kind: HookKind, call: Option<&str>) -> HookPayload {
        let mut value = serde_json::json!({
            "hook_event_name": kind.as_str(),
            "session_id": "s1",
            "source": "compact",
        });
        if let Some(call) = call {
            value["tool_use_id"] = call.into();
            value["tool_name"] = "Grep".into();
        }
        serde_json::from_value(value).unwrap()
    }

    /// The deliver offer.
    const OFFER: PullOffer = PullOffer {
        v: 1,
        generation: 12,
        spent_ms: None,
    };

    /// A deliver ask from a payload without child markers, accepted now.
    fn deliver() -> PullAsk {
        PullAsk {
            offer: OFFER,
            child_marked: false,
            accepted: Instant::now(),
        }
    }

    /// A reply for `pull` with `status`, one item per text and `cookie`.
    fn reply(
        pull: &PlannedPull,
        status: PullStatus,
        texts: &[&str],
        cookie: PullCookieUpdate,
    ) -> PullResult {
        let items = texts
            .iter()
            .map(|text| PullItem::new("test.item", *text).unwrap())
            .collect();
        PullResult {
            producer: pull.producer.clone(),
            ms: 7,
            reply: Some(PullReplyV1::for_request(
                &pull.request,
                status,
                items,
                cookie,
                PullDiag::new("ok", 3),
            )),
            failure: None,
        }
    }

    /// A cookie replacement.
    fn cookie(text: &str) -> PullCookieUpdate {
        PullCookieUpdate::Replace(PullCookie::new(text).unwrap())
    }

    /// Writes the `pull_complete` line of `plan` with `results`.
    fn complete(hook: &mut UnixStream, plan: &PullPlan, results: Vec<PullResult>) {
        let complete = ChannelRequest::PullComplete {
            event_key: plan.event_key.clone(),
            results,
        };
        let mut line = serde_json::to_vec(&complete).unwrap();
        line.push(b'\n');
        hook.write_all(&line).unwrap();
    }

    /// The next line the hook receives, decoded.
    fn received(hook: &mut BufReader<UnixStream>) -> HookReply {
        let mut line = String::new();
        std::io::BufRead::read_line(hook, &mut line).unwrap();
        decode_hook_reply(&line).unwrap()
    }

    /// Plays the hook for `planned` over a socket pair: decodes the plan, sends
    /// `respond`'s results and waits for its reply like a live hook (or closes
    /// at once when `respond` returns `None`), and returns the daemon's exchange
    /// result with `epoch` as the binding's epoch after it.
    fn play(
        planned: Planned<'_>,
        epoch: Option<u64>,
        respond: impl FnOnce(&PullPlan) -> Option<Vec<PullResult>> + Send + 'static,
    ) -> Option<Pulled> {
        let (daemon, hook) = UnixStream::pair().unwrap();
        let hook = std::thread::spawn(move || {
            let mut reader = BufReader::new(hook.try_clone().unwrap());
            let HookReply::Plan(plan) = received(&mut reader) else {
                panic!("expected a plan");
            };
            let mut hook = hook;
            if let Some(results) = respond(&plan) {
                complete(&mut hook, &plan, results);
                // Present until the daemon is done with the exchange.
                let _ = reader.read_to_end(&mut Vec::new());
            }
        });
        let mut writer = daemon.try_clone().unwrap();
        let mut reader = BufReader::new(daemon);
        let pulled = planned.exchange(&mut reader, &mut writer, || epoch);
        drop((reader, writer));
        hook.join().unwrap();
        pulled
    }

    /// The commits of a flushed reply, as the server applies them.
    fn flush(state: &PullState, pulled: Pulled, epoch: u64) {
        state.commit(pulled.pending, Some(epoch));
    }

    /// The pull hook line keeps `op: hook`, so a daemon without pull decodes a
    /// plain hook and ignores the offer; plan, completion and ordinary replies
    /// round-trip and are told apart.
    #[test]
    fn wire_shapes_stay_compatible() {
        let request = PullHookRequest {
            harness: Harness::CODEX,
            payload: serde_json::json!({"session_id": "s1"}),
            pull: OFFER,
        };
        let line = serde_json::to_string(&request).unwrap();
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["op"], "hook");
        assert!(matches!(
            serde_json::from_str::<ChannelRequest>(&line).unwrap(),
            ChannelRequest::Hook { .. }
        ));
        assert_eq!(offer_of(&value), Some(OFFER));
        let at = Instant::now();
        let marked = serde_json::json!({"payload": {"agent_transcript_path": "/t"}, "pull": {"v": 1, "gen": 12}});
        assert_eq!(
            ask_of(&marked, at),
            Some(PullAsk {
                offer: OFFER,
                child_marked: true,
                accepted: at,
            })
        );
        let unmarked =
            serde_json::json!({"payload": {"agent_id": null}, "pull": {"v": 1, "gen": 12}});
        let unmarked_ask = PullAsk {
            accepted: at,
            ..deliver()
        };
        assert_eq!(ask_of(&unmarked, at), Some(unmarked_ask));
        // Either marker alone, even malformed, marks a child; null marks nothing.
        for payload in [
            serde_json::json!({"agent_id": "a1"}),
            serde_json::json!({"agent_transcript_path": "/t"}),
            serde_json::json!({"agent_id": {}}),
            serde_json::json!({"agent_transcript_path": 7}),
        ] {
            let line = serde_json::json!({"payload": payload, "pull": {"v": 1, "gen": 12}});
            assert_eq!(
                ask_of(&line, at).map(|ask| ask.child_marked),
                Some(true),
                "{payload}"
            );
        }
        let nulls = serde_json::json!({"payload": {"agent_id": null, "agent_transcript_path": null}, "pull": {"v": 1, "gen": 12}});
        assert_eq!(ask_of(&nulls, at), Some(unmarked_ask));
        let plain = serde_json::json!({"op": "hook", "harness": "codex", "payload": {}});
        assert_eq!(offer_of(&plain), None);
        // A first offer keeps its shape; only a busy retry reports `spent_ms`,
        // any `u64` of it.
        assert_eq!(
            serde_json::to_value(OFFER).unwrap(),
            serde_json::json!({"v": 1, "gen": 12})
        );
        let retry = serde_json::json!({"pull": {"v": 1, "gen": 12, "spent_ms": u64::MAX}});
        let retried = PullOffer {
            spent_ms: Some(u64::MAX),
            ..OFFER
        };
        assert_eq!(offer_of(&retry), Some(retried));
        for invalid in [
            serde_json::json!({"pull": {"v": 2, "gen": 12}}),
            serde_json::json!({"pull": {"v": 1}}),
            serde_json::json!({"pull": {"v": 1, "gen": 12, "extra": true}}),
            serde_json::json!({"pull": {"v": 1, "gen": 12, "spent_ms": -1}}),
            serde_json::json!({"pull": {"v": 1, "gen": 12, "spent_ms": 1.5}}),
            serde_json::json!({"pull": {"v": 1, "gen": 12, "spent_ms": "2000"}}),
            serde_json::json!({"pull": {"v": 1, "gen": 12, "spent_ms": 18_446_744_073_709_551_616_f64}}),
        ] {
            assert_eq!(offer_of(&invalid), None);
        }
        let state = PullState::in_memory(config());
        let admission = admission(HookKind::UserPromptSubmit, "s1");
        let planned = state
            .plan_now(
                Harness::CLAUDE_CODE,
                &admission,
                &payload(HookKind::UserPromptSubmit, None),
                deliver(),
                3,
            )
            .unwrap();
        let line = serde_json::to_string(&PlanReply::PullPlan(planned.plan().clone())).unwrap();
        assert!(line.starts_with(r#"{"result":"pull_plan","#));
        assert!(matches!(
            decode_hook_reply(&line).unwrap(),
            HookReply::Plan(plan) if plan.pulls.len() == 2
        ));
        assert!(matches!(
            decode_hook_reply(r#"{"result":"ok"}"#).unwrap(),
            HookReply::Channel(ChannelResponse::Ok)
        ));
        let failed = PullResult {
            producer: "quota".into(),
            ms: 1,
            reply: None,
            failure: Some(PullFailure::Timeout),
        };
        let complete = serde_json::to_string(&ChannelRequest::PullComplete {
            event_key: "ev-1".into(),
            results: vec![failed],
        })
        .unwrap();
        assert_eq!(
            complete,
            r#"{"op":"pull_complete","event_key":"ev-1","results":[{"producer":"quota","ms":1,"failure":"timeout"}]}"#
        );
        let native = project_native(
            &serde_json::json!({
                "session_id": "s1", "prompt": "private", "cwd": 7,
                "tool_input": {"pattern": "private"}, "tool_response": {"out": "private"},
                "model": "m"
            }),
            &[
                "session_id",
                "prompt",
                "cwd",
                "missing",
                "tool_input",
                "tool_response",
                "model",
            ]
            .map(String::from),
        );
        assert_eq!(
            serde_json::Value::Object(native),
            serde_json::json!({"session_id": "s1"})
        );
        let child = project_native(
            &serde_json::json!({"agent_transcript_path": "/t", "agent_id": 7}),
            &["agent_transcript_path", "agent_id"].map(String::from),
        );
        assert_eq!(
            serde_json::Value::Object(child),
            serde_json::json!({"agent_transcript_path": "/t"})
        );
    }

    /// The file is strict and its errors never quote a value; disabled
    /// producers are dropped, enabled ones sorted and their commands trusted.
    #[test]
    fn configuration_is_strict_and_value_free() {
        let exe = system_executable();
        let base = format!(
            r#"version = 1
deliver_generations = [12]
shadow_generations = [11]
[harness.claude-code]
events = ["UserPromptSubmit", "PreToolUse"]
host_timeout_ms = {{ UserPromptSubmit = 8000, PreToolUse = 5000 }}
[[producer]]
name = "quota"
order = 30
events = ["UserPromptSubmit"]
fields = ["session_id", "hook_event_name"]
deadline_ms = 3000
max_bytes = 4096
argv.claude-code = ["{exe}", "quota"]
[[producer]]
name = "memory"
order = 10
events = ["UserPromptSubmit"]
fields = ["session_id"]
deadline_ms = 9000
max_bytes = 2048
argv.claude-code = ["{exe}", "memory"]
"#
        );
        let parsed = PullConfig::parse(&base, 4242).unwrap();
        let names: Vec<_> = parsed.producers.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["memory", "quota"]);
        assert_eq!(
            parsed.events["claude-code"],
            [
                (HookKind::UserPromptSubmit, 6500),
                (HookKind::PreToolUse, 3500)
            ]
        );
        let disabled = format!(
            "{base}[[producer]]\nname = \"off\"\norder = 1\nevents = [\"UserPromptSubmit\"]\nfields = []\ndeadline_ms = 1\nmax_bytes = 1\nenabled = false\nargv.claude-code = [\"/private-missing\"]\n"
        );
        assert_eq!(
            PullConfig::parse(&disabled, 4242).unwrap().producers.len(),
            2
        );
        let nudge = format!(
            "{base}[[producer]]\nname = \"nudge\"\norder = 40\nevents = [\"PreToolUse\"]\nroles = [\"root\", \"child\"]\nfields = [\"tool_name\", \"tool_use_id\"]\ndeadline_ms = 1500\nmax_bytes = 1024\nargv.claude-code = [\"{exe}\"]\n"
        );
        let invalid = [
            base.replace("version = 1", "version = 2"),
            base.replace("[11]", "[12]"),
            base.replace("[harness.claude-code]", "budget_bytes = 30000\n[harness.claude-code]"),
            base.replace("harness.claude-code", "harness.opencode"),
            base.replace("PreToolUse = 5000", "PreToolUse = 1500"),
            base.replace("\"hook_event_name\"", "\"prompt\""),
            base.replace("max_bytes = 4096", "max_bytes = 30000"),
            base.replace("max_bytes = 4096", "max_bytes = 23000"),
            base.replace("name = \"memory\"", "name = \"quota\""),
            base.replace(&format!("[\"{exe}\", \"quota\"]"), "[\"private/relative\"]"),
            base.replace(&format!("[\"{exe}\", \"quota\"]"), "[\"/private-missing\"]"),
            base.replace("order = 30", "order = 30\ncookie = true"),
            base.replace("argv.claude-code = [\"", "argv.codex = [\""),
            nudge.clone(),
            format!("{nudge}tools.claude-code = []\n"),
            base.replace("\"hook_event_name\"]", "\"tool_input\"]"),
            base.replace("\"hook_event_name\"]", "\"tool_response\"]"),
            base.replace("\"hook_event_name\"]", "\"model\"]"),
            base.replace("events = [\"UserPromptSubmit\"]\nfields = [\"session_id\"]", "events = [\"UserPromptSubmit\"]\ntools.claude-code = [\"Bash\"]\nfields = [\"session_id\"]"),
        ];
        for text in &invalid {
            let error = PullConfig::parse(text, 4242).expect_err(text);
            assert!(
                !error.contains("private") && !error.contains(&exe),
                "{error}"
            );
        }
        let tooled =
            PullConfig::parse(&format!("{nudge}tools.claude-code = [\"Grep\"]\n"), 4242).unwrap();
        assert!(tooled.producers[2].child && tooled.producers[2].root);
        // Without the key only a prompt's text is taken to come again.
        let quota = |line: &str| {
            let text = base.replace("order = 30", &format!("order = 30\n{line}"));
            let producer = PullConfig::parse(&text, 4242).unwrap().producers.remove(1);
            [HookKind::UserPromptSubmit, HookKind::PostToolUse].map(|kind| producer.repeats(kind))
        };
        assert_eq!(quota(""), [true, false]);
        assert_eq!(quota("repeats = true"), [true, true]);
        assert_eq!(quota("repeats = false"), [false, false]);
        let search = |line: &str| {
            let text = format!(
                "{nudge}tool_projection = \"search_v1\"\n{line}\ntools.claude-code = [\"Grep\"]\n"
            );
            PullConfig::parse(&text, 4242).map(|_| ())
        };
        assert_eq!(search("repeats = false"), Ok(()));
        assert!(search("repeats = true").is_err());
    }

    /// OpenCode takes producers only at the two points its plugin can change.
    #[test]
    fn opencode_accepts_only_its_context_points() {
        let exe = system_executable();
        let text = |event: &str| {
            format!(
                "version = 1
deliver_generations = [12]
[harness.opencode]
events = [\"{event}\"]
host_timeout_ms = {{ {event} = 15000 }}
"
            )
        };
        let producer = format!(
            "[[producer]]
name = \"lsp\"
order = 50
events = [\"PostToolUse\"]
roles = [\"root\", \"child\"]
tools.opencode = [\"*\"]
fields = [\"tool_use_id\"]
deadline_ms = 11500
max_bytes = 8192
argv.opencode = [\"{exe}\"]
"
        );
        let parsed = PullConfig::parse(&(text("PostToolUse") + &producer), 4242).unwrap();
        assert_eq!(parsed.events["opencode"], [(HookKind::PostToolUse, 13500)]);
        assert_eq!(parsed.producers.len(), 1);
        PullConfig::parse(&text("UserPromptSubmit"), 4242).unwrap();
        for event in ["SessionStart", "PreToolUse"] {
            assert!(PullConfig::parse(&text(event), 4242).is_err(), "{event}");
        }
    }

    /// Only a canonical, trusted executable passes; the reasons are value-free.
    #[test]
    fn executables_must_be_canonical_and_trusted() {
        let exe = system_executable();
        trusted_executable(Path::new(&exe), 4242).unwrap();
        assert!(trusted_executable(Path::new("env"), 4242).is_err());
        assert!(trusted_executable(Path::new("/usr/bin/../bin/env"), 4242).is_err());
        let directory = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let file = directory.join(format!(
            "pull-exe-{}",
            hex(&crate::os::random_bytes().unwrap()[..6])
        ));
        std::fs::write(&file, b"#!/bin/false\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        for mode in [0o600, 0o775, 0o757] {
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(trusted_executable(&file, 4242).is_err(), "{mode:o}");
        }
        assert!(trusted_path(&directory, 4242, false).is_err());
        std::fs::remove_file(&file).unwrap();
    }

    /// Plans follow generation, harness, event, role and tool filters, carry
    /// clamped deadlines and per-event keys, and never include OpenCode.
    #[test]
    fn planning_selects_orders_and_bounds() {
        let state = PullState::in_memory(config());
        let ups = payload(HookKind::UserPromptSubmit, None);
        let root = admission(HookKind::UserPromptSubmit, "s1");
        let planned = state
            .plan_now(Harness::CLAUDE_CODE, &root, &ups, deliver(), 3)
            .unwrap();
        let plan = planned.plan();
        let names: Vec<_> = plan.pulls.iter().map(|p| p.producer.as_str()).collect();
        assert_eq!(names, ["memory", "quota"]);
        assert!(plan.event_key.starts_with("ev-") && plan.deadline_ms == 2500);
        for pull in &plan.pulls {
            let request = &pull.request;
            assert_eq!(
                request.request_id,
                format!("{}:{}", plan.event_key, pull.producer)
            );
            assert_eq!(request.mode, PullMode::Deliver);
            assert_eq!(request.actor.role, "root");
            assert_eq!(request.event.source.as_deref(), Some("compact"));
            assert!(request.native.is_empty() && request.last_delivered.is_none());
            assert_eq!(pull.argv, [format!("/bin/{}", pull.producer)]);
        }
        drop(planned);
        let shadow = PullAsk {
            offer: PullOffer {
                generation: 11,
                ..OFFER
            },
            ..deliver()
        };
        let planned = state
            .plan_now(Harness::CLAUDE_CODE, &root, &ups, shadow, 3)
            .unwrap();
        assert!(
            planned
                .plan()
                .pulls
                .iter()
                .all(|p| p.request.mode == PullMode::Shadow)
        );
        drop(planned);
        let unknown = PullAsk {
            offer: PullOffer {
                generation: 13,
                ..OFFER
            },
            ..deliver()
        };
        assert!(
            state
                .plan_now(Harness::CLAUDE_CODE, &root, &ups, unknown, 3)
                .is_none()
        );
        assert!(
            state
                .plan_now(Harness::OPENCODE, &root, &ups, deliver(), 3)
                .is_none()
        );
        let stop = admission(HookKind::Stop, "s1");
        assert!(
            state
                .plan_now(Harness::CLAUDE_CODE, &stop, &ups, deliver(), 3)
                .is_none()
        );
        let pre = payload(HookKind::PreToolUse, Some("call-1"));
        let child = admission(HookKind::PreToolUse, "agent-7");
        let planned = state
            .plan_now(Harness::CLAUDE_CODE, &child, &pre, deliver(), 3)
            .unwrap();
        assert_eq!(planned.plan().pulls[0].producer, "nudge");
        assert_eq!(planned.plan().pulls[0].request.actor.role, "child");
        assert_eq!(planned.plan().deadline_ms, 2500);
        drop(planned);
        let child_ups = admission(HookKind::UserPromptSubmit, "agent-7");
        assert!(
            state
                .plan_now(Harness::CLAUDE_CODE, &child_ups, &ups, deliver(), 3)
                .is_none()
        );
        let mut bash = payload(HookKind::PreToolUse, Some("call-2"));
        bash.tool_name = Some("Bash".into());
        let root_pre = admission(HookKind::PreToolUse, "s1");
        assert!(
            state
                .plan_now(Harness::CLAUDE_CODE, &root_pre, &bash, deliver(), 3)
                .is_none()
        );
        let no_call = payload(HookKind::PreToolUse, None);
        assert!(
            state
                .plan_now(Harness::CLAUDE_CODE, &root_pre, &no_call, deliver(), 3)
                .is_none()
        );
        // A payload marking a child context never reaches a root plan, whatever
        // the projected fields; a child admission keeps its opted-in producers.
        let marked = PullAsk {
            child_marked: true,
            ..deliver()
        };
        assert!(
            state
                .plan_now(Harness::CLAUDE_CODE, &root, &ups, marked, 3)
                .is_none()
        );
        let pre = payload(HookKind::PreToolUse, Some("call-3"));
        assert!(
            state
                .plan_now(Harness::CLAUDE_CODE, &child, &pre, marked, 3)
                .is_some()
        );
        assert_eq!(state.memory().active, 0);
    }

    /// The full exchange: items in order, cookies committed only on a flushed
    /// reply, per actor, with `same_context` tied to epoch and generation; an
    /// identical later prompt is planned again, never treated as a duplicate.
    #[test]
    fn exchange_delivers_and_commits_on_flush() {
        let state = PullState::in_memory(config());
        let ups = payload(HookKind::UserPromptSubmit, None);
        let root = admission(HookKind::UserPromptSubmit, "s1");
        let plan = || {
            state
                .plan_now(Harness::CLAUDE_CODE, &root, &ups, deliver(), 3)
                .unwrap()
        };
        let pulled = play(plan(), Some(3), |plan| {
            Some(vec![
                reply(
                    &plan.pulls[1],
                    PullStatus::Ok,
                    &["quota text"],
                    cookie("q1"),
                ),
                reply(
                    &plan.pulls[0],
                    PullStatus::Ok,
                    &["brief", "restore"],
                    cookie("m1"),
                ),
            ])
        })
        .unwrap();
        assert_eq!(pulled.text(), "brief\n\nrestore\n\nquota text");
        assert!(pulled.reserved_wire_bytes() >= 4 * pulled.text().len());
        // Not flushed: nothing stored.
        drop(pulled);
        let planned = plan();
        assert!(
            planned
                .plan()
                .pulls
                .iter()
                .all(|p| p.request.last_delivered.is_none())
        );
        let pulled = play(planned, Some(3), |plan| {
            Some(vec![
                reply(&plan.pulls[0], PullStatus::Ok, &["brief"], cookie("m1")),
                reply(
                    &plan.pulls[1],
                    PullStatus::Ok,
                    &["quota"],
                    PullCookieUpdate::Keep,
                ),
            ])
        })
        .unwrap();
        flush(&state, pulled, 3);
        let planned = plan();
        let memory = &planned.plan().pulls[0].request.last_delivered;
        assert_eq!(
            memory
                .as_ref()
                .map(|l| (l.cookie.as_ref().unwrap().as_str(), l.same_context)),
            Some(("m1", true))
        );
        assert!(planned.plan().pulls[1].request.last_delivered.is_none());
        drop(planned);
        // Cookies are per actor: the root's nudge cookie is invisible to a child
        // of the same address, and the child's own stays its own.
        let root_pre = admission(HookKind::PreToolUse, "s1");
        let child_pre = admission(HookKind::PreToolUse, "agent-7");
        let nudge = |actor: &HookAdmission, call: &str| {
            let pre = payload(HookKind::PreToolUse, Some(call));
            state
                .plan_now(Harness::CLAUDE_CODE, actor, &pre, deliver(), 3)
                .unwrap()
        };
        let pulled = play(nudge(&root_pre, "call-7"), Some(3), |plan| {
            Some(vec![reply(
                &plan.pulls[0],
                PullStatus::Ok,
                &["nudge"],
                cookie("root"),
            )])
        })
        .unwrap();
        flush(&state, pulled, 3);
        let child = nudge(&child_pre, "call-8");
        assert!(child.plan().pulls[0].request.last_delivered.is_none());
        let pulled = play(child, Some(3), |plan| {
            Some(vec![reply(
                &plan.pulls[0],
                PullStatus::Ok,
                &["nudge"],
                cookie("child"),
            )])
        })
        .unwrap();
        flush(&state, pulled, 3);
        for (actor, call, expected) in [
            (&root_pre, "call-9", "root"),
            (&child_pre, "call-10", "child"),
        ] {
            let planned = nudge(actor, call);
            let last = planned.plan().pulls[0]
                .request
                .last_delivered
                .clone()
                .unwrap();
            assert_eq!(last.cookie.unwrap().as_str(), expected);
        }
        // A different epoch, then a root SessionStart, report a new context.
        let other_epoch = state
            .plan_now(Harness::CLAUDE_CODE, &root, &ups, deliver(), 4)
            .unwrap();
        assert!(
            !other_epoch.plan().pulls[0]
                .request
                .last_delivered
                .as_ref()
                .unwrap()
                .same_context
        );
        drop(other_epoch);
        state.observe(&admission(HookKind::SessionStart, "s1"));
        let planned = plan();
        let last = planned.plan().pulls[0]
            .request
            .last_delivered
            .clone()
            .unwrap();
        assert!(!last.same_context && last.cookie.is_some());
        // `null` clears the stored cookie.
        let pulled = play(planned, Some(3), |plan| {
            Some(vec![reply(
                &plan.pulls[0],
                PullStatus::Ok,
                &["fresh"],
                PullCookieUpdate::Clear,
            )])
        })
        .unwrap();
        flush(&state, pulled, 3);
        assert!(plan().plan().pulls[0].request.last_delivered.is_none());
    }

    /// `empty` commits at once only with unchanged authority; failures and
    /// shadow plans never commit; a stale epoch delivers nothing; a producer
    /// whose items do not all fit is dropped whole and not committed.
    #[test]
    fn exchange_keeps_authority_budget_and_shadow_rules() {
        let state = PullState::in_memory(config());
        let ups = payload(HookKind::UserPromptSubmit, None);
        let root = admission(HookKind::UserPromptSubmit, "s1");
        let plan = |offer| {
            state
                .plan_now(Harness::CLAUDE_CODE, &root, &ups, offer, 3)
                .unwrap()
        };
        let stored = |state: &PullState| {
            state
                .plan_now(Harness::CLAUDE_CODE, &root, &ups, deliver(), 3)
                .unwrap()
                .plan()
                .pulls
                .iter()
                .map(|p| p.request.last_delivered.is_some())
                .collect::<Vec<_>>()
        };
        let pulled = play(
            plan(PullAsk {
                offer: PullOffer {
                    generation: 11,
                    ..OFFER
                },
                ..deliver()
            }),
            Some(3),
            |plan| {
                Some(vec![
                    reply(&plan.pulls[0], PullStatus::Ok, &["shadow"], cookie("m1")),
                    reply(&plan.pulls[1], PullStatus::Empty, &[], cookie("q1")),
                ])
            },
        )
        .unwrap();
        assert_eq!(pulled.text(), "");
        flush(&state, pulled, 3);
        assert_eq!(stored(&state), [false, false]);
        let pulled = play(plan(deliver()), Some(9), |plan| {
            Some(vec![
                reply(&plan.pulls[0], PullStatus::Ok, &["late"], cookie("m1")),
                reply(&plan.pulls[1], PullStatus::Empty, &[], cookie("q1")),
            ])
        })
        .unwrap();
        assert_eq!(pulled.text(), "");
        flush(&state, pulled, 9);
        assert_eq!(stored(&state), [false, false]);
        let pulled = play(plan(deliver()), Some(3), |plan| {
            let mut failed = reply(&plan.pulls[0], PullStatus::Ok, &["x"], cookie("m1"));
            failed.failure = Some(PullFailure::Timeout);
            Some(vec![
                failed,
                reply(&plan.pulls[1], PullStatus::Empty, &[], cookie("q1")),
            ])
        })
        .unwrap();
        assert_eq!(pulled.text(), "");
        assert_eq!(stored(&state), [false, true]);
        let mut small = config();
        small.budget = 8;
        let state = PullState::in_memory(small);
        let pulled = play(
            state
                .plan_now(Harness::CLAUDE_CODE, &root, &ups, deliver(), 3)
                .unwrap(),
            Some(3),
            |plan| {
                Some(vec![
                    reply(
                        &plan.pulls[0],
                        PullStatus::Ok,
                        &["12345", "6789"],
                        cookie("m1"),
                    ),
                    reply(&plan.pulls[1], PullStatus::Ok, &["quota"], cookie("q1")),
                ])
            },
        )
        .unwrap();
        assert_eq!(pulled.text(), "quota");
        flush(&state, pulled, 3);
        assert_eq!(stored(&state), [false, true]);
    }

    /// A hook that never completes is abandoned and releases its slot; an
    /// unknown or repeated producer is malformed; a tool call is planned once;
    /// concurrent plans of one actor event are refused while one waits; cookie
    /// writes are compare-and-set.
    #[test]
    fn exchange_fails_closed_and_deduplicates() {
        let state = PullState::in_memory(config());
        let ups = payload(HookKind::UserPromptSubmit, None);
        let root = admission(HookKind::UserPromptSubmit, "s1");
        let plan = || state.plan_now(Harness::CLAUDE_CODE, &root, &ups, deliver(), 3);
        assert!(play(plan().unwrap(), Some(3), |_| None).is_none());
        assert!(
            play(plan().unwrap(), Some(3), |plan| {
                let first = reply(&plan.pulls[0], PullStatus::Empty, &[], cookie("m1"));
                Some(vec![first.clone(), first])
            })
            .is_none()
        );
        assert!(
            play(plan().unwrap(), Some(3), |plan| {
                let mut foreign = reply(&plan.pulls[0], PullStatus::Empty, &[], cookie("m1"));
                foreign.producer = "other".into();
                Some(vec![foreign])
            })
            .is_none()
        );
        assert_eq!(state.memory().active, 0);
        let waiting = plan().unwrap();
        assert!(plan().is_none());
        drop(waiting);
        let pre = payload(HookKind::PreToolUse, Some("call-1"));
        let root_pre = admission(HookKind::PreToolUse, "s1");
        let once = state
            .plan_now(Harness::CLAUDE_CODE, &root_pre, &pre, deliver(), 3)
            .unwrap();
        let parallel = payload(HookKind::PreToolUse, Some("call-2"));
        let other = state
            .plan_now(Harness::CLAUDE_CODE, &root_pre, &parallel, deliver(), 3)
            .unwrap();
        drop((once, other));
        assert!(
            state
                .plan_now(Harness::CLAUDE_CODE, &root_pre, &pre, deliver(), 3)
                .is_none()
        );
        let first = plan().unwrap();
        let first = play(first, Some(3), |plan| {
            Some(vec![reply(
                &plan.pulls[0],
                PullStatus::Ok,
                &["a"],
                cookie("m1"),
            )])
        })
        .unwrap();
        let second = plan().unwrap();
        let second = play(second, Some(3), |plan| {
            Some(vec![reply(
                &plan.pulls[0],
                PullStatus::Ok,
                &["b"],
                cookie("m2"),
            )])
        })
        .unwrap();
        flush(&state, first, 3);
        flush(&state, second, 3);
        let planned = plan().unwrap();
        let last = planned.plan().pulls[0]
            .request
            .last_delivered
            .clone()
            .unwrap();
        assert_eq!(last.cookie.unwrap().as_str(), "m1");
        assert_eq!(state.memory().active, 1);
    }

    /// A plan gets only what admission left of its event's ceiling since
    /// accept; a nearly spent hook gets no plan, takes no slot and leaves its
    /// tool call plannable.
    #[test]
    fn planning_counts_the_time_since_accept() {
        let state = PullState::in_memory(config());
        let ups = payload(HookKind::UserPromptSubmit, None);
        let root = admission(HookKind::UserPromptSubmit, "s1");
        let spent = |ms: u64| PullAsk {
            accepted: Instant::now()
                .checked_sub(Duration::from_millis(ms))
                .unwrap(),
            ..deliver()
        };
        // A 6500 ms ceiling with 5000 ms spent leaves at most 1500 ms for runs
        // the producers would otherwise get 2500 ms for.
        let planned = state
            .plan_now(Harness::CLAUDE_CODE, &root, &ups, spent(5000), 3)
            .unwrap();
        let plan = planned.plan();
        assert!(plan.deadline_ms <= 1500, "{}", plan.deadline_ms);
        assert!(
            plan.pulls
                .iter()
                .all(|pull| pull.request.deadline_ms == plan.deadline_ms)
        );
        drop(planned);
        assert!(
            state
                .plan_now(Harness::CLAUDE_CODE, &root, &ups, spent(6450), 3)
                .is_none()
        );
        let pre = payload(HookKind::PreToolUse, Some("call-1"));
        let root_pre = admission(HookKind::PreToolUse, "s1");
        assert!(
            state
                .plan_now(Harness::CLAUDE_CODE, &root_pre, &pre, spent(3500), 3)
                .is_none()
        );
        assert_eq!(state.memory().active, 0);
        let fresh = state
            .plan_now(Harness::CLAUDE_CODE, &root_pre, &pre, deliver(), 3)
            .unwrap();
        assert_eq!(fresh.plan().deadline_ms, 2500);
    }

    /// A busy retry's offer reports the hook time its refused attempts took:
    /// planning counts it once, on top of the time since this accept, for the
    /// plan's deadline and its budget end alike. The report only ever shrinks a
    /// plan and saturates; a hook it leaves nearly spent is served without
    /// pull and takes no slot, so its queued push goes out at once. Without the
    /// report (a first offer) planning is unchanged.
    #[test]
    fn a_busy_retry_plans_only_what_the_host_has_left() {
        let state = PullState::in_memory(config());
        let ups = payload(HookKind::UserPromptSubmit, None);
        let root = admission(HookKind::UserPromptSubmit, "s1");
        let ask = |spent_ms: Option<u64>, since_ms: u64| PullAsk {
            offer: PullOffer { spent_ms, ..OFFER },
            accepted: Instant::now()
                .checked_sub(Duration::from_millis(since_ms))
                .unwrap(),
            ..deliver()
        };
        let plan = |ask: PullAsk| state.plan_now(Harness::CLAUDE_CODE, &root, &ups, ask, 3);
        let left = |planned: &Planned<'_>| planned.plan().deadline_ms;
        // Legacy control: the producers' 2500 ms within the 6500 ms ceiling.
        let first = ask(None, 0);
        let accepted = first.accepted;
        let planned = plan(first).unwrap();
        assert_eq!(left(&planned), 2500);
        assert_eq!(planned.budget_end, accepted + Duration::from_millis(6500));
        drop(planned);
        // 5000 ms spent before this connection leave 1500 ms from its accept.
        let retry = ask(Some(5000), 0);
        let accepted = retry.accepted;
        let planned = plan(retry).unwrap();
        assert!(
            (1400..=1500).contains(&left(&planned)),
            "{}",
            left(&planned)
        );
        assert_eq!(planned.budget_end, accepted + Duration::from_millis(1500));
        drop(planned);
        // Both parts count, each once: 2500 ms before and 2500 ms since accept.
        let planned = plan(ask(Some(2500), 2500)).unwrap();
        assert!(
            (1400..=1500).contains(&left(&planned)),
            "{}",
            left(&planned)
        );
        drop(planned);
        // Nearly or wholly spent, up to the largest report: no plan, no slot.
        for spent in [6450, 6500, u64::from(u32::MAX) + 1, u64::MAX] {
            assert!(plan(ask(Some(spent), 0)).is_none(), "{spent}");
        }
        assert_eq!(state.memory().active, 0);
    }

    /// [`config`] with one Claude Code root `UserPromptSubmit` producer,
    /// `slow`, that sleeps far past any deadline, under a 1500 ms ceiling (a
    /// 3000 ms host timeout).
    fn slow_config() -> PullConfig {
        let sleep = std::fs::canonicalize("/bin/sleep")
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let claude = Harness::CLAUDE_CODE.as_str().to_owned();
        PullConfig {
            events: [(claude.clone(), vec![(HookKind::UserPromptSubmit, 1500)])].into(),
            producers: vec![Producer {
                name: "slow".into(),
                order: 10,
                events: vec![HookKind::UserPromptSubmit],
                root: true,
                child: false,
                tools: BTreeMap::new(),
                fields: vec!["session_id".into()],
                deadline_ms: 1500,
                max_bytes: 1024,
                argv: [(claude, vec![sleep, "30".into()])].into(),
                projection: None,
                repeats: None,
            }],
            ..config()
        }
    }

    /// A fresh private (0700) directory under `TMPDIR`, for a stand-in socket
    /// and what its producer records.
    fn private_dir() -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "pb{}",
            hex(&crate::os::random_bytes().unwrap()[..4])
        ));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    /// [`slow_config`] whose producer first saves the request line it
    /// receives in the file `request`, then sleeps far past any deadline: the
    /// file shows whether it started and which deadline it was told.
    fn recording_config(request: &Path) -> PullConfig {
        let shell = std::fs::canonicalize("/bin/sh").unwrap();
        let argv = vec![
            shell.to_string_lossy().into_owned(),
            "-c".into(),
            "cat > \"$0\"; exec /bin/sleep 30".into(),
            request.to_string_lossy().into_owned(),
        ];
        let mut config = slow_config();
        config.producers[0].argv = [(Harness::CLAUDE_CODE.as_str().to_owned(), argv)].into();
        config
    }

    /// The `deadline_ms` of the request line a recording producer saved.
    fn told_deadline(request: &Path) -> u64 {
        let line = std::fs::read_to_string(request).unwrap();
        let request: serde_json::Value = serde_json::from_str(&line).unwrap();
        request["deadline_ms"].as_u64().unwrap()
    }

    /// How a stand-in accept loop treats a hook's first connection.
    #[derive(Clone, Copy)]
    enum First {
        /// Left in the listen queue until this many milliseconds after the
        /// run started, as when the accepted queue is full, then served.
        AcceptedLate(u64),
        /// Accepted at once and refused busy after waiting this many
        /// milliseconds for a slot that never frees; the retry is served.
        RefusedBusy(u64),
    }

    /// What one stand-in hook run observed.
    struct StandIn {
        /// The hook client's result.
        run: HookRun,
        /// What the hook printed.
        out: String,
        /// The first request the stand-in read.
        offered: serde_json::Value,
        /// The request it served.
        served: serde_json::Value,
        /// When it accepted the served connection.
        accepted: Instant,
        /// The served plan's deadline and budget end.
        planned: (u32, Instant),
        /// When the run started.
        started: Instant,
        /// How long the whole hook took.
        took: Duration,
    }

    /// Runs the real hook client for a root `UserPromptSubmit` against a
    /// stand-in accept loop on `dir`'s socket: `first` decides how its first
    /// connection fares, and the served one is planned from its own accept,
    /// exchanged and answered as `serve_hook` serves an admitted hook.
    fn stand_in(channel: &ChannelState, dir: &Path, first: First) -> StandIn {
        let state = channel.pull.as_deref().unwrap();
        let root = draining();
        let listener = UnixListener::bind(dir.join("s")).unwrap();
        let input = serde_json::json!({
            "hook_event_name": "UserPromptSubmit",
            "session_id": "s1",
            "prompt": "private prompt",
        })
        .to_string();
        let started = Instant::now();
        let (run, out, (offered, served, accepted, planned)) = std::thread::scope(|scope| {
            let daemon = scope.spawn(|| {
                let (connection, offered) = match first {
                    First::AcceptedLate(ms) => {
                        let due = started + Duration::from_millis(ms);
                        std::thread::sleep(due.saturating_duration_since(Instant::now()));
                        (listener.accept().unwrap().0, None)
                    }
                    First::RefusedBusy(ms) => {
                        let (mut refused, _) = listener.accept().unwrap();
                        let mut refused_in = BufReader::new(refused.try_clone().unwrap());
                        let offered = read_line(&mut refused_in, Duration::from_secs(5)).unwrap();
                        std::thread::sleep(Duration::from_millis(ms));
                        let busy = ChannelResponse::Refused {
                            class: BUSY_CLASS.into(),
                            detail: BUSY_CODE.into(),
                        };
                        write_response(&mut refused, &busy).unwrap();
                        drop((refused, refused_in));
                        (listener.accept().unwrap().0, Some(offered))
                    }
                };
                let accepted = Instant::now();
                let mut writer = connection.try_clone().unwrap();
                let mut reader = BufReader::new(connection);
                let line = read_line(&mut reader, Duration::from_secs(5)).unwrap();
                let served: serde_json::Value = serde_json::from_str(&line).unwrap();
                let hook = serde_json::from_value(served["payload"].clone()).unwrap();
                let ask = ask_of(&served, accepted).unwrap();
                let planned = state.plan_now(Harness::CLAUDE_CODE, &root, &hook, ask, 3);
                let planned = planned.unwrap();
                let shape = (planned.plan().deadline_ms, planned.budget_end);
                let pulled = planned.exchange(&mut reader, &mut writer, || Some(3));
                let step = pulled.map_or(Step::Abandoned, Step::Pulled);
                let peer = crate::os::PeerIdentity {
                    pid: std::process::id(),
                    uid: 0,
                };
                let claude = Harness::CLAUDE_CODE;
                reply_hook(channel, peer, claude, &root, step, &mut reader, &mut writer);
                let offered = serde_json::from_str(offered.as_deref().unwrap_or(&line)).unwrap();
                (offered, served, accepted, shape)
            });
            let client = ChannelClient::new(dir.join("s"), Duration::from_secs(5));
            let mut out = Vec::new();
            let run =
                client.run_hook_with_pull(Harness::CLAUDE_CODE, input.as_bytes(), &mut out, 12);
            (run, out, daemon.join().unwrap())
        });
        StandIn {
            run,
            out: String::from_utf8(out).unwrap(),
            offered,
            served,
            accepted,
            planned,
            started,
            took: started.elapsed(),
        }
    }

    /// The real hook client against a stand-in accept loop: its first
    /// connection waits 600 ms for a slot and is refused busy; the retry
    /// reports what that took, never more than passed before it connected,
    /// and gets a plan for only what is left of the 1500 ms ceiling. Only the
    /// time after the report is charged again, so the producer is told nearly
    /// all of that plan and runs to its end; the queued push still arrives in
    /// the same reply and is confirmed, and the whole hook, busy wait
    /// included, ends within its safe reply time. The first offer keeps the
    /// legacy wire shape; the same retry planned without the report (the
    /// legacy accounting) would run the producer's full 1500 ms past that time.
    #[test]
    fn a_delayed_busy_retry_keeps_pull_and_push_within_the_host_time() {
        const BUSY_MS: u64 = 600;
        const CEILING_MS: u64 = 1500;
        let dir = private_dir();
        let (sink, mut channel) = queued_channel();
        let config = recording_config(&dir.join("request"));
        channel.pull = Some(Arc::new(PullState::in_memory(config)));
        let seen = stand_in(&channel, &dir, First::RefusedBusy(BUSY_MS));
        let told = told_deadline(&dir.join("request"));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(seen.run, HookRun::Injected);
        assert!(seen.out.contains("queued push"));
        let submitted = (DeliveryState::HookSubmitted, "hook_submitted".to_owned());
        assert_eq!(sink.queued_state(), submitted);
        assert_eq!(seen.offered["pull"], serde_json::json!({"v": 1, "gen": 12}));
        let spent = seen.served["pull"]["spent_ms"].as_u64().unwrap();
        assert!(spent >= BUSY_MS, "{spent}");
        let before_accept = seen.accepted - seen.started;
        assert!(Duration::from_millis(spent) <= before_accept, "{spent}");
        let (deadline_ms, budget_end) = seen.planned;
        let deadline = u64::from(deadline_ms);
        assert!(deadline + spent <= CEILING_MS, "{deadline_ms}");
        let left = Duration::from_millis(CEILING_MS - spent);
        assert_eq!(budget_end, seen.accepted + left);
        // The reported time is not charged a second time.
        assert!(told <= deadline && told + 100 >= deadline, "{told}");
        let ran = Duration::from_millis(spent + deadline);
        assert!(seen.took >= ran, "{:?}", seen.took);
        let safe = Duration::from_millis(CEILING_MS + REPORT_MARGIN_MS + 250);
        assert!(seen.took <= safe, "{:?}", seen.took);
        // Legacy accounting: the same retry without its report.
        let state = channel.pull.as_deref().unwrap();
        let mut legacy = seen.served.clone();
        legacy["pull"].as_object_mut().unwrap().remove("spent_ms");
        let hook = serde_json::from_value(legacy["payload"].clone()).unwrap();
        let ask = ask_of(&legacy, Instant::now()).unwrap();
        let unreported = state.plan_now(Harness::CLAUDE_CODE, &draining(), &hook, ask, 3);
        let full = u64::from(unreported.unwrap().plan().deadline_ms);
        assert_eq!(full, CEILING_MS);
        assert!(spent + full > CEILING_MS + REPORT_MARGIN_MS);
    }

    /// The real hook client against a stand-in accept loop that leaves its
    /// first connection 600 ms in the listen queue, as when the accepted queue
    /// is full, and refuses nothing. The daemon plans the full 1500 ms ceiling
    /// from its own accept, unaware of the wait, and the first offer keeps its
    /// legacy wire shape. The hook counts that plan from its own start, so its
    /// producer is told only what is left and is stopped in time, the queued
    /// push arrives in the same reply and is confirmed, and the hook ends
    /// within its safe reply time; counting the plan from its receipt would
    /// end the hook past that time.
    #[test]
    fn a_late_first_accept_keeps_pull_and_push_within_the_host_time() {
        const QUEUED_MS: u64 = 600;
        const CEILING_MS: u64 = 1500;
        let dir = private_dir();
        let (sink, mut channel) = queued_channel();
        let config = recording_config(&dir.join("request"));
        channel.pull = Some(Arc::new(PullState::in_memory(config)));
        let seen = stand_in(&channel, &dir, First::AcceptedLate(QUEUED_MS));
        let told = told_deadline(&dir.join("request"));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(seen.run, HookRun::Injected);
        assert!(seen.out.contains("queued push"));
        let submitted = (DeliveryState::HookSubmitted, "hook_submitted".to_owned());
        assert_eq!(sink.queued_state(), submitted);
        assert_eq!(seen.offered, seen.served);
        assert_eq!(seen.served["pull"], serde_json::json!({"v": 1, "gen": 12}));
        let queued = seen.accepted - seen.started;
        assert!(queued >= Duration::from_millis(QUEUED_MS), "{queued:?}");
        let (deadline_ms, budget_end) = seen.planned;
        let deadline = u64::from(deadline_ms);
        let ceiling = Duration::from_millis(CEILING_MS);
        assert_eq!(budget_end, seen.accepted + ceiling);
        // Told only what was left after the wait, and stopped in time.
        assert!(told + QUEUED_MS <= deadline + 50, "{told}");
        assert!(
            seen.took >= Duration::from_millis(deadline),
            "{:?}",
            seen.took
        );
        let safe = Duration::from_millis(CEILING_MS + REPORT_MARGIN_MS + 250);
        assert!(seen.took <= safe, "{:?}", seen.took);
        // Counting the plan from its receipt would have ended past it.
        assert!(queued + Duration::from_millis(deadline) > safe);
    }

    /// A plan that, counted from the hook's start, is wholly spent once it
    /// arrives (the first connection waited past the whole 1500 ms plan)
    /// starts no producer: the hook reports every producer timed out at once,
    /// so the daemon writes no cookie and the queued push still arrives in the
    /// same reply and is confirmed.
    #[test]
    fn an_exhausted_plan_starts_nothing_and_keeps_push() {
        const QUEUED_MS: u64 = 1600;
        let dir = private_dir();
        let (sink, mut channel) = queued_channel();
        let config = recording_config(&dir.join("request"));
        channel.pull = Some(Arc::new(PullState::in_memory(config)));
        let seen = stand_in(&channel, &dir, First::AcceptedLate(QUEUED_MS));
        let producer_started = dir.join("request").exists();
        std::fs::remove_dir_all(&dir).unwrap();
        let (deadline_ms, _) = seen.planned;
        let deadline = Duration::from_millis(u64::from(deadline_ms));
        assert!(deadline < seen.accepted - seen.started);
        assert!(!producer_started, "no producer starts");
        assert_eq!(seen.run, HookRun::Injected);
        assert!(seen.out.contains("queued push"));
        let submitted = (DeliveryState::HookSubmitted, "hook_submitted".to_owned());
        assert_eq!(sink.queued_state(), submitted);
        let quick = Duration::from_millis(QUEUED_MS + 300);
        assert!(seen.took < quick, "{:?}", seen.took);
    }

    /// A delivery sink that counts drains, each of which would reserve queued
    /// push frames as invoking, and recorded outcomes; it selects nothing.
    #[derive(Default)]
    struct Sink {
        /// `drain_hook` and `drain_hook_reserving` calls.
        drains: AtomicUsize,
        /// `record_outcome` calls.
        outcomes: AtomicUsize,
        /// Drains that reserved reply space for Pull items.
        reserving: AtomicUsize,
    }

    impl DeliverySink for Sink {
        /// Accepts every binding.
        fn observe_binding(&self, _: &Attestation, _: u64) -> Result<(), String> {
            Ok(())
        }

        /// Counts the drain and selects nothing.
        fn drain_hook(
            &self,
            _: &Attestation,
            _: u64,
            _: &DispatchTiming,
            _: bool,
        ) -> Result<HookSelection, String> {
            self.drains.fetch_add(1, Ordering::SeqCst);
            Ok(HookSelection::Idle)
        }

        /// Counts the drain and selects nothing.
        fn drain_hook_reserving(
            &self,
            _: &Attestation,
            _: u64,
            _: &DispatchTiming,
            _: bool,
            _: usize,
        ) -> Result<HookSelection, String> {
            self.reserving.fetch_add(1, Ordering::SeqCst);
            self.drains.fetch_add(1, Ordering::SeqCst);
            Ok(HookSelection::Idle)
        }

        /// Counts the outcome.
        fn record_outcome(&self, _: &DeliveryRef, _: Outcome, _: u64) -> Result<(), String> {
            self.outcomes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        /// Ignores the evidence.
        fn record_evidence(
            &self,
            _: &DeliveryRef,
            _: &(String, String),
            _: EvidenceTier,
            _: &str,
            _: u64,
        ) -> Result<(), String> {
            Ok(())
        }
    }

    /// A channel serving pull with the test configuration and delivering
    /// through `sink`, with an empty registry and no custody.
    fn channel(sink: Arc<impl DeliverySink + 'static>) -> ChannelState {
        let registry: RegistryConfig =
            serde_json::from_value(serde_json::json!({"host_id": "h"})).unwrap();
        ChannelState {
            registry: Arc::new(Mutex::new(Registry::new(registry, 0).unwrap())),
            custody: Arc::new(LateCustody::default()),
            delivery: sink,
            timing: DispatchTiming::default(),
            pull: Some(Arc::new(PullState::in_memory(config()))),
            running: AtomicBool::new(true),
            active: Arc::new(AtomicUsize::new(0)),
            sessions: AtomicUsize::new(0),
            pending: AtomicUsize::new(0),
            busy_refusals: AtomicU64::new(0),
            limits: Limits::DEFAULT,
            store_id: "store".into(),
            #[cfg(target_os = "linux")]
            owner_compaction_cursor: AtomicUsize::new(0),
        }
    }

    /// A channel reports what Pull does on it, and a run that could not be
    /// recorded as `store_unavailable` rather than `off`.
    #[test]
    fn a_channel_reports_its_pull_state() {
        let entropy = crate::os::random_bytes().unwrap();
        let dir = std::env::temp_dir().join(format!("ps{}", hex(&entropy[..6])));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        let storage: Arc<dyn Custody> = Arc::new(Mutex::new(
            bridge_core::Storage::open_in_memory(bridge_core::Limits::new(64)).unwrap(),
        ));
        let unattached: Arc<dyn Custody> = Arc::new(LateCustody::default());
        let mut shadow_only = config();
        shadow_only.deliver.clear();
        for (index, (pull, custody, state)) in [
            (None, &storage, "off"),
            (Some(config()), &storage, "deliver"),
            (Some(shadow_only), &storage, "shadow"),
            (Some(config()), &unattached, "store_unavailable"),
        ]
        .into_iter()
        .enumerate()
        {
            let registry: RegistryConfig =
                serde_json::from_value(serde_json::json!({"host_id": "h"})).unwrap();
            let server = super::super::ChannelServer::start_with_pull(
                &dir.join(format!("{index}.sock")),
                Arc::new(Mutex::new(Registry::new(registry, 0).unwrap())),
                Arc::clone(custody),
                DispatchTiming::default(),
                pull,
            )
            .unwrap();
            assert_eq!(server.pull_state(), state);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The root's `UserPromptSubmit` at a context point where it may drain
    /// push frames.
    fn draining() -> HookAdmission {
        draining_at(3)
    }

    /// The synthetic root context hook at an exact inject epoch.
    fn draining_at(epoch: u64) -> HookAdmission {
        let mut admitted = admission(HookKind::UserPromptSubmit, "s1");
        let capabilities = Capabilities {
            inject: true,
            message: false,
        };
        admitted.drain = Some(
            Attestation::verified(
                admitted.address.clone(),
                "s1",
                epoch,
                Lifecycle::Active,
                capabilities,
                "binding",
            )
            .unwrap(),
        );
        admitted
    }

    /// Serves one hook of `channel` whose `pull_complete` for `planned`, with
    /// `results`, is already sent when the daemon starts; with `leave` its
    /// client exits right after sending it, otherwise once the reply after
    /// the plan arrives (sending no flush confirmation). `epoch` is the
    /// binding's epoch read after the wait; it gets the client's sending side,
    /// if still open, to close or hand on. The hook sends on its own socket
    /// pair, so it can close while the daemon's replies stay readable. Returns
    /// every line the hook receives.
    fn serve_completed(
        channel: &ChannelState,
        planned: Planned<'_>,
        results: Vec<PullResult>,
        leave: bool,
        epoch: impl FnOnce(&mut Option<UnixStream>) -> Option<u64>,
    ) -> Vec<HookReply> {
        let (daemon_in, mut hook_out) = UnixStream::pair().unwrap();
        let (mut daemon_out, hook_in) = UnixStream::pair().unwrap();
        complete(&mut hook_out, planned.plan(), results);
        // A leaving client's sending side is closed (dropped) here.
        let mut hook_out = (!leave).then_some(hook_out);
        let mut reader = BufReader::new(daemon_in);
        let pulled = planned.exchange(&mut reader, &mut daemon_out, || epoch(&mut hook_out));
        let hook = std::thread::spawn(move || {
            let mut hook_in = BufReader::new(hook_in);
            let mut lines = Vec::new();
            let mut line = String::new();
            while std::io::BufRead::read_line(&mut hook_in, &mut line).unwrap() > 0 {
                let reply = decode_hook_reply(&line).unwrap();
                if !matches!(reply, HookReply::Plan(_)) {
                    drop(hook_out.take());
                }
                lines.push(reply);
                line.clear();
            }
            lines
        });
        // The step `serve` makes of the exchange.
        let step = pulled.map_or(Step::Abandoned, Step::Pulled);
        let peer = crate::os::PeerIdentity {
            pid: std::process::id(),
            uid: 0,
        };
        reply_hook(
            channel,
            peer,
            Harness::CLAUDE_CODE,
            &draining(),
            step,
            &mut reader,
            &mut daemon_out,
        );
        drop((reader, daemon_out));
        hook.join().unwrap()
    }

    /// A peer that stops sending after planning gets no plan and reserves no Push.
    fn check_departure_after_planning(state: PullState) {
        let sink = Arc::new(Sink::default());
        let mut channel = channel(Arc::clone(&sink));
        channel.pull = Some(Arc::new(state));
        let state = channel.pull.as_deref().unwrap();
        let root = draining();
        lock_registry(&channel.registry).fixture_install_inject_binding(&root.address, 3);

        let ask = PullAsk {
            offer: PullOffer {
                generation: 11,
                ..OFFER
            },
            ..deliver()
        };
        let harness = Harness::CLAUDE_CODE;
        let (daemon, hook) = UnixStream::pair().unwrap();
        let mut writer = daemon.try_clone().unwrap();
        let mut reader = BufReader::new(daemon);
        let planned = state
            .plan_now(harness, &root, &payload(root.kind, None), ask, 3)
            .unwrap();
        assert!(!client_gone(&mut reader));
        hook.shutdown(std::net::Shutdown::Write).unwrap();

        let step = planned.serve(
            &mut reader,
            &mut writer,
            || Some(3),
            state.shadow_window(harness, root.kind, ask),
        );
        assert!(matches!(step, Step::Abandoned));
        reply_hook(
            &channel,
            crate::os::PeerIdentity {
                pid: std::process::id(),
                uid: 0,
            },
            harness,
            &root,
            step,
            &mut reader,
            &mut writer,
        );
        let reply = read_line(&mut BufReader::new(hook), Duration::from_secs(2)).unwrap();
        assert!(matches!(
            decode_hook_reply(&reply).unwrap(),
            HookReply::Channel(ChannelResponse::Ok)
        ));
        assert_eq!(sink.drains.load(Ordering::SeqCst), 0);
        assert_eq!(sink.outcomes.load(Ordering::SeqCst), 0);
        assert_eq!(state.mode_memory(PullMode::Shadow).active, 0);
    }

    /// Standalone shadow treats an observed departure before plan write as terminal.
    #[test]
    fn standalone_shadow_departure_after_planning_skips_push() {
        check_departure_after_planning(PullState::in_memory(config()));
    }

    /// A system worker's state over its own in-memory account store.
    #[cfg(target_os = "linux")]
    fn system_state(
        config: PullConfig,
        drain_budget: Duration,
        active: impl Fn() -> bool + Send + Sync + 'static,
    ) -> PullState {
        PullState::system(config, shared_store(), drain_budget, active).unwrap()
    }

    /// System shadow treats an observed departure before plan write as terminal.
    #[cfg(target_os = "linux")]
    #[test]
    fn system_shadow_departure_after_planning_skips_push() {
        let mut config = config();
        config.deliver.clear();
        let state = system_state(config, Duration::from_secs(3), || true);
        check_departure_after_planning(state);
    }

    /// Exercises valid and abandoned shadow replies against a counting sink.
    fn check_shadow_completion(state: PullState, cases: &[(&str, usize)]) {
        let sink = Arc::new(Sink::default());
        let mut channel = channel(Arc::clone(&sink));
        channel.pull = Some(Arc::new(state));
        let state = channel.pull.as_deref().unwrap();
        let root = draining();
        let harness = Harness::CLAUDE_CODE;
        lock_registry(&channel.registry).fixture_install_inject_binding(&root.address, 3);
        for &(case, expected_drains) in cases {
            let ask = PullAsk {
                offer: PullOffer {
                    generation: 11,
                    ..OFFER
                },
                ..deliver()
            };
            let mut planned = state
                .plan_now(harness, &root, &payload(root.kind, None), ask, 3)
                .unwrap();
            let mut window = state.shadow_window(harness, root.kind, ask);
            if case == "late" {
                planned.budget_end = Instant::now()
                    .checked_sub(Duration::from_millis(REPORT_MARGIN_MS + 1))
                    .unwrap();
            }
            if case == "spent" {
                let window = window.as_mut().unwrap();
                window.reply_by = Instant::now() + window.drain_budget;
            }
            let (daemon_in, mut hook_out) = UnixStream::pair().unwrap();
            let (mut daemon_out, hook_in) = UnixStream::pair().unwrap();
            if case == "malformed" {
                hook_out.write_all(b"{\n").unwrap();
            } else {
                let producer = &planned.plan().pulls[0];
                complete(
                    &mut hook_out,
                    planned.plan(),
                    vec![reply(
                        producer,
                        PullStatus::Ok,
                        &["shadow item"],
                        cookie("shadow cookie"),
                    )],
                );
            }
            let peer_socket = (case != "departed").then_some(hook_out);
            let mut reader = BufReader::new(daemon_in);
            let plan_reply_by = planned.reply_by();
            let step = planned.exchange_step(&mut reader, &mut daemon_out, || Some(3), window);
            match (&step, window, case) {
                (Step::Pulled(pulled), None, "valid") => {
                    assert_eq!(pulled.reply_by, plan_reply_by);
                    assert!(pulled.completion().is_some());
                }
                (Step::Abandoned, None, "late" | "malformed" | "departed") => {}
                // Only a timely, valid line is a completion whose repeats
                // the Push confirmation may consume; an expired one is not.
                (Step::Shadow(_, completion), Some(_), _) => assert_eq!(
                    completion.is_some(),
                    !matches!(case, "late" | "malformed"),
                    "{case}"
                ),
                _ => panic!("unexpected reply path in {case}"),
            }
            reply_hook(
                &channel,
                crate::os::PeerIdentity {
                    pid: std::process::id(),
                    uid: 0,
                },
                harness,
                &root,
                step,
                &mut reader,
                &mut daemon_out,
            );
            drop(daemon_out);
            let mut lines = String::new();
            BufReader::new(hook_in).read_to_string(&mut lines).unwrap();
            let replies = lines
                .lines()
                .map(|line| decode_hook_reply(line).unwrap())
                .collect::<Vec<_>>();
            if case == "departed" && window.is_some() {
                assert!(matches!(replies.as_slice(), [HookReply::Plan(_)]));
            } else {
                assert!(matches!(
                    replies.as_slice(),
                    [HookReply::Plan(_), HookReply::Channel(ChannelResponse::Ok)]
                ));
            }
            drop(peer_socket);
            assert_eq!(
                sink.drains.load(Ordering::SeqCst),
                expected_drains,
                "{case}"
            );
            assert_eq!(sink.outcomes.load(Ordering::SeqCst), 0);
            assert_eq!(sink.reserving.load(Ordering::SeqCst), 0);
            let shadow = state.mode_memory(PullMode::Shadow);
            assert_eq!(shadow.active, 0);
            assert!(state.memory().addresses.is_empty());
        }
    }

    /// Standalone shadow keeps its plan's deadline and abandons failed exchanges.
    #[test]
    fn standalone_shadow_keeps_its_original_reply_path() {
        check_shadow_completion(
            PullState::in_memory(config()),
            &[("valid", 1), ("late", 1), ("malformed", 1), ("departed", 1)],
        );
    }

    /// System shadow preserves Push after failed completion while the full RPC fits.
    #[cfg(target_os = "linux")]
    #[test]
    fn system_shadow_completion_preserves_the_push_window() {
        let mut config = config();
        config.deliver.clear();
        let state = system_state(config, Duration::from_secs(3), || true);
        check_shadow_completion(
            state,
            &[
                ("valid", 1),
                ("late", 2),
                ("malformed", 3),
                ("departed", 3),
                ("spent", 3),
            ],
        );
    }

    /// Either mode can plan the same tool call once, independently.
    #[test]
    fn shadow_and_deliver_deduplicate_independently() {
        let state = PullState::in_memory(config());
        let admission = admission(HookKind::PreToolUse, "s1");
        let payload = payload(admission.kind, Some("Grep"));
        let plan = |generation| {
            state.plan_now(
                Harness::CLAUDE_CODE,
                &admission,
                &payload,
                PullAsk {
                    offer: PullOffer {
                        generation,
                        ..OFFER
                    },
                    ..deliver()
                },
                3,
            )
        };
        let shadow = plan(11).unwrap();
        let deliver = plan(12).unwrap();
        drop((shadow, deliver));
        assert!(plan(11).is_none());
        assert!(plan(12).is_none());
    }

    /// System shadow preserves the entire drain RPC across busy retries, and
    /// rejects inactive planning.
    #[cfg(target_os = "linux")]
    #[test]
    fn system_shadow_preserves_rpc_budget_after_busy_retry() {
        let rpc = Duration::from_secs(3);
        let mut config = config();
        config.deliver.clear();
        let root = draining();
        let payload = payload(root.kind, None);
        let harness = Harness::CLAUDE_CODE;
        let ask = PullAsk {
            offer: PullOffer {
                generation: 11,
                spent_ms: Some(2000),
                ..OFFER
            },
            ..deliver()
        };
        let inactive = system_state(config.clone(), rpc, || false);
        assert!(
            inactive
                .plan_now(harness, &root, &payload, ask, 3)
                .is_none()
        );
        let state = system_state(config, rpc, || true);
        let planned = state.plan_now(harness, &root, &payload, ask, 3).unwrap();
        assert_eq!(
            planned.budget_end,
            ask.accepted + Duration::from_millis(1250)
        );
        assert!(planned.plan().deadline_ms <= 1250);
        assert_eq!(
            state
                .shadow_window(harness, root.kind, ask)
                .unwrap()
                .reply_by,
            ask.accepted + Duration::from_millis(5750)
        );
        let mut nearly_spent = ask;
        nearly_spent.offer.spent_ms = Some(5000);
        assert!(
            state
                .plan_now(harness, &root, &payload, nearly_spent, 3)
                .is_none()
        );
        assert!(
            !state
                .shadow_window(harness, root.kind, nearly_spent)
                .unwrap()
                .can_drain()
        );
    }

    /// A client that leaves right after `pull_complete`, and a completion that
    /// arrives only in the grace period after its due time, deliver nothing:
    /// the hook gets `ok`, no cookie changes (not even an `empty` one's) and no
    /// push frame is reserved, so queued frames stay queued for a later hook
    /// instead of becoming unconfirmed invoking attempts. A present client's
    /// on-time completion is the control.
    #[test]
    fn late_or_departed_completions_keep_push_queued() {
        let sink = Arc::new(Sink::default());
        let channel = channel(Arc::clone(&sink));
        let state = channel.pull.as_deref().unwrap();
        let ups = payload(HookKind::UserPromptSubmit, None);
        let root = draining();
        let plan = || {
            state
                .plan_now(Harness::CLAUDE_CODE, &root, &ups, deliver(), 3)
                .unwrap()
        };
        let results = |planned: &Planned<'_>| {
            let pulls = &planned.plan().pulls;
            vec![
                reply(&pulls[0], PullStatus::Ok, &["brief"], cookie("m1")),
                reply(&pulls[1], PullStatus::Empty, &[], cookie("q1")),
            ]
        };
        let stored = || {
            plan()
                .plan()
                .pulls
                .iter()
                .map(|pull| pull.request.last_delivered.is_some())
                .collect::<Vec<_>>()
        };
        let abandoned = |lines: &[HookReply]| {
            matches!(
                lines,
                [HookReply::Plan(_), HookReply::Channel(ChannelResponse::Ok)]
            )
        };
        // The client sends its completion on time, then exits.
        let planned = plan();
        let sent = results(&planned);
        assert!(abandoned(&serve_completed(
            &channel,
            planned,
            sent,
            true,
            |_| Some(3)
        )));
        // The completion arrives within the grace period after its due time:
        // the plan's budget ran out while the hook ran its producers.
        let mut planned = plan();
        planned.budget_end = Instant::now()
            .checked_sub(Duration::from_millis(REPORT_MARGIN_MS + 1))
            .unwrap();
        let sent = results(&planned);
        assert!(abandoned(&serve_completed(
            &channel,
            planned,
            sent,
            false,
            |_| Some(3)
        )));
        assert_eq!(sink.drains.load(Ordering::SeqCst), 0, "nothing reserved");
        assert_eq!(sink.outcomes.load(Ordering::SeqCst), 0);
        assert_eq!(stored(), [false, false], "cookies unchanged");
        assert_eq!(state.memory().active, 0);
        // Control: a present client completing on time is drained and
        // answered; its unconfirmed reply stores only the `empty` cookie.
        let planned = plan();
        let sent = results(&planned);
        let lines = serve_completed(&channel, planned, sent, false, |_| Some(3));
        assert!(matches!(
            lines.as_slice(),
            [
                HookReply::Plan(_),
                HookReply::Channel(ChannelResponse::Inject { stdout, .. })
            ] if stdout.contains("brief")
        ));
        assert_eq!(sink.drains.load(Ordering::SeqCst), 1);
        assert_eq!(stored(), [false, true]);
    }

    /// A delivery sink over a real in-memory core store holding one queued
    /// push for the draining root, so core itself reserves, defers, requeues
    /// and confirms its frames. Its clock runs `ahead_ms` past the wall clock,
    /// so a test passes core's retry delay without waiting, and it closes the
    /// hook socket left in `leaving` while it reserves, like a hook that gives
    /// up during a slow reservation. A reservation can also take `stall_ms`
    /// longer, like custody waiting on its store.
    struct StoreSink {
        /// Attempts to call the ordinary drain boundary.
        drains: AtomicUsize,
        /// The store, also read by the test.
        storage: Arc<Mutex<bridge_core::Storage>>,
        /// Standalone delivery over `storage`.
        local: LocalDelivery,
        /// How far the sink's clock runs ahead of the wall clock.
        ahead_ms: AtomicU64,
        /// Extra time the next reservation takes after the store's work.
        stall_ms: AtomicU64,
        /// A hook socket the next reservation closes.
        leaving: Mutex<Option<UnixStream>>,
    }

    impl StoreSink {
        /// A store that observed the draining root's binding and accepted
        /// one inject event (`queued`, text `queued push`) for it.
        fn queued() -> Arc<Self> {
            let limits = bridge_core::Limits::new(1_000);
            let mut storage = bridge_core::Storage::open_in_memory(limits).unwrap();
            storage
                .register_source_tag("synthetic", "synthetic")
                .unwrap();
            let now = bridge_core::service::current_unix_millis();
            storage
                .observe_binding(draining().drain.as_ref().unwrap(), now)
                .unwrap();
            let storage = Arc::new(Mutex::new(storage));
            let custody: Arc<dyn Custody> = storage.clone();
            let sink = Arc::new(StoreSink {
                drains: AtomicUsize::new(0),
                storage,
                local: LocalDelivery::new(custody),
                ahead_ms: AtomicU64::new(0),
                stall_ms: AtomicU64::new(0),
                leaving: Mutex::new(None),
            });
            sink.publish("queued", "queued push");
            sink
        }

        /// Accepts one inject event with id `event` and payload `text` for
        /// the draining root, at the sink's current time.
        fn publish(&self, event: &str, text: &str) {
            let envelope = bridge_core::Envelope::new(
                bridge_core::PublisherId::new("synthetic").unwrap(),
                bridge_core::EventId::new(event).unwrap(),
                draining().address,
                bridge_core::Kind::new("worker.completed").unwrap(),
                bridge_core::Mode::Inject,
                bridge_core::Policy::KeepAll,
                bridge_core::Payload::new(text).unwrap(),
                bridge_core::Metadata::new(),
                None,
            )
            .unwrap();
            let now = self.now(bridge_core::service::current_unix_millis());
            self.storage
                .lock()
                .unwrap()
                .publish(&envelope, now)
                .unwrap();
        }

        /// `now_ms` on the sink's clock.
        fn now(&self, now_ms: u64) -> u64 {
            now_ms + self.ahead_ms.load(Ordering::SeqCst)
        }

        /// Sleeps for a pending stall once, so only the next reservation is
        /// slow.
        fn stall(&self) {
            let stall = self.stall_ms.swap(0, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(stall));
        }

        /// The delivery state of the accepted event `event` and its newest
        /// attempt's state (`none`); core reports nothing for an accepted
        /// event never tried.
        fn state_of(&self, event: &str) -> (DeliveryState, String) {
            self.storage
                .lock()
                .unwrap()
                .delivery_evidence("synthetic", event)
                .unwrap()
                .map_or_else(
                    || (DeliveryState::Unhanded, "none".to_owned()),
                    |evidence| (evidence.delivery, evidence.attempt_state),
                )
        }

        /// [`Self::state_of`] the `queued` event.
        fn queued_state(&self) -> (DeliveryState, String) {
            self.state_of("queued")
        }
    }

    impl DeliverySink for StoreSink {
        /// Records the binding in the store.
        fn observe_binding(&self, attestation: &Attestation, now_ms: u64) -> Result<(), String> {
            self.local.observe_binding(attestation, self.now(now_ms))
        }

        /// Reserves through the store and stalls for a pending stall, then
        /// closes a leaving hook's socket.
        fn drain_hook(
            &self,
            attestation: &Attestation,
            now_ms: u64,
            timing: &DispatchTiming,
            tool_boundary: bool,
        ) -> Result<HookSelection, String> {
            self.drains.fetch_add(1, Ordering::SeqCst);
            let drained =
                self.local
                    .drain_hook(attestation, self.now(now_ms), timing, tool_boundary);
            self.stall();
            drop(self.leaving.lock().unwrap().take());
            drained
        }

        /// Reserves beside pulled bytes through the store and stalls for a
        /// pending stall, then closes a leaving hook's socket.
        fn drain_hook_reserving(
            &self,
            attestation: &Attestation,
            now_ms: u64,
            timing: &DispatchTiming,
            tool_boundary: bool,
            reserved_wire_bytes: usize,
        ) -> Result<HookSelection, String> {
            let drained = self.local.drain_hook_reserving(
                attestation,
                self.now(now_ms),
                timing,
                tool_boundary,
                reserved_wire_bytes,
            );
            self.stall();
            drop(self.leaving.lock().unwrap().take());
            drained
        }

        /// Records the outcome in the store.
        fn record_outcome(
            &self,
            delivery: &DeliveryRef,
            outcome: Outcome,
            now_ms: u64,
        ) -> Result<(), String> {
            self.local
                .record_outcome(delivery, outcome, self.now(now_ms))
        }

        /// Records the evidence in the store.
        fn record_evidence(
            &self,
            delivery: &DeliveryRef,
            member: &(String, String),
            tier: EvidenceTier,
            detail: &str,
            now_ms: u64,
        ) -> Result<(), String> {
            self.local
                .record_evidence(delivery, member, tier, detail, self.now(now_ms))
        }
    }

    /// A channel delivering through a fresh [`StoreSink`].
    fn queued_channel() -> (Arc<StoreSink>, ChannelState) {
        let sink = StoreSink::queued();
        let channel = channel(Arc::clone(&sink));
        (sink, channel)
    }

    /// The real in-memory frame sink behind a system shadow channel.
    #[cfg(target_os = "linux")]
    fn system_store_channel(host_ms: u32, matching: bool) -> (Arc<StoreSink>, ChannelState) {
        let (sink, mut channel) = queued_channel();
        let mut config = config();
        config.deliver.clear();
        config.events.insert(
            Harness::CLAUDE_CODE.as_str().into(),
            vec![(HookKind::UserPromptSubmit, host_ms - HOST_MARGIN_MS)],
        );
        if !matching {
            config.producers.clear();
        }
        let pull = system_state(config, Duration::from_secs(3), || true);
        channel.pull = Some(Arc::new(pull));
        lock_registry(&channel.registry).fixture_install_inject_binding(&draining().address, 3);
        (sink, channel)
    }

    /// Exchanges one admitted offer of `generation` over a socket pair of a system
    /// channel and reports whether it used the ordinary no-plan path.
    #[cfg(target_os = "linux")]
    fn system_hook(
        channel: &ChannelState,
        generation: u64,
        epoch: u64,
        client: impl FnOnce(&mut BufReader<UnixStream>) + Send,
    ) -> bool {
        system_hook_as(channel, &draining_at(epoch), generation, epoch, client)
    }

    /// Like [`system_hook`] for the given `admission`.
    #[cfg(target_os = "linux")]
    fn system_hook_as(
        channel: &ChannelState,
        admission: &HookAdmission,
        generation: u64,
        epoch: u64,
        client: impl FnOnce(&mut BufReader<UnixStream>) + Send,
    ) -> bool {
        let (daemon, hook) = UnixStream::pair().unwrap();
        let mut writer = daemon.try_clone().unwrap();
        let mut reader = BufReader::new(daemon);
        let harness = Harness::CLAUDE_CODE;
        let ask = PullAsk {
            offer: PullOffer {
                generation,
                ..OFFER
            },
            ..deliver()
        };
        std::thread::scope(|scope| {
            let client = scope.spawn(|| client(&mut BufReader::new(hook)));
            let step = serve(
                channel,
                harness,
                admission,
                &payload(admission.kind, None),
                Some((ask, Some(epoch))),
                &mut reader,
                &mut writer,
            );
            let plain = matches!(step, Step::Plain);
            reply_hook(
                channel,
                crate::os::PeerIdentity {
                    pid: std::process::id(),
                    uid: 0,
                },
                harness,
                admission,
                step,
                &mut reader,
                &mut writer,
            );
            client.join().unwrap();
            plain
        })
    }

    /// Reads one hook reply under an outer test timeout.
    #[cfg(target_os = "linux")]
    fn system_reply(hook: &mut BufReader<UnixStream>) -> HookReply {
        decode_hook_reply(&read_line(hook, Duration::from_secs(4)).unwrap()).unwrap()
    }

    /// Confirms exactly the received Push reply.
    #[cfg(target_os = "linux")]
    fn confirm_system_push(hook: &mut BufReader<UnixStream>) {
        let HookReply::Channel(ChannelResponse::Inject { stdout, digest }) = system_reply(hook)
        else {
            panic!("expected Push");
        };
        assert!(stdout.contains("queued push"));
        assert!(!stdout.contains("shadow item"));
        writeln!(
            hook.get_mut(),
            "{}",
            serde_json::json!({"op": "flushed", "digest": digest})
        )
        .unwrap();
    }

    /// A short host deadline or unmatched producer does not intercept ordinary Push.
    #[cfg(target_os = "linux")]
    #[test]
    fn system_shadow_no_plan_preserves_short_hook_push() {
        for (host_ms, matching) in [(3000, true), (3000, false), (5000, false)] {
            let (sink, channel) = system_store_channel(host_ms, matching);
            assert!(system_hook(&channel, 11, 3, confirm_system_push));
            assert_eq!(sink.drains.load(Ordering::SeqCst), 1);
            assert_eq!(
                sink.queued_state(),
                (DeliveryState::HookSubmitted, "hook_submitted".into())
            );
        }
    }

    /// A hook can send its late completion before reading the server's reply.
    /// The server must leave Push queued when it never received a whole line.
    #[cfg(target_os = "linux")]
    #[test]
    fn system_shadow_incomplete_completion_leaves_push_queued() {
        use std::io::BufRead as _;

        for prefix_len in [0, 1, crate::server::MAX_REQUEST_BYTES + 1] {
            let (sink, channel) = system_store_channel(6000, true);
            assert!(!system_hook(&channel, 11, 3, |hook| {
                let HookReply::Plan(plan) = system_reply(hook) else {
                    panic!("expected plan");
                };
                hook.get_mut().write_all(&vec![b' '; prefix_len]).unwrap();
                // Wait for the daemon to decide without consuming its reply.
                // The hook sends completion first, as the real client does.
                assert!(!hook.fill_buf().unwrap().is_empty());
                complete(hook.get_mut(), &plan, vec![]);
                assert!(matches!(
                    system_reply(hook),
                    HookReply::Channel(ChannelResponse::Ok)
                ));
            }));
            assert_eq!(sink.drains.load(Ordering::SeqCst), 0);
            assert_eq!(
                sink.queued_state(),
                (DeliveryState::Unhanded, "none".into())
            );
        }
    }

    /// The peer may leave or the RPC window may expire during the final
    /// lock-protected authority read. Both leave the queued Push unreserved.
    #[cfg(target_os = "linux")]
    #[test]
    fn system_shadow_rechecks_peer_and_rpc_window_after_authority_wait() {
        for peer_leaves in [false, true] {
            let (sink, mut channel) = queued_channel();
            let root = draining();
            lock_registry(&channel.registry).fixture_install_inject_binding(&root.address, 3);
            let mut config = config();
            config.deliver.clear();
            let (daemon, hook) = UnixStream::pair().unwrap();
            let peer = hook.try_clone().unwrap();
            let mut writer = daemon.try_clone().unwrap();
            let mut reader = BufReader::new(daemon);
            let rpc_budget = Duration::from_secs(3);
            let cutoff = Instant::now() + Duration::from_millis(500);
            let window = ShadowWindow {
                reply_by: cutoff + rpc_budget,
                drain_budget: rpc_budget,
            };
            let pull = system_state(config, rpc_budget, move || {
                // The worker is inside the registry authority check when
                // either event occurs, so the final drain check must follow it.
                assert!(window.can_drain());
                if peer_leaves {
                    peer.shutdown(std::net::Shutdown::Write).unwrap();
                } else {
                    std::thread::sleep(cutoff.saturating_duration_since(Instant::now()));
                    assert!(!window.can_drain());
                }
                true
            });
            channel.pull = Some(Arc::new(pull));
            reply_hook(
                &channel,
                crate::os::PeerIdentity {
                    pid: std::process::id(),
                    uid: 0,
                },
                Harness::CLAUDE_CODE,
                &root,
                Step::Shadow(window, None),
                &mut reader,
                &mut writer,
            );
            drop((reader, writer));
            let mut hook = BufReader::new(hook);
            if peer_leaves {
                assert!(read_line(&mut hook, Duration::from_secs(1)).is_none());
            } else {
                assert!(matches!(
                    system_reply(&mut hook),
                    HookReply::Channel(ChannelResponse::Ok)
                ));
            }
            assert_eq!(sink.drains.load(Ordering::SeqCst), 0);
            assert_eq!(
                sink.queued_state(),
                (DeliveryState::Unhanded, "none".into())
            );
        }
    }

    /// A renewed binding cannot send its previous epoch's drain RPC even when
    /// the shadow completion is timely. The new epoch can still deliver Push.
    #[cfg(target_os = "linux")]
    #[test]
    fn system_shadow_rebind_before_completion_holds_stale_push() {
        let (sink, channel) = system_store_channel(8000, true);
        assert!(!system_hook(&channel, 11, 3, |hook| {
            let HookReply::Plan(plan) = system_reply(hook) else {
                panic!("expected plan");
            };
            let current = draining_at(4);
            lock_registry(&channel.registry).fixture_install_inject_binding(&current.address, 4);
            sink.observe_binding(
                current.drain.as_ref().unwrap(),
                bridge_core::service::current_unix_millis(),
            )
            .unwrap();
            complete(hook.get_mut(), &plan, vec![]);
            assert!(matches!(
                system_reply(hook),
                HookReply::Channel(ChannelResponse::Ok)
            ));
        }));
        assert_eq!(sink.drains.load(Ordering::SeqCst), 0);
        assert_eq!(
            sink.queued_state(),
            (DeliveryState::Unhanded, "none".into())
        );
        assert!(system_hook(&channel, 11, 3, |hook| {
            assert!(matches!(
                system_reply(hook),
                HookReply::Channel(ChannelResponse::Ok)
            ));
        }));
        assert_eq!(sink.drains.load(Ordering::SeqCst), 0);
        assert!(!system_hook(&channel, 11, 4, |hook| {
            let HookReply::Plan(plan) = system_reply(hook) else {
                panic!("expected plan");
            };
            complete(hook.get_mut(), &plan, vec![]);
            confirm_system_push(hook);
        }));
        assert_eq!(sink.drains.load(Ordering::SeqCst), 1);
        assert_eq!(
            sink.queued_state(),
            (DeliveryState::HookSubmitted, "hook_submitted".into())
        );
    }

    /// A system deliver plan leaves the drain RPC's full time out of its budget
    /// only when the hook may drain, still accepts no completion after that
    /// budget, and lets the reply use the reserved time.
    #[cfg(target_os = "linux")]
    #[test]
    fn system_deliver_reserves_the_drain_rpc() {
        let state = system_state(config(), Duration::from_secs(3), || true);
        let ask = deliver();
        let plan = |actor: &HookAdmission, spent_ms| {
            let offer = PullOffer { spent_ms, ..OFFER };
            let ask = PullAsk { offer, ..ask };
            state.plan_now(
                Harness::CLAUDE_CODE,
                actor,
                &payload(actor.kind, None),
                ask,
                3,
            )
        };
        let after = |ms| ask.accepted + Duration::from_millis(ms);
        let (draining, quiet) = (draining(), prompt_root());
        let planned = plan(&draining, None).unwrap();
        assert_eq!(planned.budget_end, after(3250));
        assert_eq!(planned.report_by(), after(3500));
        assert_eq!(planned.reply_by(), after(6750));
        drop(planned);
        let planned = plan(&quiet, None).unwrap();
        assert_eq!(planned.budget_end, after(6500));
        assert_eq!(planned.reply_by(), after(6750));
        drop(planned);
        assert!(plan(&draining, Some(3200)).is_none());
        assert!(plan(&quiet, Some(3200)).is_some());
    }

    /// On one system channel a shadow offer leaves the store alone and a deliver
    /// offer sends its item ahead of Push, writing the cookie only after the
    /// reply was flushed.
    #[cfg(target_os = "linux")]
    #[test]
    fn system_deliver_and_shadow_share_a_channel() {
        let (sink, mut channel) = queued_channel();
        let store = shared_store();
        let custody = Arc::clone(&store) as Arc<dyn Custody>;
        let state = PullState::system(config(), custody, Duration::from_secs(3), || true).unwrap();
        channel.pull = Some(Arc::new(state));
        let root = draining();
        lock_registry(&channel.registry).fixture_install_inject_binding(&root.address, 3);
        let answer = |hook: &mut BufReader<UnixStream>| {
            let HookReply::Plan(plan) = system_reply(hook) else {
                panic!("expected plan");
            };
            let item = reply(
                &plan.pulls[0],
                PullStatus::Ok,
                &["shadow item"],
                cookie("m1"),
            );
            complete(hook.get_mut(), &plan, vec![item]);
        };
        assert!(!system_hook(&channel, 11, 3, |hook| {
            answer(hook);
            confirm_system_push(hook);
        }));
        assert!(stored_rows(&store, &root).is_empty());

        sink.publish("later", "later push");
        assert!(!system_hook(&channel, 12, 3, |hook| {
            answer(hook);
            let HookReply::Channel(ChannelResponse::Inject { stdout, digest }) = system_reply(hook)
            else {
                panic!("expected items and Push");
            };
            let item = stdout.find("shadow item").unwrap();
            assert!(item < stdout.find("later push").unwrap(), "{stdout}");
            assert!(stored_rows(&store, &root).is_empty());
            hook.get_mut().write_all(&flushed_line(&digest)).unwrap();
        }));
        let rows = stored_rows(&store, &root);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].cookie.as_deref(), Some("m1"));
        assert_eq!(
            sink.state_of("later"),
            (DeliveryState::HookSubmitted, "hook_submitted".into())
        );
    }

    /// A session bound again, or a worker fenced, while the hook runs its producers
    /// gets no item: no cookie is written and no Push is reserved, whether or not
    /// the hook could drain Push.
    #[cfg(target_os = "linux")]
    #[test]
    fn system_deliver_change_before_completion_delivers_nothing() {
        let start = admission(HookKind::SessionStart, "s1");
        for (rebind, hook) in [true, false]
            .into_iter()
            .flat_map(|rebind| [(rebind, draining()), (rebind, start.clone())])
        {
            let (sink, mut channel) = queued_channel();
            let store = shared_store();
            let custody = Arc::clone(&store) as Arc<dyn Custody>;
            let active = Arc::new(std::sync::atomic::AtomicBool::new(true));
            let admits = Arc::clone(&active);
            let rpc = Duration::from_secs(3);
            let state = PullState::system(config(), custody, rpc, move || {
                admits.load(Ordering::SeqCst)
            });
            channel.pull = Some(Arc::new(state.unwrap()));
            let root = draining();
            lock_registry(&channel.registry).fixture_install_inject_binding(&root.address, 3);
            assert!(!system_hook_as(&channel, &hook, 12, 3, |hook| {
                let HookReply::Plan(plan) = system_reply(hook) else {
                    panic!("expected plan");
                };
                if rebind {
                    lock_registry(&channel.registry)
                        .fixture_install_inject_binding(&root.address, 4);
                } else {
                    active.store(false, Ordering::SeqCst);
                }
                let item = reply(&plan.pulls[0], PullStatus::Ok, &["stale"], cookie("m1"));
                complete(hook.get_mut(), &plan, vec![item]);
                assert!(matches!(
                    system_reply(hook),
                    HookReply::Channel(ChannelResponse::Ok)
                ));
            }));
            let rows = stored_rows(&store, &root);
            assert!(rows.is_empty(), "rebind: {rebind}, {}", hook.kind.as_str());
            assert_eq!(
                sink.queued_state(),
                (DeliveryState::Unhanded, "none".into())
            );
        }
    }

    /// A deliver reply that can no longer fit the whole drain RPC still carries
    /// its items and leaves Push queued; one that fits drains Push.
    #[cfg(target_os = "linux")]
    #[test]
    fn system_deliver_skips_a_drain_that_no_longer_fits() {
        for (left_ms, drained) in [(2_000, false), (20_000, true)] {
            let (sink, mut channel) = queued_channel();
            let rpc = Duration::from_secs(3);
            channel.pull = Some(Arc::new(system_state(config(), rpc, || true)));
            let root = draining();
            lock_registry(&channel.registry).fixture_install_inject_binding(&root.address, 3);
            let pulled = Pulled {
                text: "brief".into(),
                pending: Vec::new(),
                reply_by: Instant::now() + Duration::from_millis(left_ms),
                drain_budget: rpc,
                completion: None,
            };
            let (daemon, hook) = UnixStream::pair().unwrap();
            let mut writer = daemon.try_clone().unwrap();
            let mut reader = BufReader::new(daemon);
            let hook = std::thread::spawn(move || {
                let mut hook = BufReader::new(hook);
                let HookReply::Channel(ChannelResponse::Inject { stdout, digest }) =
                    system_reply(&mut hook)
                else {
                    panic!("expected the item");
                };
                hook.get_mut().write_all(&flushed_line(&digest)).unwrap();
                stdout
            });
            reply_hook(
                &channel,
                crate::os::PeerIdentity {
                    pid: std::process::id(),
                    uid: 0,
                },
                Harness::CLAUDE_CODE,
                &root,
                Step::Pulled(pulled),
                &mut reader,
                &mut writer,
            );
            let stdout = hook.join().unwrap();
            assert!(stdout.contains("brief"), "{stdout}");
            assert_eq!(stdout.contains("queued push"), drained, "{stdout}");
            let expected = if drained {
                (DeliveryState::HookSubmitted, "hook_submitted".into())
            } else {
                (DeliveryState::Unhanded, "none".into())
            };
            assert_eq!(sink.queued_state(), expected);
        }
    }

    /// Plays one root `UserPromptSubmit` pull hook on a fresh queued channel:
    /// `adjust` changes the plan's timing before the exchange, `epoch` is the
    /// binding's epoch read after the wait (see [`serve_completed`]), and the
    /// completion carries an `ok` reply (item `brief`, cookie `m1`) and an
    /// `empty` one (cookie `q1`). Returns the lines the hook received, the
    /// queued push's states and which planned pulls have a stored cookie.
    fn contended(
        adjust: impl FnOnce(&mut Planned<'_>),
        epoch: impl FnOnce(&mut Option<UnixStream>) -> Option<u64>,
    ) -> (Vec<HookReply>, (DeliveryState, String), Vec<bool>) {
        let (sink, channel) = queued_channel();
        let state = channel.pull.as_deref().unwrap();
        let ups = payload(HookKind::UserPromptSubmit, None);
        let root = draining();
        let plan = || {
            state
                .plan_now(Harness::CLAUDE_CODE, &root, &ups, deliver(), 3)
                .unwrap()
        };
        let mut planned = plan();
        adjust(&mut planned);
        let pulls = &planned.plan().pulls;
        let sent = vec![
            reply(&pulls[0], PullStatus::Ok, &["brief"], cookie("m1")),
            reply(&pulls[1], PullStatus::Empty, &[], cookie("q1")),
        ];
        let lines = serve_completed(&channel, planned, sent, false, epoch);
        let stored = plan()
            .plan()
            .pulls
            .iter()
            .map(|pull| pull.request.last_delivered.is_some())
            .collect();
        (lines, sink.queued_state(), stored)
    }

    /// A completion that arrived on time stays timely while the epoch read
    /// waits on a busy registry past the due time: the reply carries the pulled
    /// item and the ready push, and the epoch read after the wait decides
    /// freshness, so a binding that changed meanwhile gets the push alone.
    /// Controls deliver nothing and keep the push queued: a late completion
    /// (its epoch is never read), a client that leaves during the read, and a
    /// read that outlasts the safe reply time.
    #[test]
    fn registry_contention_after_a_timely_completion_keeps_pull_and_push() {
        let pause = |ms: u64| std::thread::sleep(Duration::from_millis(ms));
        let abandoned = |lines: &[HookReply]| {
            matches!(
                lines,
                [HookReply::Plan(_), HookReply::Channel(ChannelResponse::Ok)]
            )
        };
        let queued = (DeliveryState::Unhanded, "none".to_owned());
        // Due 300 ms after sending; the read takes 400 ms, well inside the
        // event's 6500 ms ceiling.
        let soon = |planned: &mut Planned<'_>| planned.plan.deadline_ms = 50;
        let (lines, (_, attempt), stored) = contended(soon, |_| {
            pause(400);
            Some(3)
        });
        assert!(matches!(
            lines.as_slice(),
            [
                HookReply::Plan(_),
                HookReply::Channel(ChannelResponse::Inject { stdout, .. })
            ] if stdout.contains("brief") && stdout.contains("queued push")
        ));
        // Handed in the reply; this hook sends no flush confirmation.
        assert_eq!(attempt, "outcome_unknown");
        assert_eq!(stored, [false, true]);
        // The binding moved on during the wait: no stale pulled item.
        let (lines, _, stored) = contended(soon, |_| {
            pause(400);
            Some(4)
        });
        assert!(matches!(
            lines.as_slice(),
            [
                HookReply::Plan(_),
                HookReply::Channel(ChannelResponse::Inject { stdout, .. })
            ] if !stdout.contains("brief") && stdout.contains("queued push")
        ));
        assert_eq!(stored, [false, false]);
        // Late: the budget ran out before the completion arrived.
        let late = |planned: &mut Planned<'_>| {
            planned.budget_end = Instant::now()
                .checked_sub(Duration::from_millis(REPORT_MARGIN_MS + 1))
                .unwrap();
        };
        let (lines, states, stored) =
            contended(late, |_| unreachable!("a late completion reads no epoch"));
        assert!(abandoned(&lines));
        assert_eq!((states, stored), (queued.clone(), vec![false, false]));
        // The client leaves during the read.
        let (lines, states, stored) = contended(
            |_| {},
            |hook| {
                drop(hook.take());
                Some(3)
            },
        );
        assert!(abandoned(&lines));
        assert_eq!((states, stored), (queued.clone(), vec![false, false]));
        // The read outlasts the safe reply time: the budget end plus the
        // report margin, 350 ms away, is also the due time here.
        let tight = |planned: &mut Planned<'_>| {
            planned.budget_end = Instant::now() + Duration::from_millis(100);
        };
        let (lines, states, stored) = contended(tight, |_| {
            pause(450);
            Some(3)
        });
        assert!(abandoned(&lines));
        assert_eq!((states, stored), (queued, vec![false, false]));
    }

    /// A hook that leaves while its push frames are reserved was sent no reply
    /// byte: the frames are recorded known unsent, so core requeues them; no
    /// pulled cookie is written; and once core's retry delay has passed the
    /// next live hook receives and confirms the same event. Covered: a pull
    /// hook that left after the exchange's own liveness check, and a plain
    /// hook whose socket closed entirely, which a reply write would hit.
    #[test]
    fn a_hook_leaving_during_reservation_keeps_its_push_queued() {
        let (sink, channel) = queued_channel();
        let state = channel.pull.as_deref().unwrap();
        let ups = payload(HookKind::UserPromptSubmit, None);
        let root = draining();
        let plan = || {
            state
                .plan_now(Harness::CLAUDE_CODE, &root, &ups, deliver(), 3)
                .unwrap()
        };
        let peer = crate::os::PeerIdentity {
            pid: std::process::id(),
            uid: 0,
        };
        let deferred = (DeliveryState::Unhanded, "known_unsent".to_owned());
        // The pull hook is still there after the exchange, then leaves while
        // custody reserves: nothing follows the plan.
        let planned = plan();
        let sent = vec![reply(
            &planned.plan().pulls[0],
            PullStatus::Ok,
            &["brief"],
            cookie("m1"),
        )];
        let lines = serve_completed(&channel, planned, sent, false, |hook| {
            *sink.leaving.lock().unwrap() = hook.take();
            Some(3)
        });
        assert!(matches!(lines.as_slice(), [HookReply::Plan(_)]), "no reply");
        assert_eq!(sink.queued_state(), deferred);
        assert!(plan().plan().pulls[0].request.last_delivered.is_none());
        // Past the retry delay, a plain hook's socket closes entirely.
        sink.ahead_ms.fetch_add(5_000, Ordering::SeqCst);
        let (daemon, hook) = UnixStream::pair().unwrap();
        *sink.leaving.lock().unwrap() = Some(hook);
        let mut writer = daemon.try_clone().unwrap();
        let mut reader = BufReader::new(daemon);
        reply_hook(
            &channel,
            peer,
            Harness::CLAUDE_CODE,
            &root,
            Step::Plain,
            &mut reader,
            &mut writer,
        );
        assert_eq!(sink.queued_state(), deferred);
        // The next live hook gets the same event and confirms it.
        sink.ahead_ms.fetch_add(5_000, Ordering::SeqCst);
        let (daemon, hook) = UnixStream::pair().unwrap();
        let live = std::thread::spawn(move || {
            let mut reader = BufReader::new(hook.try_clone().unwrap());
            let HookReply::Channel(ChannelResponse::Inject { stdout, digest }) =
                received(&mut reader)
            else {
                panic!("expected a context reply");
            };
            assert_eq!(sha256_hex(stdout.as_bytes()), digest);
            let mut line = serde_json::to_vec(&ChannelRequest::Flushed { digest }).unwrap();
            line.push(b'\n');
            let mut hook = hook;
            hook.write_all(&line).unwrap();
            // Present until the daemon has recorded the outcome.
            let _ = reader.read_to_end(&mut Vec::new());
            stdout
        });
        let mut writer = daemon.try_clone().unwrap();
        let mut reader = BufReader::new(daemon);
        reply_hook(
            &channel,
            peer,
            Harness::CLAUDE_CODE,
            &root,
            Step::Plain,
            &mut reader,
            &mut writer,
        );
        drop((reader, writer));
        assert!(live.join().unwrap().contains("queued push"));
        assert_eq!(
            sink.queued_state(),
            (DeliveryState::HookSubmitted, "hook_submitted".to_owned())
        );
    }

    /// Serves one plain hook of the draining root on `channel` whose client
    /// stays until the daemon is done: it checks a context reply's digest and
    /// confirms it with `flushed`. Returns that reply's stdout, or `None` when
    /// the hook got `ok`.
    fn live_hook(channel: &ChannelState) -> Option<String> {
        let (daemon, hook) = UnixStream::pair().unwrap();
        let live = std::thread::spawn(move || {
            let mut hook = hook;
            let mut reader = BufReader::new(hook.try_clone().unwrap());
            let stdout = match received(&mut reader) {
                HookReply::Channel(ChannelResponse::Inject { stdout, digest }) => {
                    assert_eq!(sha256_hex(stdout.as_bytes()), digest);
                    let mut line = serde_json::to_vec(&ChannelRequest::Flushed { digest }).unwrap();
                    line.push(b'\n');
                    hook.write_all(&line).unwrap();
                    Some(stdout)
                }
                HookReply::Channel(ChannelResponse::Ok) => None,
                _ => panic!("expected a context reply or ok"),
            };
            // Present until the daemon has recorded the outcome.
            let _ = reader.read_to_end(&mut Vec::new());
            stdout
        });
        let peer = crate::os::PeerIdentity {
            pid: std::process::id(),
            uid: 0,
        };
        let mut writer = daemon.try_clone().unwrap();
        let mut reader = BufReader::new(daemon);
        reply_hook(
            channel,
            peer,
            Harness::CLAUDE_CODE,
            &draining(),
            Step::Plain,
            &mut reader,
            &mut writer,
        );
        drop((reader, writer));
        live.join().unwrap()
    }

    /// A timely pulled reply whose push reservation lasts past the plan's
    /// safe reply time is not written. No reply byte has left, so the hook
    /// gets `ok`, the reserved push is recorded known unsent, and the pulled
    /// item goes unacknowledged: its `ok` reply's cookie stays unwritten, while
    /// the `empty` reply's cookie, written at assembly, stays. Past core's
    /// retry delay the next hook gets that push exactly once, and a push
    /// confirmed earlier is never handed again.
    #[test]
    fn a_reply_late_after_its_reservation_defers_push_and_skips_pull() {
        let (sink, channel) = queued_channel();
        let state = channel.pull.as_deref().unwrap();
        let ups = payload(HookKind::UserPromptSubmit, None);
        let root = draining();
        let plan = || {
            state
                .plan_now(Harness::CLAUDE_CODE, &root, &ups, deliver(), 3)
                .unwrap()
        };
        let stored = || {
            plan()
                .plan()
                .pulls
                .iter()
                .map(|pull| pull.request.last_delivered.is_some())
                .collect::<Vec<_>>()
        };
        let submitted = (DeliveryState::HookSubmitted, "hook_submitted".to_owned());
        // A live hook finishes the first push.
        assert!(live_hook(&channel).unwrap().contains("queued push"));
        assert_eq!(sink.queued_state(), submitted);
        sink.publish("second", "second push");
        assert_eq!(stored(), [false, false]);
        // The completion is timely and the safe reply time is 450 ms away,
        // but reserving the second push takes 900 ms.
        let mut planned = plan();
        planned.budget_end = Instant::now() + Duration::from_millis(200);
        let pulls = &planned.plan().pulls;
        let sent = vec![
            reply(&pulls[0], PullStatus::Ok, &["brief"], cookie("m1")),
            reply(&pulls[1], PullStatus::Empty, &[], cookie("q1")),
        ];
        sink.stall_ms.store(900, Ordering::SeqCst);
        let ticks = state.memory().clock;
        let lines = serve_completed(&channel, planned, sent, false, |_| Some(3));
        assert!(matches!(
            lines.as_slice(),
            [HookReply::Plan(_), HookReply::Channel(ChannelResponse::Ok)]
        ));
        // Every cookie commit attempt ticks the clock, even one this
        // registry, without a binding, would refuse: only the `empty`
        // reply's commit at assembly happened.
        assert_eq!(state.memory().clock - ticks, 1);
        assert_eq!(
            sink.state_of("second"),
            (DeliveryState::Unhanded, "known_unsent".to_owned())
        );
        assert_eq!(sink.queued_state(), submitted);
        assert_eq!(stored(), [false, true]);
        // Past the retry delay the next hook gets only the deferred push.
        sink.ahead_ms.fetch_add(5_000, Ordering::SeqCst);
        let stdout = live_hook(&channel).unwrap();
        assert_eq!(stdout.matches("second push").count(), 1);
        assert!(!stdout.contains("queued push") && !stdout.contains("brief"));
        assert_eq!(sink.state_of("second"), submitted);
        // Nothing is handed again.
        sink.ahead_ms.fetch_add(5_000, Ordering::SeqCst);
        assert_eq!(live_hook(&channel), None);
        assert_eq!(sink.queued_state(), submitted);
        assert_eq!(stored(), [false, true]);
        assert_eq!(state.memory().active, 0);
    }

    /// A fresh queued-push channel whose registry holds the draining root's
    /// binding at epoch 3, so a matching flush commits pulled cookies.
    fn bound_channel() -> (Arc<StoreSink>, ChannelState) {
        let (sink, channel) = queued_channel();
        lock_registry(&channel.registry).fixture_install_inject_binding(&draining().address, 3);
        (sink, channel)
    }

    /// The `pull_complete` wire line for `event_key` with `results`, newline
    /// included.
    fn completion_line(event_key: &str, results: Vec<PullResult>) -> Vec<u8> {
        let complete = ChannelRequest::PullComplete {
            event_key: event_key.to_owned(),
            results,
        };
        let mut line = serde_json::to_vec(&complete).unwrap();
        line.push(b'\n');
        line
    }

    /// The `flushed` wire line of `digest`.
    fn flushed_line(digest: &str) -> Vec<u8> {
        let mut line =
            serde_json::to_vec(&serde_json::json!({"op": "flushed", "digest": digest})).unwrap();
        line.push(b'\n');
        line
    }

    /// Serves `planned` for the draining root on `channel` through the real
    /// exchange and reply path. The hook completes the plan at once with its
    /// memory `ok` (`brief`, cookie `m1`) and quota `empty` (cookie `q1`)
    /// replies, reads the `inject` reply, then hands `confirm` its sending
    /// side, the exact completion line and the reply digest. Returns every
    /// line the hook received until the daemon closed.
    fn confirm_after(
        channel: &ChannelState,
        planned: Planned<'_>,
        confirm: impl FnOnce(&mut UnixStream, &[u8], &str) + Send,
    ) -> Vec<HookReply> {
        let root = draining();
        let (daemon, hook) = UnixStream::pair().unwrap();
        std::thread::scope(|scope| {
            let client = scope.spawn(move || {
                let mut hook_in = BufReader::new(hook.try_clone().unwrap());
                let mut hook = hook;
                let HookReply::Plan(plan) = received(&mut hook_in) else {
                    panic!("expected a plan");
                };
                let pulls = &plan.pulls;
                let results = vec![
                    reply(&pulls[0], PullStatus::Ok, &["brief"], cookie("m1")),
                    reply(&pulls[1], PullStatus::Empty, &[], cookie("q1")),
                ];
                let line = completion_line(&plan.event_key, results);
                hook.write_all(&line).unwrap();
                let mut lines = vec![HookReply::Plan(plan)];
                let mut text = String::new();
                let mut confirm = Some(confirm);
                // A daemon that closes with confirmation bytes unread resets
                // the connection; that ends the replies too.
                while std::io::BufRead::read_line(&mut hook_in, &mut text).unwrap_or(0) > 0 {
                    let reply = decode_hook_reply(&text).unwrap();
                    if let HookReply::Channel(ChannelResponse::Inject { digest, .. }) = &reply
                        && let Some(confirm) = confirm.take()
                    {
                        confirm(&mut hook, &line, digest);
                    }
                    lines.push(reply);
                    text.clear();
                }
                lines
            });
            let mut writer = daemon.try_clone().unwrap();
            let mut reader = BufReader::new(daemon);
            let step = planned.serve(&mut reader, &mut writer, || Some(3), None);
            let peer = crate::os::PeerIdentity {
                pid: std::process::id(),
                uid: 0,
            };
            reply_hook(
                channel,
                peer,
                Harness::CLAUDE_CODE,
                &root,
                step,
                &mut reader,
                &mut writer,
            );
            drop((reader, writer));
            client.join().unwrap()
        })
    }

    /// After the one accepted completion, the confirmation read consumes up
    /// to two byte-identical repeats under its original deadline. They write
    /// nothing, drain nothing and commit nothing, so the matching `flushed`
    /// still confirms push and the pulled cookie exactly once. A third repeat,
    /// a conflicting or foreign completion, or a `flushed` after the original
    /// deadline leaves the reply unconfirmed: push becomes an unknown outcome,
    /// the delivered `ok` cookie stays unwritten, and the `empty` cookie
    /// committed at assembly stays.
    #[test]
    fn repeated_completions_are_consumed_only_within_their_bound() {
        type Confirm = fn(&mut UnixStream, &[u8], &str);
        /// Any byte-different line: the same completion with a space before
        /// its newline.
        fn respaced(line: &[u8]) -> Vec<u8> {
            let mut changed = line[..line.len() - 1].to_vec();
            changed.extend_from_slice(b" \n");
            changed
        }
        let cases: [(&str, Confirm); 6] = [
            ("two repeats", |hook, line, digest| {
                let mut lines = [line, line].concat();
                lines.extend(flushed_line(digest));
                hook.write_all(&lines).unwrap();
            }),
            // The daemon closes at the refused line, so a later write may fail.
            ("third repeat", |hook, line, digest| {
                for _ in 0..3 {
                    hook.write_all(line).unwrap();
                }
                let _ = hook.write_all(&flushed_line(digest));
            }),
            ("conflict", |hook, line, digest| {
                let completion: serde_json::Value = serde_json::from_slice(line).unwrap();
                let mut results: Vec<PullResult> =
                    serde_json::from_value(completion["results"].clone()).unwrap();
                results[0].ms += 1;
                let key = completion["event_key"].as_str().unwrap();
                hook.write_all(&completion_line(key, results)).unwrap();
                let _ = hook.write_all(&flushed_line(digest));
            }),
            ("not byte-identical", |hook, line, digest| {
                hook.write_all(&respaced(line)).unwrap();
                let _ = hook.write_all(&flushed_line(digest));
            }),
            ("foreign key", |hook, line, digest| {
                let completion: serde_json::Value = serde_json::from_slice(line).unwrap();
                let results = serde_json::from_value(completion["results"].clone()).unwrap();
                hook.write_all(&completion_line("ev-foreign", results))
                    .unwrap();
                let _ = hook.write_all(&flushed_line(digest));
            }),
            ("no extension", |hook, line, digest| {
                // The confirmation deadline is 1 s after the reply was
                // written. Each repeat comes within it, but the `flushed`
                // after it would match only if a repeat renewed it.
                std::thread::sleep(Duration::from_millis(400));
                hook.write_all(line).unwrap();
                std::thread::sleep(Duration::from_millis(200));
                hook.write_all(line).unwrap();
                std::thread::sleep(Duration::from_millis(600));
                let _ = hook.write_all(&flushed_line(digest));
            }),
        ];
        for (case, confirm) in cases {
            let (sink, mut channel) = bound_channel();
            if case == "no extension" {
                channel.timing.handoff_ms = 1_000;
            }
            let state = channel.pull.as_deref().unwrap();
            let ups = payload(HookKind::UserPromptSubmit, None);
            let root = draining();
            let plan = || {
                state
                    .plan_now(Harness::CLAUDE_CODE, &root, &ups, deliver(), 3)
                    .unwrap()
            };
            let stored = || {
                plan()
                    .plan()
                    .pulls
                    .iter()
                    .map(|pull| pull.request.last_delivered.is_some())
                    .collect::<Vec<_>>()
            };
            let planned = plan();
            let ticks = state.memory().clock;
            let lines = confirm_after(&channel, planned, confirm);
            // One reply, never a duplicate, carrying the item and push.
            assert!(
                matches!(
                    lines.as_slice(),
                    [
                        HookReply::Plan(_),
                        HookReply::Channel(ChannelResponse::Inject { stdout, .. })
                    ] if stdout.matches("brief").count() == 1
                        && stdout.matches("queued push").count() == 1
                ),
                "{case}"
            );
            // Every cookie commit attempt ticks the clock once: the `empty`
            // reply's at assembly, then only a confirmed reply's.
            let confirmed = case == "two repeats";
            let commits = if confirmed { 2 } else { 1 };
            assert_eq!(state.memory().clock - ticks, commits, "{case}");
            assert_eq!(stored(), [confirmed, true], "{case}");
            let (delivery, attempt) = sink.queued_state();
            if confirmed {
                assert_eq!(delivery, DeliveryState::HookSubmitted, "{case}");
            } else {
                assert_eq!(attempt, "outcome_unknown", "{case}");
            }
            assert_eq!(state.memory().active, 0, "{case}");
        }
    }

    /// The largest possible Pull reservation and the largest single Push frame
    /// with its note fit together in the bounded hook reply. Every size comes
    /// from the real configuration, protocol and framing bounds, so raising a
    /// limit makes this fail instead of silently overflowing the reply.
    #[test]
    fn maximum_pull_reservation_and_push_frame_fit_the_hook_reply_bound() {
        use bridge_core::dispatch::MAX_HOOK_RESERVED_WIRE_BYTES;
        use bridge_core::framing::{MAX_FRAMED_BYTES, MAX_RECIPIENT_NOTE_BYTES, RecipientNote};
        use bridge_protocol::pull::MAX_PULL_ITEMS;

        let items = MAX_PLAN_PULLS * MAX_PULL_ITEMS;
        let budget = MAX_BUDGET_BYTES as usize;
        assert!(budget >= items, "every item needs at least one byte");
        let per_item = budget / items;
        let extra = budget % items;
        let items: Vec<PullItem> = (0..items)
            .map(|index| {
                let bytes = per_item + if index < extra { 1 } else { 0 };
                PullItem::new("test.item", "\"".repeat(bytes)).unwrap()
            })
            .collect();
        assert_eq!(
            items
                .iter()
                .map(|item| item.text.as_str().len())
                .sum::<usize>(),
            budget
        );
        let text = items
            .iter()
            .map(|item| item.text.as_str())
            .collect::<Vec<_>>()
            .join("\n\n");
        let pulled = Pulled {
            text,
            pending: Vec::new(),
            reply_by: Instant::now(),
            drain_budget: Duration::ZERO,
            completion: None,
        };
        let reservation = pulled.reserved_wire_bytes();
        // Quotes and the separator are the worst JSON escaping: twice-escaped
        // text is exactly the reservation the reply accounting sets aside.
        let doubled = serde_json::to_vec(&format!("{}\n\n", pulled.text()))
            .unwrap()
            .len()
            * 2;
        assert_eq!(reservation, doubled, "reservation covers escaping");

        // The largest frame manifest plus the largest configured note budget.
        let manifest = "\"".repeat(MAX_FRAMED_BYTES);
        let note_text = "\"".repeat(MAX_RECIPIENT_NOTE_BYTES - 1);
        let note = RecipientNote::new(&note_text).unwrap();
        assert_eq!(note.framed_bytes(), MAX_RECIPIENT_NOTE_BYTES);
        let manifest_wire = serde_json::to_vec(&manifest).unwrap().len() * 2;
        let note_wire = note.framed_bytes() * 4;
        let push_frame = manifest_wire + note_wire;
        let total = reservation + push_frame;
        assert!(
            total <= MAX_HOOK_RESERVED_WIRE_BYTES,
            "pull reservation {reservation} + push frame {push_frame} = {total} exceeds {}",
            MAX_HOOK_RESERVED_WIRE_BYTES
        );
    }

    /// One hook reply never exceeds what its harness hands over whole: a
    /// producer that does not fit is dropped whole with its cookie unwritten,
    /// and a Push frame that does not fit beside the items stays queued.
    #[test]
    fn a_reply_stays_within_the_harness_context_limit() {
        let ceiling = hook_context_bytes(Harness::CLAUDE_CODE).unwrap();
        let root = draining();
        let ups = payload(HookKind::UserPromptSubmit, None);
        // The two items take the ceiling exactly with their blank line, or
        // one byte more.
        for (over, delivered) in [(0, [true, true]), (1, [true, false])] {
            let state = PullState::in_memory(config());
            let plan = || {
                state
                    .plan_now(Harness::CLAUDE_CODE, &root, &ups, deliver(), 3)
                    .unwrap()
            };
            let quota = "q".repeat(4_000);
            let memory = "m".repeat(ceiling - 2 - quota.len() + over);
            let pulled = play(plan(), Some(3), move |plan| {
                Some(vec![
                    reply(&plan.pulls[0], PullStatus::Ok, &[&memory], cookie("m1")),
                    reply(&plan.pulls[1], PullStatus::Ok, &[&quota], cookie("q1")),
                ])
            })
            .unwrap();
            assert_eq!(pulled.text().len() == ceiling, delivered[1]);
            assert!(pulled.text().len() <= ceiling);
            flush(&state, pulled, 3);
            let again = plan();
            let pulls = &again.plan().pulls;
            let stored = pulls.iter().map(|p| p.request.last_delivered.is_some());
            assert_eq!(stored.collect::<Vec<_>>(), delivered);
        }

        for (item, fits) in [(1_000, true), (ceiling - 100, false)] {
            let (sink, channel) = queued_channel();
            let pulled = Pulled {
                text: "i".repeat(item),
                pending: Vec::new(),
                reply_by: Instant::now() + Duration::from_secs(60),
                drain_budget: Duration::ZERO,
                completion: None,
            };
            let reserved = pulled.reserved_wire_bytes();
            let drained = channel.delivery.drain_hook_reserving(
                root.drain.as_ref().unwrap(),
                bridge_core::service::current_unix_millis(),
                &channel.timing,
                true,
                reserved,
            );
            let HookSelection::Frames(frames) = drained.unwrap() else {
                panic!("expected frames");
            };
            assert_eq!(frames.len(), usize::from(fits));
            let push: usize = frames.iter().map(|(_, r)| r.recipient_text().len()).sum();
            assert!(item + 2 + push <= ceiling);
            assert_eq!(sink.queued_state().0 == DeliveryState::Unhanded, !fits);
        }
    }

    /// The test configuration with one more producer, `lint`, for every tool
    /// result; `repeats` is its promise to offer undelivered text again.
    fn tool_config(repeats: Option<bool>) -> PullConfig {
        let mut config = config();
        let mut lint = config.producers[1].clone();
        lint.name = "lint".into();
        lint.order = 50;
        lint.events = vec![HookKind::PostToolUse];
        lint.tools = lint
            .argv
            .keys()
            .map(|harness| (harness.clone(), vec!["*".to_owned()]))
            .collect();
        lint.max_bytes = 16 * 1024;
        lint.repeats = repeats;
        config.producers.push(lint);
        config
    }

    /// The draining root's hook of `kind`.
    fn draining_kind(kind: HookKind) -> HookAdmission {
        let mut admitted = draining();
        admitted.kind = kind;
        if !kind.is_context_point() {
            admitted.drain = None;
        }
        admitted
    }

    /// What one hook of [`event`] got.
    struct Got {
        /// The first planned producer's request; `None` when nothing ran.
        request: Option<PullRequestV1>,
        /// The confirmed context, `None` for `ok`.
        context: Option<String>,
    }

    /// Serves one hook of `kind` for the draining root, offering `generation`,
    /// through [`serve`] and `reply_hook`. The hook answers a plan with one
    /// item `text` and cookie `mark` from its first producer and nothing from
    /// the others, and confirms the context it gets.
    fn event(
        channel: &ChannelState,
        kind: HookKind,
        generation: u64,
        text: &str,
        mark: &str,
    ) -> Got {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        let call = format!("turn-{}", CALLS.fetch_add(1, Ordering::SeqCst));
        let root = draining_kind(kind);
        let (daemon, hook) = UnixStream::pair().unwrap();
        std::thread::scope(|scope| {
            let client = scope.spawn(move || {
                let mut hook_in = BufReader::new(hook.try_clone().unwrap());
                let mut hook = hook;
                let mut got = Got {
                    request: None,
                    context: None,
                };
                let mut answer = received(&mut hook_in);
                if let HookReply::Plan(plan) = &answer {
                    let results = plan
                        .pulls
                        .iter()
                        .enumerate()
                        .map(|(index, pull)| match index {
                            0 => reply(pull, PullStatus::Ok, &[text], cookie(mark)),
                            _ => reply(pull, PullStatus::Empty, &[], PullCookieUpdate::Keep),
                        })
                        .collect();
                    got.request = Some(plan.pulls[0].request.clone());
                    complete(&mut hook, plan, results);
                    answer = received(&mut hook_in);
                }
                match answer {
                    HookReply::Channel(ChannelResponse::Inject { stdout, digest }) => {
                        hook.write_all(&flushed_line(&digest)).unwrap();
                        let stdout: serde_json::Value = serde_json::from_str(&stdout).unwrap();
                        let context = &stdout["hookSpecificOutput"]["additionalContext"];
                        got.context = Some(context.as_str().unwrap().to_owned());
                    }
                    HookReply::Channel(ChannelResponse::Ok) => {}
                    _ => panic!("expected a context reply or ok"),
                }
                // Present until the daemon has recorded the outcome.
                let _ = hook_in.read_to_end(&mut Vec::new());
                got
            });
            let mut writer = daemon.try_clone().unwrap();
            let mut reader = BufReader::new(daemon);
            let harness = Harness::CLAUDE_CODE;
            let offer = PullOffer {
                generation,
                ..OFFER
            };
            let ask = PullAsk { offer, ..deliver() };
            let step = serve(
                channel,
                harness,
                &root,
                &payload(kind, is_tool_event(kind).then_some(&call)),
                Some((ask, Some(3))),
                &mut reader,
                &mut writer,
            );
            let peer = crate::os::PeerIdentity {
                pid: std::process::id(),
                uid: 0,
            };
            reply_hook(
                channel,
                peer,
                harness,
                &root,
                step,
                &mut reader,
                &mut writer,
            );
            drop((reader, writer));
            client.join().unwrap()
        })
    }

    /// The cookie text a request reported as last delivered.
    fn last_cookie(got: &Got) -> Option<String> {
        let last = got.request.as_ref()?.last_delivered.as_ref()?;
        Some(last.cookie.as_ref()?.as_str().to_owned())
    }

    /// An item that leaves no room for a push frame beside it.
    fn filling() -> String {
        "i".repeat(hook_context_bytes(Harness::CLAUDE_CODE).unwrap() - 10)
    }

    /// The states a hook channel can plan deliver with: standalone, and on
    /// Linux a system account whose drain is a coordinator RPC.
    fn deliver_states(config: &PullConfig) -> Vec<PullState> {
        vec![
            PullState::in_memory(config.clone()),
            #[cfg(target_os = "linux")]
            system_state(config.clone(), Duration::from_secs(3), || true),
        ]
    }

    /// Producers that fill every reply hold a message back for three hooks. The
    /// fourth carries the message alone, once, and runs no producer, so the next
    /// request still names the cookie of the last delivered item. Push never
    /// takes two turns in a row, however many messages wait.
    #[test]
    fn producers_that_fill_every_event_cannot_hold_push_back() {
        let submitted = (DeliveryState::HookSubmitted, "hook_submitted".to_owned());
        for (kind, repeats) in [
            (HookKind::UserPromptSubmit, None),
            (HookKind::PostToolUse, Some(true)),
        ] {
            for state in deliver_states(&tool_config(repeats)) {
                let (sink, mut channel) = bound_channel();
                channel.pull = Some(Arc::new(state));
                let item = filling();
                for index in 0..3 {
                    let got = event(&channel, kind, 12, &item, &format!("c{index}"));
                    assert_eq!(got.context.as_ref(), Some(&item), "whole item, alone");
                    assert_eq!(sink.queued_state().0, DeliveryState::Unhanded);
                }
                let got = event(&channel, kind, 12, &item, "never");
                assert!(got.request.is_none(), "no producer runs");
                let context = got.context.unwrap();
                assert_eq!(context.matches("queued push").count(), 1);
                assert!(!context.contains("iii"));
                assert_eq!(sink.queued_state(), submitted);
                let got = event(&channel, kind, 12, &item, "c4");
                assert_eq!(last_cookie(&got).as_deref(), Some("c2"));
                assert_eq!(got.context.as_ref(), Some(&item));

                // A backlog of messages that each need a reply of their own.
                for index in 0..3 {
                    sink.publish(&format!("more-{index}"), &"m".repeat(8_000));
                }
                let turns: String = (0..12)
                    .map(|_| {
                        let got = event(&channel, kind, 12, &item, "c5");
                        if got.request.is_some() { 'i' } else { 'P' }
                    })
                    .collect();
                assert_eq!(turns, "iiPiiiPiiiPi");
                for index in 0..3 {
                    assert_eq!(sink.state_of(&format!("more-{index}")), submitted);
                }
            }
        }
    }

    /// A message above the harness limit never fits beside an item, however
    /// small. It goes out alone, once, after three replies with items.
    #[test]
    fn a_message_above_the_limit_gets_a_reply_of_its_own() {
        let (sink, channel) = bound_channel();
        let kind = HookKind::UserPromptSubmit;
        let big = "b".repeat(12_000);
        sink.publish("big", &big);
        let first = event(&channel, kind, 12, "brief", "c").context.unwrap();
        assert!(first.contains("queued push"), "a fitting message shares");
        let mut seen = 0;
        for index in 1..8 {
            let got = event(&channel, kind, 12, "brief", "c");
            let context = got.context.unwrap();
            seen += context.matches(&big).count();
            assert_eq!(got.request.is_none(), index == 3);
            assert_eq!(context.contains("brief"), index != 3);
        }
        assert_eq!(seen, 1);
        assert_eq!(sink.state_of("big").0, DeliveryState::HookSubmitted);
    }

    /// A session brief has no later event. `SessionStart` drains no Push, so an
    /// overdue message leaves the brief alone and takes the next prompt.
    #[test]
    fn a_session_brief_is_delivered_while_a_message_waits() {
        let (sink, channel) = bound_channel();
        for _ in 0..3 {
            event(&channel, HookKind::UserPromptSubmit, 12, &filling(), "c");
        }
        for _ in 0..2 {
            let got = event(&channel, HookKind::SessionStart, 12, "brief", "s");
            assert_eq!(got.context.as_deref(), Some("brief"));
            assert_eq!(sink.queued_state().0, DeliveryState::Unhanded);
        }
        let got = event(&channel, HookKind::UserPromptSubmit, 12, "state", "c");
        assert!(got.request.is_none());
        assert!(got.context.unwrap().contains("queued push"));
        let got = event(&channel, HookKind::UserPromptSubmit, 12, "state", "c");
        assert_eq!(last_cookie(&got).as_deref(), Some("s"), "brief committed");
    }

    /// The text of a tool event may be the result of that one call, so without
    /// the configured promise its producer always runs; the message then takes
    /// the next prompt, whose producers do repeat. One producer without the
    /// promise is enough, and a tool projection cannot make it.
    #[test]
    fn a_result_for_one_tool_call_is_never_given_up() {
        for repeats in [None, Some(false)] {
            let (sink, mut channel) = bound_channel();
            channel.pull = Some(Arc::new(PullState::in_memory(tool_config(repeats))));
            for _ in 0..8 {
                let got = event(&channel, HookKind::PostToolUse, 12, &filling(), "c");
                assert_eq!(got.context, Some(filling()));
            }
            assert_eq!(sink.queued_state().0, DeliveryState::Unhanded);
            let got = event(&channel, HookKind::UserPromptSubmit, 12, "state", "c");
            assert!(got.request.is_none());
            assert!(got.context.unwrap().contains("queued push"));
        }
        let mut lint = tool_config(Some(true)).producers.pop().unwrap();
        assert!(lint.repeats(HookKind::PostToolUse));
        lint.projection = Some(Projection::RunBindV1);
        assert!(!lint.repeats(HookKind::PostToolUse));
        let mut state = PullState::in_memory(tool_config(Some(true)));
        for _ in 0..3 {
            state.plan_sent(&draining_kind(HookKind::PostToolUse));
        }
        let tool = draining_kind(HookKind::PostToolUse);
        let claude = Harness::CLAUDE_CODE;
        let lint = state.config.producers.pop().unwrap();
        let mut once = lint.clone();
        once.repeats = None;
        assert!(state.push_turn(claude, &tool, &[&lint]));
        assert!(!state.push_turn(claude, &tool, &[&lint, &once]));
        // A harness without a context limit has room for both.
        assert!(!state.push_turn(Harness::OPENCODE, &tool, &[&lint]));
    }

    /// Only a tool boundary takes an urgent message, so turns at prompts do not
    /// put its own turn off.
    #[test]
    fn turns_at_prompts_do_not_delay_the_turn_at_tool_results() {
        let (_, mut channel) = bound_channel();
        channel.pull = Some(Arc::new(PullState::in_memory(tool_config(Some(true)))));
        let item = filling();
        assert!(live_hook(&channel).is_some(), "an empty queue from here on");
        for _ in 0..3 {
            event(&channel, HookKind::PostToolUse, 12, &item, "c");
        }
        // The prompt's turn finds nothing, and the tool result's stays due.
        event(&channel, HookKind::UserPromptSubmit, 12, &item, "c");
        let state = channel.pull.as_deref().unwrap();
        let lint = state.config.producers.last().unwrap();
        let tool = draining_kind(HookKind::PostToolUse);
        assert!(state.push_turn(Harness::CLAUDE_CODE, &tool, &[lint]));
    }

    /// A hook that leaves after Push took its turn got no byte: the message
    /// stays queued, no producer ran, no cookie moved, and the turn stays due,
    /// so the next hook past the retry delay delivers the message once.
    #[test]
    fn a_disconnect_on_the_push_turn_keeps_message_and_items() {
        let (sink, channel) = bound_channel();
        let kind = HookKind::UserPromptSubmit;
        for _ in 0..3 {
            event(&channel, kind, 12, &filling(), "c");
        }
        let (daemon, hook) = UnixStream::pair().unwrap();
        *sink.leaving.lock().unwrap() = Some(hook);
        let mut writer = daemon.try_clone().unwrap();
        let mut reader = BufReader::new(daemon);
        let root = draining();
        let step = serve(
            &channel,
            Harness::CLAUDE_CODE,
            &root,
            &payload(kind, None),
            Some((deliver(), Some(3))),
            &mut reader,
            &mut writer,
        );
        assert!(matches!(&step, Step::PushFirst(frames) if frames.len() == 1));
        let peer = crate::os::PeerIdentity {
            pid: std::process::id(),
            uid: 0,
        };
        reply_hook(
            &channel,
            peer,
            Harness::CLAUDE_CODE,
            &root,
            step,
            &mut reader,
            &mut writer,
        );
        assert_eq!(
            sink.queued_state(),
            (DeliveryState::Unhanded, "known_unsent".to_owned())
        );
        sink.ahead_ms.fetch_add(5_000, Ordering::SeqCst);
        let got = event(&channel, kind, 12, &filling(), "c");
        assert!(got.request.is_none());
        assert_eq!(got.context.unwrap().matches("queued push").count(), 1);
        let got = event(&channel, kind, 12, &filling(), "d");
        assert_eq!(last_cookie(&got).as_deref(), Some("c"));
        assert_eq!(got.context, Some(filling()));
    }

    /// With nothing queued every hook runs its producers and delivers their
    /// items; the due turn costs one empty drain in four hooks.
    #[test]
    fn an_empty_queue_never_costs_an_item() {
        let (sink, channel) = bound_channel();
        assert!(live_hook(&channel).is_some());
        let before = sink.drains.load(Ordering::SeqCst);
        for _ in 0..12 {
            let got = event(&channel, HookKind::UserPromptSubmit, 12, &filling(), "c");
            assert_eq!(got.context, Some(filling()));
        }
        assert_eq!(sink.drains.load(Ordering::SeqCst) - before, 3);
    }

    /// Shadow plans deliver nothing and leave Push the whole reply, so they
    /// neither count towards a turn nor lose their plan to one.
    #[test]
    fn shadow_plans_never_count_towards_a_push_turn() {
        let (sink, channel) = bound_channel();
        let kind = HookKind::UserPromptSubmit;
        let got = event(&channel, kind, 11, "shadow", "c");
        assert!(got.request.is_some());
        assert!(got.context.unwrap().contains("queued push"));
        sink.publish("next", "next push");
        for _ in 0..2 {
            event(&channel, kind, 12, &filling(), "c");
        }
        let state = channel.pull.as_deref().unwrap();
        let plans = || {
            let mut memory = state.memory();
            memory
                .address(&draining().address.to_canonical_string())
                .prompt
                .plans
        };
        assert_eq!(plans(), 2);
        // Abandoned shadow plans drain nothing and count nothing.
        let planned = |generation| {
            let offer = PullOffer {
                generation,
                ..OFFER
            };
            let ask = PullAsk { offer, ..deliver() };
            let (daemon, hook) = UnixStream::pair().unwrap();
            let mut writer = daemon.try_clone().unwrap();
            let mut reader = BufReader::new(daemon);
            std::thread::scope(|scope| {
                scope.spawn(move || {
                    let mut hook = BufReader::new(hook);
                    assert!(matches!(received(&mut hook), HookReply::Plan(_)));
                });
                let step = serve(
                    &channel,
                    Harness::CLAUDE_CODE,
                    &draining(),
                    &payload(kind, None),
                    Some((ask, Some(3))),
                    &mut reader,
                    &mut writer,
                );
                assert!(matches!(step, Step::Abandoned));
            });
        };
        planned(11);
        assert_eq!(plans(), 2);
        // An abandoned deliver plan kept Push back as well, so it counts.
        planned(12);
        assert_eq!(plans(), 3);
        assert_eq!(sink.state_of("next").0, DeliveryState::Unhanded);
        let got = event(&channel, kind, 11, "shadow", "c");
        assert!(got.request.is_some(), "a due turn does not touch shadow");
        assert!(got.context.unwrap().contains("next push"));
    }

    /// A restart forgets the count, never the message: Push gets its turn at
    /// most three plans after the start.
    #[test]
    fn a_restart_starts_the_count_again() {
        let (sink, mut channel) = bound_channel();
        let kind = HookKind::UserPromptSubmit;
        for _ in 0..3 {
            event(&channel, kind, 12, &filling(), "c");
        }
        channel.pull = Some(Arc::new(PullState::in_memory(config())));
        for _ in 0..3 {
            let got = event(&channel, kind, 12, &filling(), "c");
            assert_eq!(got.context, Some(filling()));
        }
        let got = event(&channel, kind, 12, &filling(), "c");
        assert!(got.request.is_none());
        assert_eq!(sink.queued_state().0, DeliveryState::HookSubmitted);
    }

    /// Repeats of the accepted completion that are sent before the hook reads
    /// the `inject` reply are already buffered when confirmation starts; up to
    /// [`MAX_COMPLETION_REPEATS`] are consumed there, with one Push effect and
    /// one confirmed reply.
    #[test]
    fn buffered_completion_repeats_are_consumed_within_their_bound() {
        let (sink, channel) = bound_channel();
        let state = channel.pull.as_deref().unwrap();
        let ups = payload(HookKind::UserPromptSubmit, None);
        let root = draining();
        let planned = state
            .plan_now(Harness::CLAUDE_CODE, &root, &ups, deliver(), 3)
            .unwrap();
        let ticks = state.memory().clock;
        let stored = || {
            state
                .plan_now(Harness::CLAUDE_CODE, &root, &ups, deliver(), 3)
                .unwrap()
                .plan()
                .pulls
                .iter()
                .map(|pull| pull.request.last_delivered.is_some())
                .collect::<Vec<_>>()
        };
        let (daemon, hook) = UnixStream::pair().unwrap();
        let (written_tx, written_rx) = std::sync::mpsc::channel();
        let lines = std::thread::scope(|scope| {
            let client = scope.spawn(move || {
                let mut hook_in = BufReader::new(hook.try_clone().unwrap());
                let mut hook = hook;
                let HookReply::Plan(plan) = received(&mut hook_in) else {
                    panic!("expected a plan");
                };
                let pulls = &plan.pulls;
                let results = vec![
                    reply(&pulls[0], PullStatus::Ok, &["brief"], cookie("m1")),
                    reply(&pulls[1], PullStatus::Empty, &[], cookie("q1")),
                ];
                let line = completion_line(&plan.event_key, results);
                let mut batch = line.clone();
                for _ in 0..MAX_COMPLETION_REPEATS {
                    batch.extend_from_slice(&line);
                }
                hook.write_all(&batch).unwrap();
                written_tx.send(()).unwrap();
                let mut lines = vec![HookReply::Plan(plan)];
                let mut text = String::new();
                while std::io::BufRead::read_line(&mut hook_in, &mut text).unwrap_or(0) > 0 {
                    let reply = decode_hook_reply(&text).unwrap();
                    if let HookReply::Channel(ChannelResponse::Inject { digest, .. }) = &reply {
                        hook.write_all(&flushed_line(digest)).unwrap();
                    }
                    lines.push(reply);
                    text.clear();
                }
                lines
            });
            let mut writer = daemon.try_clone().unwrap();
            let mut reader = BufReader::new(daemon);
            planned.write_plan(&mut writer).unwrap();
            written_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("hook buffered its completion and repeats");
            let mut received = Received::default();
            let pulled = planned
                .receive_completion(&mut reader, || Some(3), &mut received)
                .expect("completion accepted");
            assert!(
                !reader.buffer().is_empty(),
                "repeats are already buffered before the inject reply"
            );
            let step = Step::Pulled(pulled.accepted(received.completion));
            let peer = crate::os::PeerIdentity {
                pid: std::process::id(),
                uid: 0,
            };
            reply_hook(
                &channel,
                peer,
                Harness::CLAUDE_CODE,
                &root,
                step,
                &mut reader,
                &mut writer,
            );
            drop((reader, writer));
            client.join().unwrap()
        });
        assert!(
            matches!(
                lines.as_slice(),
                [
                    HookReply::Plan(_),
                    HookReply::Channel(ChannelResponse::Inject { stdout, .. })
                ] if stdout.matches("brief").count() == 1
                    && stdout.matches("queued push").count() == 1
            ),
            "one inject reply carries the pulled item and one Push frame"
        );
        assert_eq!(state.memory().clock - ticks, 2, "one confirmation commits");
        assert_eq!(stored(), [true, true]);
        assert_eq!(
            sink.queued_state(),
            (DeliveryState::HookSubmitted, "hook_submitted".into())
        );
        assert_eq!(state.memory().active, 0);
    }

    /// A completion on a connection other than its plan's is refused before
    /// anything is admitted, even byte-identical to an accepted one: it
    /// drains, writes, commits and confirms nothing.
    #[test]
    fn a_completion_on_a_new_connection_is_refused() {
        let (sink, channel) = bound_channel();
        let state = channel.pull.as_deref().unwrap();
        let ups = payload(HookKind::UserPromptSubmit, None);
        let root = draining();
        let planned = state
            .plan_now(Harness::CLAUDE_CODE, &root, &ups, deliver(), 3)
            .unwrap();
        let accepted = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&accepted);
        // The control hook confirms, so its completion was accepted.
        confirm_after(&channel, planned, move |hook, line, digest| {
            kept.lock().unwrap().extend_from_slice(line);
            hook.write_all(&flushed_line(digest)).unwrap();
        });
        let submitted = (DeliveryState::HookSubmitted, "hook_submitted".to_owned());
        assert_eq!(sink.queued_state(), submitted);
        sink.publish("second", "second push");
        let ticks = state.memory().clock;
        let line = accepted.lock().unwrap().clone();
        let (daemon, mut hook) = UnixStream::pair().unwrap();
        hook.write_all(&line).unwrap();
        hook.write_all(&line).unwrap();
        let slot = crate::server::Slot::take(&channel.active);
        crate::server::serve(daemon, Instant::now(), &channel, slot);
        let mut hook = BufReader::new(hook);
        let refused = read_line(&mut hook, Duration::from_secs(2)).unwrap();
        assert!(matches!(
            decode_hook_reply(&refused).unwrap(),
            HookReply::Channel(ChannelResponse::Refused { detail, .. })
                if detail.contains("pull_complete without a plan")
        ));
        assert!(read_line(&mut hook, Duration::from_millis(100)).is_none());
        assert_eq!(state.memory().clock, ticks);
        assert_eq!(sink.drains.load(Ordering::SeqCst), 0);
        assert_eq!(
            sink.state_of("second"),
            (DeliveryState::Unhanded, "none".to_owned())
        );
    }

    /// A system shadow exchange consumes the same bounded repeats before the
    /// Push confirmation, and a further repeat leaves Push unconfirmed; the
    /// shadow item is never delivered.
    #[cfg(target_os = "linux")]
    #[test]
    fn system_shadow_consumes_repeated_completions_before_push_confirmation() {
        for (repeats, confirmed) in [(2, true), (3, false)] {
            let (sink, channel) = system_store_channel(6000, true);
            assert!(!system_hook(&channel, 11, 3, |hook| {
                let HookReply::Plan(plan) = system_reply(hook) else {
                    panic!("expected plan");
                };
                let pulls = &plan.pulls;
                let results = vec![reply(
                    &pulls[0],
                    PullStatus::Ok,
                    &["shadow item"],
                    cookie("shadow cookie"),
                )];
                let line = completion_line(&plan.event_key, results);
                hook.get_mut().write_all(&line).unwrap();
                let HookReply::Channel(ChannelResponse::Inject { stdout, digest }) =
                    system_reply(hook)
                else {
                    panic!("expected Push");
                };
                assert!(stdout.contains("queued push") && !stdout.contains("shadow item"));
                for _ in 0..repeats {
                    hook.get_mut().write_all(&line).unwrap();
                }
                hook.get_mut().write_all(&flushed_line(&digest)).unwrap();
            }));
            assert_eq!(sink.drains.load(Ordering::SeqCst), 1, "{repeats}");
            let (delivery, attempt) = sink.queued_state();
            if confirmed {
                assert_eq!(delivery, DeliveryState::HookSubmitted);
            } else {
                assert_eq!(attempt, "outcome_unknown");
            }
        }
    }

    /// A late or invalid shadow completion never authorizes repeat tolerance:
    /// a byte-identical line after it is read as the confirmation itself and
    /// fails to match, so a matching `flushed` cannot confirm the Push frame.
    #[cfg(target_os = "linux")]
    #[test]
    fn shadow_completion_repeats_are_not_tolerated_after_late_or_invalid_completion() {
        for (case, late) in [("late", true), ("invalid", false)] {
            let (sink, channel) = system_store_channel(6000, true);
            let state = channel.pull.as_deref().unwrap();
            let root = draining();
            let harness = Harness::CLAUDE_CODE;
            let ask = PullAsk {
                offer: PullOffer {
                    generation: 11,
                    ..OFFER
                },
                ..deliver()
            };
            let mut planned = state
                .plan_now(harness, &root, &payload(root.kind, None), ask, 3)
                .unwrap();
            let window = state.shadow_window(harness, root.kind, ask);
            if late {
                planned.budget_end = Instant::now()
                    .checked_sub(Duration::from_millis(REPORT_MARGIN_MS + 1))
                    .unwrap();
            }
            let pulls = &planned.plan().pulls;
            let results = vec![reply(
                &pulls[0],
                PullStatus::Ok,
                &["shadow item"],
                cookie("shadow cookie"),
            )];
            let key = if late {
                planned.plan().event_key.as_str()
            } else {
                "ev-foreign"
            };
            let line = completion_line(key, results);
            let (daemon_in, hook_out) = UnixStream::pair().unwrap();
            let (daemon_out, hook_in) = UnixStream::pair().unwrap();
            let client = std::thread::spawn(move || {
                let mut hook_out = hook_out;
                let mut hook_in = BufReader::new(hook_in);
                let mut text = String::new();
                assert!(std::io::BufRead::read_line(&mut hook_in, &mut text).unwrap() > 0);
                let plan = decode_hook_reply(&text).unwrap();
                assert!(matches!(plan, HookReply::Plan(_)));
                let mut lines = vec![plan];
                // The invalid or late completion and its byte-identical repeat
                // arrive before the hook reads the reply.
                hook_out.write_all(&line).unwrap();
                hook_out.write_all(&line).unwrap();
                loop {
                    text.clear();
                    if std::io::BufRead::read_line(&mut hook_in, &mut text).unwrap_or(0) == 0 {
                        break;
                    }
                    let reply = decode_hook_reply(&text).unwrap();
                    if let HookReply::Channel(ChannelResponse::Inject { digest, .. }) = &reply {
                        let _ = hook_out.write_all(&flushed_line(digest));
                    }
                    lines.push(reply);
                }
                lines
            });
            let mut reader = BufReader::new(daemon_in);
            let mut writer = daemon_out;
            let step = planned.exchange_step(&mut reader, &mut writer, || Some(3), window);
            reply_hook(
                &channel,
                crate::os::PeerIdentity {
                    pid: std::process::id(),
                    uid: 0,
                },
                harness,
                &root,
                step,
                &mut reader,
                &mut writer,
            );
            drop((reader, writer));
            let lines = client.join().unwrap();
            assert!(
                matches!(
                    lines.as_slice(),
                    [
                        HookReply::Plan(_),
                        HookReply::Channel(ChannelResponse::Inject { stdout, .. })
                    ] if stdout.matches("queued push").count() == 1
                        && !stdout.contains("shadow item")
                ),
                "{case}: one Push reply"
            );
            assert_eq!(sink.drains.load(Ordering::SeqCst), 1, "{case}");
            assert_eq!(sink.queued_state().1, "outcome_unknown", "{case}");
            assert_eq!(state.mode_memory(PullMode::Shadow).active, 0, "{case}");
        }
    }

    /// A hook reply writer that takes `room` more bytes, then refuses every
    /// write like a socket whose peer stopped reading.
    struct Boundary {
        /// Bytes it still takes.
        room: usize,
        /// Bytes taken so far.
        taken: Vec<u8>,
    }

    impl Write for Boundary {
        /// Takes what fits in the room; once it is used up, fails with a
        /// broken pipe.
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.room == 0 {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            let count = bytes.len().min(self.room);
            self.taken.extend_from_slice(&bytes[..count]);
            self.room -= count;
            Ok(count)
        }

        /// Nothing is buffered.
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Serves one plain hook of the draining root on `channel`: reads from
    /// `daemon`, whose hook end stays connected and sends nothing, and
    /// replies through `writer`.
    fn plain_hook(channel: &ChannelState, daemon: UnixStream, writer: &mut impl Write) {
        let peer = crate::os::PeerIdentity {
            pid: std::process::id(),
            uid: 0,
        };
        reply_hook(
            channel,
            peer,
            Harness::CLAUDE_CODE,
            &draining(),
            Step::Plain,
            &mut BufReader::new(daemon),
            writer,
        );
    }

    /// A reply write that fails before the peer took any byte handed nothing:
    /// the reserved push is recorded known unsent, and the next eligible hook
    /// delivers it exactly once. A write that fails after some bytes left may
    /// have handed the reply: its outcome stays unknown and the push is never
    /// handed again. Covered: a synthetic writer refusing the first write, one
    /// refusing the write past a byte boundary, and (Linux) a real socket
    /// whose still-connected peer stopped reading.
    #[test]
    fn a_failed_reply_write_defers_its_push_only_when_no_byte_left() {
        let (sink, channel) = queued_channel();
        let deferred = (DeliveryState::Unhanded, "known_unsent".to_owned());
        let submitted = (DeliveryState::HookSubmitted, "hook_submitted".to_owned());
        // The first write fails: no byte left.
        let (daemon, _hook) = UnixStream::pair().unwrap();
        let mut refused = Boundary {
            room: 0,
            taken: Vec::new(),
        };
        plain_hook(&channel, daemon, &mut refused);
        assert!(refused.taken.is_empty());
        assert_eq!(sink.queued_state(), deferred);
        // Past core's retry delay the next live hook gets it exactly once.
        sink.ahead_ms.fetch_add(5_000, Ordering::SeqCst);
        let stdout = live_hook(&channel).unwrap();
        assert_eq!(stdout.matches("queued push").count(), 1);
        assert_eq!(sink.queued_state(), submitted);
        // A write fails after 16 bytes left: possibly handed.
        sink.publish("second", "second push");
        let (daemon, _hook) = UnixStream::pair().unwrap();
        let mut partial = Boundary {
            room: 16,
            taken: Vec::new(),
        };
        plain_hook(&channel, daemon, &mut partial);
        assert_eq!(partial.taken.len(), 16);
        assert_eq!(sink.state_of("second").1, "outcome_unknown");
        sink.ahead_ms.fetch_add(5_000, Ordering::SeqCst);
        assert_eq!(live_hook(&channel), None, "an unknown outcome is kept");
        if cfg!(target_os = "linux") {
            // The peer stopped reading but is still there: the first byte is
            // refused with a broken pipe.
            sink.publish("third", "third push");
            let (daemon, hook) = UnixStream::pair().unwrap();
            hook.shutdown(std::net::Shutdown::Read).unwrap();
            let mut writer = daemon.try_clone().unwrap();
            plain_hook(&channel, daemon, &mut writer);
            drop(hook);
            assert_eq!(sink.state_of("third"), deferred);
            sink.ahead_ms.fetch_add(5_000, Ordering::SeqCst);
            let stdout = live_hook(&channel).unwrap();
            assert_eq!(stdout.matches("third push").count(), 1);
            assert!(!stdout.contains("second push"));
        }
    }

    /// A configuration with a `search_v1` producer for Bash and Grep (order
    /// 20) and a generic root `PreToolUse` producer (`nudge`, order 40) for
    /// Claude Code Grep and Codex Bash.
    fn search_toml() -> String {
        let exe = system_executable();
        format!(
            r#"version = 1
deliver_generations = [12]
[harness.claude-code]
events = ["UserPromptSubmit", "PreToolUse"]
host_timeout_ms = {{ UserPromptSubmit = 8000, PreToolUse = 5000 }}
[harness.codex]
events = ["PreToolUse"]
host_timeout_ms = {{ PreToolUse = 5000 }}
[[producer]]
name = "search"
order = 20
events = ["PreToolUse"]
tools.claude-code = ["Bash", "Grep"]
tool_projection = "search_v1"
fields = ["session_id", "cwd"]
deadline_ms = 1500
max_bytes = 2048
argv.claude-code = ["{exe}", "search"]
[[producer]]
name = "nudge"
order = 40
events = ["PreToolUse"]
tools.claude-code = ["Grep"]
tools.codex = ["Bash"]
fields = ["tool_name"]
deadline_ms = 1500
max_bytes = 1024
argv.claude-code = ["{exe}"]
argv.codex = ["{exe}"]
"#
        )
    }

    /// `search_v1` is an exact opt-in: a `PreToolUse` producer of distinct
    /// tools of each of its harnesses (Claude Code Bash or Grep, Codex Bash)
    /// for root actors, children or both, at most one producer per harness and
    /// tool; configured fields never name a tool selector, whatever the
    /// producer.
    #[test]
    fn search_projection_configuration_is_exact_and_exclusive() {
        let exe = system_executable();
        let base = search_toml();
        let parsed = PullConfig::parse(&base, 4242).unwrap();
        let projections: Vec<_> = parsed.producers.iter().map(|p| p.projection).collect();
        assert_eq!(projections, [Some(Projection::SearchV1), None]);
        let grep = format!(
            "[[producer]]\nname = \"grep\"\norder = 21\nevents = [\"PreToolUse\"]\ntools.claude-code = [\"Grep\"]\ntool_projection = \"search_v1\"\nfields = []\ndeadline_ms = 1500\nmax_bytes = 1024\nargv.claude-code = [\"{exe}\"]\n"
        );
        let split = base.replace("[\"Bash\", \"Grep\"]", "[\"Bash\"]") + &grep;
        assert_eq!(PullConfig::parse(&split, 4242).unwrap().producers.len(), 3);
        let disabled_overlap = format!(
            "{base}{}",
            grep.replace("order = 21", "order = 21\nenabled = false")
        );
        assert_eq!(
            PullConfig::parse(&disabled_overlap, 4242)
                .unwrap()
                .producers
                .len(),
            2
        );
        let generic = |field: &str| {
            format!(
                "{base}[[producer]]\nname = \"plain\"\norder = 30\nevents = [\"UserPromptSubmit\"]\nfields = [\"{field}\"]\ndeadline_ms = 1500\nmax_bytes = 1024\nargv.claude-code = [\"{exe}\"]\n"
            )
        };
        let only_search = |from: &str, to: &str| {
            assert_eq!(base.matches(from).count(), 1, "{from}");
            base.replace(from, to)
        };
        for roles in ["[\"child\"]", "[\"root\", \"child\"]"] {
            let text = only_search("order = 20", &format!("order = 20\nroles = {roles}"));
            PullConfig::parse(&text, 4242).unwrap();
        }
        // Codex opts in by naming itself in both `tools` and `argv`.
        let codex = |tools: &str, argv: bool| {
            let text = only_search(
                "[\"Bash\", \"Grep\"]\ntool_projection",
                &format!("[\"Bash\", \"Grep\"]\n{tools}tool_projection"),
            );
            let own = format!("[\"{exe}\", \"search\"]");
            let both = if argv {
                format!("{own}\nargv.codex = [\"{exe}\"]")
            } else {
                own.clone()
            };
            text.replace(&own, &both)
        };
        PullConfig::parse(&codex("tools.codex = [\"Bash\"]\n", true), 4242).unwrap();
        // Root-only and child-only producers never share a harness and tool.
        let child_grep = format!(
            "{base}{}",
            grep.replace("order = 21", "order = 21\nroles = [\"child\"]")
        );
        let mut invalid = vec![
            child_grep,
            codex("tools.codex = [\"Bash\"]\n", false),
            codex("", true),
            only_search("\"search_v1\"", "\"search_v2\""),
            only_search("\"search_v1\"", "\"\""),
            only_search(
                "order = 20\nevents = [\"PreToolUse\"]",
                "order = 20\nevents = [\"PreToolUse\", \"UserPromptSubmit\"]",
            ),
            only_search(
                "order = 20\nevents = [\"PreToolUse\"]",
                "order = 20\nevents = [\"PostToolUse\"]",
            ),
            only_search("[\"Bash\", \"Grep\"]", "[\"*\"]"),
            only_search("[\"Bash\", \"Grep\"]", "[\"Bash\", \"*\"]"),
            only_search("[\"Bash\", \"Grep\"]", "[\"Bash\", \"Read\"]"),
            only_search("[\"Bash\", \"Grep\"]", "[\"Bash\", \"Bash\"]"),
            only_search("[\"Bash\", \"Grep\"]", "[\"bash\"]"),
            only_search(
                "tools.claude-code = [\"Bash\", \"Grep\"]",
                "tools.codex = [\"Bash\", \"Grep\"]",
            )
            .replace(
                &format!("argv.claude-code = [\"{exe}\", \"search\"]"),
                &format!("argv.codex = [\"{exe}\", \"search\"]"),
            ),
            format!("{base}{grep}"),
            split.replace(
                "[\"Grep\"]\ntool_projection",
                "[\"Grep\", \"Bash\"]\ntool_projection",
            ),
            base.replace("order = 40", "order = 40\ntool_projection = \"search_v1\""),
        ];
        for tools in [
            "[\"Grep\"]",
            "[\"*\"]",
            "[\"Bash\", \"*\"]",
            "[\"bash\"]",
            "[\"shell\"]",
            "[\"exec_command\"]",
            "[\"Bash\", \"Bash\"]",
            "[]",
        ] {
            invalid.push(codex(&format!("tools.codex = {tools}\n"), true));
        }
        for selector in [
            "search_match:Bash",
            "search_input.command",
            "tool_match:Bash",
            "tool_match:Grep",
            "tool_input.command",
            "tool_input.pattern",
            "tool_input.path",
            "tool_input",
            "tool_response",
            "tool_response.stdout",
        ] {
            invalid.push(only_search(
                "\"cwd\"]",
                &format!("\"cwd\", \"{selector}\"]"),
            ));
            invalid.push(generic(selector));
        }
        for text in &invalid {
            let error = PullConfig::parse(text, 4242).expect_err(text);
            assert!(!error.contains(&exe), "{error}");
        }
    }

    /// A `search_v1` plan entry names exactly the current tool's reserved
    /// selectors, which the hook's own plan check accepts and fills from its
    /// payload (only the selected keys). A root-only Claude Code producer is
    /// planned only for a root Claude Code `PreToolUse` of a configured tool
    /// with a nonblank call id; other producers keep their fields; Bash and
    /// Grep share the producer's cookie.
    #[test]
    fn search_plans_match_the_hook_exactly() {
        let state = PullState::in_memory(PullConfig::parse(&search_toml(), 4242).unwrap());
        let root = admission(HookKind::PreToolUse, "s1");
        let native = |tool: &str, call: &str, input: serde_json::Value| {
            serde_json::json!({
                "hook_event_name": "PreToolUse", "session_id": "s1", "cwd": "/w",
                "tool_name": tool, "tool_use_id": call, "tool_input": input,
            })
        };
        let plan_for = |harness: Harness, actor: &HookAdmission, value: &serde_json::Value| {
            let payload: HookPayload = serde_json::from_value(value.clone()).unwrap();
            state.plan_now(harness, actor, &payload, deliver(), 3)
        };
        let fields = |planned: &Planned<'_>| -> Vec<Vec<String>> {
            planned
                .plan()
                .pulls
                .iter()
                .map(|p| p.fields.clone())
                .collect()
        };
        let bash = native(
            "Bash",
            "call-1",
            serde_json::json!({"command": "cargo test", "description": "private"}),
        );
        let planned = plan_for(Harness::CLAUDE_CODE, &root, &bash).unwrap();
        assert_eq!(
            fields(&planned),
            [[
                "session_id",
                "cwd",
                "tool_name",
                "tool_match:Bash",
                "tool_input.command"
            ]]
        );
        let jobs =
            crate::client::pull::plan_jobs(planned.plan(), Harness::CLAUDE_CODE, &bash).unwrap();
        assert_eq!(
            serde_json::Value::Object(jobs[0].request.native.clone()),
            serde_json::json!({
                "session_id": "s1", "cwd": "/w", "tool_name": "Bash",
                "tool_input": {"command": "cargo test"},
            })
        );
        // Bash and Grep share the producer's cookie of this actor.
        let pulled = play(planned, Some(3), |plan| {
            Some(vec![reply(
                &plan.pulls[0],
                PullStatus::Ok,
                &["hint"],
                cookie("c1"),
            )])
        })
        .unwrap();
        flush(&state, pulled, 3);
        let grep = native(
            "Grep",
            "call-2",
            serde_json::json!({"pattern": "fn main", "path": "/w/src", "glob": "*.rs"}),
        );
        let planned = plan_for(Harness::CLAUDE_CODE, &root, &grep).unwrap();
        assert_eq!(
            fields(&planned),
            [
                vec![
                    "session_id",
                    "cwd",
                    "tool_name",
                    "tool_match:Grep",
                    "tool_input.pattern",
                    "tool_input.path",
                ],
                vec!["tool_name"],
            ]
        );
        let last = planned.plan().pulls[0].request.last_delivered.clone();
        assert_eq!(last.and_then(|last| last.cookie).unwrap().as_str(), "c1");
        let jobs =
            crate::client::pull::plan_jobs(planned.plan(), Harness::CLAUDE_CODE, &grep).unwrap();
        assert_eq!(
            jobs[0].request.native["tool_input"],
            serde_json::json!({"pattern": "fn main", "path": "/w/src"})
        );
        assert!(!jobs[1].request.native.contains_key("tool_input"));
        drop(planned);
        // A blank call id plans no search entry; other producers stay.
        let blank = native("Grep", " ", serde_json::json!({"pattern": "x"}));
        let planned = plan_for(Harness::CLAUDE_CODE, &root, &blank).unwrap();
        assert_eq!(fields(&planned), [["tool_name"]]);
        crate::client::pull::plan_jobs(planned.plan(), Harness::CLAUDE_CODE, &blank).unwrap();
        drop(planned);
        let blank_bash = native("Bash", "", serde_json::json!({"command": "ls"}));
        assert!(plan_for(Harness::CLAUDE_CODE, &root, &blank_bash).is_none());
        // Only an exact configured tool, a root actor and Claude Code.
        let read = native("Read", "call-3", serde_json::json!({"file_path": "/w"}));
        assert!(plan_for(Harness::CLAUDE_CODE, &root, &read).is_none());
        let lower = native("bash", "call-4", serde_json::json!({"command": "ls"}));
        assert!(plan_for(Harness::CLAUDE_CODE, &root, &lower).is_none());
        let child = admission(HookKind::PreToolUse, "agent-7");
        let child_bash = native("Bash", "call-5", serde_json::json!({"command": "ls"}));
        assert!(plan_for(Harness::CLAUDE_CODE, &child, &child_bash).is_none());
        let mut codex = admission(HookKind::PreToolUse, "s1");
        codex.address = bridge_core::NativeAddress::new(
            "host".to_owned(),
            Harness::CODEX,
            "store".to_owned(),
            "s1".to_owned(),
        )
        .unwrap();
        let codex_bash = native("Bash", "call-6", serde_json::json!({"command": "ls"}));
        let planned = plan_for(Harness::CODEX, &codex, &codex_bash).unwrap();
        assert_eq!(fields(&planned), [["tool_name"]]);
        drop(planned);
        // A root admission whose payload marks a child gets no plan at all.
        let marked = PullAsk {
            child_marked: true,
            ..deliver()
        };
        let payload: HookPayload =
            serde_json::from_value(native("Bash", "call-7", serde_json::json!({}))).unwrap();
        assert!(
            state
                .plan_now(Harness::CLAUDE_CODE, &root, &payload, marked, 3)
                .is_none()
        );
        assert_eq!(state.memory().active, 0);
        // A configured `tool_name` is never repeated, which the hook refuses.
        let mut config = PullConfig::parse(&search_toml(), 4242).unwrap();
        config.producers[0].fields.insert(0, "tool_name".into());
        let named = PullState::in_memory(config);
        let payload: HookPayload = serde_json::from_value(bash.clone()).unwrap();
        let planned = named
            .plan_now(Harness::CLAUDE_CODE, &root, &payload, deliver(), 3)
            .unwrap();
        assert_eq!(
            planned.plan().pulls[0].fields,
            [
                "tool_name",
                "session_id",
                "cwd",
                "tool_match:Bash",
                "tool_input.command"
            ]
        );
        crate::client::pull::plan_jobs(planned.plan(), Harness::CLAUDE_CODE, &bash).unwrap();
    }

    /// With Codex and both roles opted in, each actor gets its own harness's
    /// reserved selectors, which the hook fills from its own payload: a Claude
    /// Code root keeps the `tool_` spelling, every other actor the `search_`
    /// one that an older hook does not read. A child is planned under its own
    /// actor, so its cookie never reaches the root or another child; a
    /// child-only producer never serves a root.
    #[test]
    fn search_projection_serves_codex_and_children() {
        let exe = system_executable();
        let text = search_toml()
            .replace(
                "tool_projection = \"search_v1\"",
                "tools.codex = [\"Bash\"]\ntool_projection = \"search_v1\"\nroles = [\"root\", \"child\"]",
            )
            .replace(
                &format!("[\"{exe}\", \"search\"]"),
                &format!("[\"{exe}\", \"search\"]\nargv.codex = [\"{exe}\"]"),
            );
        // Leave only the projecting producer.
        let text = &text[..text.find("[[producer]]\nname = \"nudge\"").unwrap()];
        let state = PullState::in_memory(PullConfig::parse(text, 4242).unwrap());
        let actor = |harness: Harness, id: &str| {
            let mut actor = admission(HookKind::PreToolUse, id);
            actor.address = bridge_core::NativeAddress::new(
                "host".to_owned(),
                harness,
                "store".to_owned(),
                "s1".to_owned(),
            )
            .unwrap();
            actor
        };
        let native = |id: &str, call: &str| {
            let mut value = serde_json::json!({
                "hook_event_name": "PreToolUse", "session_id": "s1", "cwd": "/w",
                "tool_name": "Bash", "tool_use_id": call,
                "tool_input": {"command": "rg needle", "description": "private"},
            });
            if id != "s1" {
                value["agent_id"] = id.into();
            }
            value
        };
        let marked = |child: bool| PullAsk {
            child_marked: child,
            ..deliver()
        };
        // The hook's rule before Codex and child projection: it read only
        // these prefixes as a tool portion and ignored unknown selectors.
        let older_reads = |field: &String| {
            ["tool_match", "tool_input", "tool_response"]
                .iter()
                .any(|prefix| field.starts_with(prefix))
        };
        let actors = ["s1", "agent-1", "agent-2"];
        for harness in [Harness::CLAUDE_CODE, Harness::CODEX] {
            for (round, seen) in [false, true].into_iter().enumerate() {
                for id in actors {
                    let child = id != "s1";
                    let value = native(id, &format!("{}-{id}-{round}", harness.as_str()));
                    let payload: HookPayload = serde_json::from_value(value.clone()).unwrap();
                    let planned = state
                        .plan_now(harness, &actor(harness, id), &payload, marked(child), 3)
                        .unwrap();
                    let pull = &planned.plan().pulls[0];
                    let legacy = harness == Harness::CLAUDE_CODE && !child;
                    let family = if legacy { "tool" } else { "search" };
                    assert_eq!(
                        pull.fields,
                        [
                            "session_id".to_owned(),
                            "cwd".to_owned(),
                            "tool_name".to_owned(),
                            format!("{family}_match:Bash"),
                            format!("{family}_input.command"),
                        ]
                    );
                    assert_eq!(pull.fields.iter().any(older_reads), legacy);
                    assert_eq!(
                        pull.request.actor.role,
                        if child { "child" } else { "root" }
                    );
                    // Only this actor's own cookie comes back.
                    let last = pull.request.last_delivered.clone();
                    let last = last.and_then(|last| last.cookie);
                    let own = format!("{}-{id}", harness.as_str());
                    assert_eq!(
                        last.as_ref().map(PullCookie::as_str),
                        seen.then_some(own.as_str())
                    );
                    let jobs =
                        crate::client::pull::plan_jobs(planned.plan(), harness, &value).unwrap();
                    assert_eq!(
                        jobs[0].request.native["tool_input"],
                        serde_json::json!({"command": "rg needle"})
                    );
                    let pulled = play(planned, Some(3), move |plan| {
                        Some(vec![reply(
                            &plan.pulls[0],
                            PullStatus::Ok,
                            &["hint"],
                            cookie(&own),
                        )])
                    })
                    .unwrap();
                    flush(&state, pulled, 3);
                }
            }
        }
        // A child-only producer is planned for a child and never for a root.
        let child_only = text.replace("[\"root\", \"child\"]", "[\"child\"]");
        let state = PullState::in_memory(PullConfig::parse(&child_only, 4242).unwrap());
        for harness in [Harness::CLAUDE_CODE, Harness::CODEX] {
            for id in ["s1", "agent-1"] {
                let child = id != "s1";
                let value = native(id, &format!("only-{}-{id}", harness.as_str()));
                let payload: HookPayload = serde_json::from_value(value).unwrap();
                let planned =
                    state.plan_now(harness, &actor(harness, id), &payload, marked(child), 3);
                assert_eq!(planned.is_some(), child, "{} {id}", harness.as_str());
            }
        }
        assert_eq!(state.memory().active, 0);
    }

    /// The Agent Run start tools under the dashed MCP server name.
    const DASHED: [&str; 3] = [
        "mcp__agent-run__start",
        "mcp__agent-run__resume",
        "mcp__agent-run__start_batch",
    ];

    /// The Agent Run start tools under the underscored MCP server name.
    const UNDERSCORED: [&str; 3] = [
        "mcp__agent_run__start",
        "mcp__agent_run__resume",
        "mcp__agent_run__start_batch",
    ];

    /// Near misses of the Agent Run start tools: case, separators, server
    /// names, other tools, surrounding space and wildcards.
    const NEAR_MISSES: [&str; 15] = [
        "mcp__agent-run__Start",
        "MCP__agent-run__start",
        "mcp__agent-run__start ",
        " mcp__agent-run__start",
        "mcp__agent-run_start",
        "mcp_agent-run__start",
        "mcp__agentrun__start",
        "mcp__agent_run-start",
        "mcp__agent-run__stop",
        "mcp__agent-run__start_batch2",
        "mcp__agent-memory__start",
        "mcp__agent-run__",
        "mcp__agent-run__*",
        "*",
        "Bash",
    ];

    /// The ordinary call selectors of a `run_bind_v1` producer, as a TOML list
    /// body.
    const BIND_FIELDS: &str = r#""session_id", "hook_event_name", "tool_name", "tool_use_id""#;

    /// [`search_toml`] with `PostToolUse` (host timeout 30 s) on both
    /// harnesses, followed by `entries`.
    fn post_tool_toml(entries: &[String]) -> String {
        search_toml().replace(
            "\"PreToolUse\"]\nhost_timeout_ms = {",
            "\"PreToolUse\", \"PostToolUse\"]\nhost_timeout_ms = { PostToolUse = 30000,",
        ) + &entries.concat()
    }

    /// A `run_bind_v1` producer entry `name` (order 30) with `fields` (a TOML
    /// list body) and `tools` by harness, each harness with its own argv.
    fn bind_entry(name: &str, fields: &str, tools: &[(&str, &[&str])]) -> String {
        let exe = system_executable();
        let mut entry = format!(
            "[[producer]]\nname = \"{name}\"\norder = 30\nevents = [\"PostToolUse\"]\ntool_projection = \"run_bind_v1\"\nfields = [{fields}]\ndeadline_ms = 1500\nmax_bytes = 1024\n"
        );
        for (harness, names) in tools {
            let names: Vec<String> = names.iter().map(|name| format!("\"{name}\"")).collect();
            entry += &format!("tools.{harness} = [{}]\n", names.join(", "));
        }
        for (harness, _) in tools {
            entry += &format!("argv.{harness} = [\"{exe}\", \"bind\"]\n");
        }
        entry
    }

    /// A generic root and child `PostToolUse` producer (`audit`, order 50) of
    /// every tool on both harnesses.
    fn audit_entry() -> String {
        let exe = system_executable();
        format!(
            "[[producer]]\nname = \"audit\"\norder = 50\nevents = [\"PostToolUse\"]\nroles = [\"root\", \"child\"]\ntools.claude-code = [\"*\"]\ntools.codex = [\"*\"]\nfields = [\"session_id\", \"cwd\"]\ndeadline_ms = 1500\nmax_bytes = 1024\nargv.claude-code = [\"{exe}\"]\nargv.codex = [\"{exe}\"]\n"
        )
    }

    /// [`search_toml`] with `PostToolUse` on both harnesses, a `run_bind_v1`
    /// producer (`bind`) of the dashed tools on Claude Code and the
    /// underscored ones on Codex, and [`audit_entry`].
    fn run_bind_toml() -> String {
        post_tool_toml(&[
            bind_entry(
                "bind",
                BIND_FIELDS,
                &[("claude-code", &DASHED), ("codex", &UNDERSCORED)],
            ),
            audit_entry(),
        ])
    }

    /// `run_bind_v1` is an exact opt-in: a root `PostToolUse` producer of a
    /// nonempty, distinct subset of the six Agent Run start tools for each of
    /// its harnesses (Claude Code, Codex), configuring exactly the ordinary
    /// call selectors (`turn_id` optional) and a trusted executable, at most
    /// one per harness, event and tool. Search and generic producers parse as
    /// before, a generic producer of the same tools is no overlap, and every
    /// refusal is value-free.
    #[test]
    fn run_bind_projection_configuration_is_exact_and_exclusive() {
        let exe = system_executable();
        let base = run_bind_toml();
        let parsed = PullConfig::parse(&base, 4242).unwrap();
        let shape: Vec<_> = parsed
            .producers
            .iter()
            .map(|p| (p.name.as_str(), p.projection))
            .collect();
        assert_eq!(
            shape,
            [
                ("search", Some(Projection::SearchV1)),
                ("bind", Some(Projection::RunBindV1)),
                ("nudge", None),
                ("audit", None),
            ]
        );
        for producer in PullConfig::parse(&search_toml(), 4242).unwrap().producers {
            let same = parsed.producers.iter().find(|p| p.name == producer.name);
            assert_eq!(format!("{same:?}"), format!("{:?}", Some(&producer)));
        }
        let bind = |fields: &str, tools: &[(&str, &[&str])]| {
            post_tool_toml(&[bind_entry("bind", fields, tools)])
        };
        // Every exact tool alone on either harness, all six on both, optional
        // `turn_id` in any field order; producers of different tools or
        // harnesses do not overlap, and a disabled twin is dropped.
        let all: Vec<&str> = DASHED.iter().chain(&UNDERSCORED).copied().collect();
        let mut valid: Vec<String> = all
            .iter()
            .flat_map(|tool| {
                [
                    bind(BIND_FIELDS, &[("claude-code", &[*tool])]),
                    bind(BIND_FIELDS, &[("codex", &[*tool])]),
                ]
            })
            .collect();
        valid.extend([
            bind(BIND_FIELDS, &[("claude-code", &all), ("codex", &all)]),
            bind(
                &format!("{BIND_FIELDS}, \"turn_id\""),
                &[("codex", &DASHED)],
            ),
            bind(
                r#""turn_id", "tool_use_id", "tool_name", "hook_event_name", "session_id""#,
                &[("claude-code", &UNDERSCORED)],
            ),
            post_tool_toml(&[
                bind_entry("bind", BIND_FIELDS, &[("claude-code", &DASHED[..1])]),
                bind_entry("bind-codex", BIND_FIELDS, &[("codex", &DASHED[..1])]),
                bind_entry("bind-rest", BIND_FIELDS, &[("claude-code", &DASHED[1..])]),
            ]),
        ]);
        for text in &valid {
            let config = PullConfig::parse(text, 4242).expect(text);
            assert!(
                config
                    .producers
                    .iter()
                    .any(|p| p.projection == Some(Projection::RunBindV1))
            );
        }
        let twin = bind_entry("twin", BIND_FIELDS, &[("claude-code", &DASHED[2..])]);
        let disabled = post_tool_toml(&[
            bind_entry("bind", BIND_FIELDS, &[("claude-code", &DASHED)]),
            twin.replace("order = 30", "order = 30\nenabled = false"),
        ]);
        assert_eq!(
            PullConfig::parse(&disabled, 4242).unwrap().producers.len(),
            3
        );
        let only = |text: String, from: &str, to: &str| {
            assert_eq!(text.matches(from).count(), 1, "{from}");
            text.replace(from, to)
        };
        let dashed = || bind(BIND_FIELDS, &[("claude-code", &DASHED)]);
        let mut invalid: Vec<String> = NEAR_MISSES
            .iter()
            .map(|tool| bind(BIND_FIELDS, &[("claude-code", &[*tool])]))
            .collect();
        invalid.extend([
            bind(BIND_FIELDS, &[("claude-code", &[])]),
            bind(BIND_FIELDS, &[("claude-code", &[DASHED[0], DASHED[0]])]),
            bind(BIND_FIELDS, &[("claude-code", &[DASHED[0], "*"])]),
            bind(BIND_FIELDS, &[("opencode", &[DASHED[0]])]),
            only(dashed(), "[\"PostToolUse\"]", "[\"PreToolUse\"]"),
            only(
                dashed(),
                "[\"PostToolUse\"]",
                "[\"PostToolUse\", \"PreToolUse\"]",
            ),
            only(dashed(), "[\"PostToolUse\"]", "[\"UserPromptSubmit\"]"),
            only(dashed(), "order = 30", "order = 30\nroles = [\"child\"]"),
            only(
                dashed(),
                "order = 30",
                "order = 30\nroles = [\"root\", \"child\"]",
            ),
            only(dashed(), "\"run_bind_v1\"", "\"run_bind_v2\""),
            only(dashed(), "\"run_bind_v1\"", "\"Run_bind_v1\""),
            only(dashed(), "\"run_bind_v1\"", "\"run-bind-v1\""),
            only(dashed(), "\"run_bind_v1\"", "\"run_bind_v1 \""),
            only(dashed(), "\"run_bind_v1\"", "\"\""),
            only(
                dashed(),
                &format!("[\"{exe}\", \"bind\"]"),
                "[\"/nonexistent/bind\", \"bind\"]",
            ),
            post_tool_toml(&[
                bind_entry("bind", BIND_FIELDS, &[("claude-code", &DASHED)]),
                twin.clone(),
            ]),
            post_tool_toml(&[
                bind_entry("bind", BIND_FIELDS, &[("codex", &UNDERSCORED[..1])]),
                bind_entry(
                    "twin",
                    BIND_FIELDS,
                    &[("claude-code", &DASHED), ("codex", &UNDERSCORED[..1])],
                ),
            ]),
            only(search_toml(), "\"search_v1\"", "\"run_bind_v1\""),
        ]);
        // Exactly the four call selectors and optionally `turn_id`: never a
        // raw or reserved field, and no field twice.
        for fields in [
            r#""hook_event_name", "tool_name", "tool_use_id""#,
            r#""session_id", "tool_name", "tool_use_id""#,
            r#""session_id", "hook_event_name", "tool_use_id""#,
            r#""session_id", "hook_event_name", "tool_name""#,
            r#""turn_id""#,
            "",
        ] {
            invalid.push(bind(fields, &[("claude-code", &DASHED)]));
        }
        for extra in [
            "cwd",
            "source",
            "transcript_path",
            "agent_id",
            "agent_transcript_path",
            "agent_type",
            "session_id",
            "turn_id\", \"turn_id",
            "prompt",
            "tool_input",
            "tool_input.command",
            "tool_response",
            "tool_response.run_bind_v1",
            "tool_match:mcp__agent-run__start",
        ] {
            invalid.push(bind(
                &format!("{BIND_FIELDS}, \"{extra}\""),
                &[("claude-code", &DASHED)],
            ));
        }
        // A generic producer never names the reserved selectors.
        for selector in [
            "tool_response.run_bind_v1",
            "tool_match:mcp__agent-run__start",
        ] {
            let generic = audit_entry().replace("\"cwd\"]", &format!("\"cwd\", \"{selector}\"]"));
            invalid.push(post_tool_toml(&[generic]));
        }
        for text in &invalid {
            let error = PullConfig::parse(text, 4242).expect_err(text);
            assert!(!error.contains(&exe) && !error.contains("mcp__"), "{error}");
        }
    }

    /// A `run_bind_v1` plan entry adds only `tool_match:<tool>` and
    /// `tool_response.run_bind_v1` to its configured call selectors, never a
    /// value, and its request has the generic shape with an empty `native`.
    /// It is planned only for a configured generation's root `PostToolUse` of
    /// an exact tool configured for that harness, with a nonblank call id and
    /// no child marker. The current hook projects the receipt only for the
    /// reserving producer. Older hooks with no support for the selector refuse
    /// the plan, as the current hook does for an unknown selector.
    #[test]
    fn run_bind_plans_name_only_the_receipt_selector() {
        let state = PullState::in_memory(PullConfig::parse(&run_bind_toml(), 4242).unwrap());
        let search = PullState::in_memory(PullConfig::parse(&search_toml(), 4242).unwrap());
        let claude = admission(HookKind::PostToolUse, "s1");
        let codex_address = bridge_core::NativeAddress::new(
            "host".to_owned(),
            Harness::CODEX,
            "store".to_owned(),
            "s1".to_owned(),
        )
        .unwrap();
        let mut codex = admission(HookKind::PostToolUse, "s1");
        codex.address = codex_address.clone();
        let native = |event: &str, tool: &str, call: Option<&str>| {
            let mut value = serde_json::json!({
                "hook_event_name": event, "session_id": "s1", "cwd": "/private-cwd",
                "turn_id": "private-turn", "tool_name": tool,
                "tool_input": {"prompt": "private-input"},
                "tool_response": {"run_bind_v1": {"run": "private-receipt"}},
            });
            if let Some(call) = call {
                value["tool_use_id"] = call.into();
            }
            value
        };
        let payload = |value: &serde_json::Value| -> HookPayload {
            serde_json::from_value(value.clone()).unwrap()
        };
        let calls = std::cell::Cell::new(0);
        let plan_for = |harness: Harness, actor: &HookAdmission, ask: PullAsk, tool: &str| {
            calls.set(calls.get() + 1);
            let value = native("PostToolUse", tool, Some(&format!("call-{}", calls.get())));
            (
                state.plan_now(harness, actor, &payload(&value), ask, 3),
                value,
            )
        };
        let plan_claude = |actor: &HookAdmission, value: &serde_json::Value| {
            state.plan_now(Harness::CLAUDE_CODE, actor, &payload(value), deliver(), 3)
        };
        let entries = |planned: &Planned<'_>| -> Vec<(String, Vec<String>)> {
            planned
                .plan()
                .pulls
                .iter()
                .map(|p| (p.producer.clone(), p.fields.clone()))
                .collect()
        };
        let named = |producer: &str, fields: &[&str]| {
            let fields = fields.iter().map(|field| (*field).to_owned()).collect();
            (producer.to_owned(), fields)
        };
        let audit_only = vec![named("audit", &["session_id", "cwd"])];
        // The request apart from its id, which names the producer.
        let shape = |pull: &PlannedPull| {
            let mut request = serde_json::to_value(&pull.request).unwrap();
            request.as_object_mut().unwrap().remove("request_id");
            request
        };
        for (harness, actor, mine, other) in [
            (Harness::CLAUDE_CODE, &claude, DASHED, UNDERSCORED),
            (Harness::CODEX, &codex, UNDERSCORED, DASHED),
        ] {
            for tool in mine {
                let (planned, mut value) = plan_for(harness, actor, deliver(), tool);
                let planned = planned.unwrap();
                let selectors = [
                    "session_id",
                    "hook_event_name",
                    "tool_name",
                    "tool_use_id",
                    &format!("tool_match:{tool}"),
                    "tool_response.run_bind_v1",
                ];
                assert_eq!(
                    entries(&planned),
                    [named("bind", &selectors), audit_only[0].clone()]
                );
                let plan = serde_json::to_value(planned.plan()).unwrap();
                assert!(!plan.to_string().contains("private-"), "{plan}");
                for pull in plan["pulls"].as_array().unwrap() {
                    let mut keys: Vec<&String> = pull.as_object().unwrap().keys().collect();
                    keys.sort_unstable();
                    assert_eq!(keys, ["argv", "fields", "producer", "request"]);
                }
                let [bound, generic] = &planned.plan().pulls[..] else {
                    panic!("two entries");
                };
                assert!(bound.request.native.is_empty());
                assert_eq!(shape(bound), shape(generic));
                let check = |value: &serde_json::Value, receipt: Option<&serde_json::Value>| {
                    let jobs =
                        crate::client::pull::plan_jobs(planned.plan(), harness, value).unwrap();
                    let mut expected = serde_json::json!({
                        "session_id": "s1", "hook_event_name": "PostToolUse",
                        "tool_name": tool, "tool_use_id": value["tool_use_id"],
                    });
                    if let Some(receipt) = receipt {
                        expected["tool_response"] = receipt.clone();
                    }
                    assert_eq!(jobs[0].request.native, *expected.as_object().unwrap());
                    assert_eq!(
                        jobs[1].request.native,
                        serde_json::json!({
                            "session_id": "s1", "cwd": "/private-cwd",
                        })
                        .as_object()
                        .unwrap()
                        .clone()
                    );
                };
                check(&value, None);
                value.as_object_mut().unwrap().remove("tool_response");
                check(&value, None);
                let pair = serde_json::json!({
                    "agent_id": "ag-20260101-010203-0123456789", "sequence": 1,
                });
                let (blocks, structured, expected) = if tool.ends_with("__start_batch") {
                    let expected = serde_json::json!({"jobs": [pair]});
                    let structured = serde_json::json!({
                        "receipt": {"jobs": [{
                            "index": 0, "agent_id": pair["agent_id"], "sequence": 1,
                            "execution_ref": "private-ref",
                        }]},
                        "replayed": false,
                    });
                    (
                        vec![serde_json::json!({"type": "text", "text": expected.to_string()})],
                        structured,
                        expected,
                    )
                } else {
                    (Vec::new(), pair.clone(), pair)
                };
                value["tool_response"] = serde_json::json!({
                    "content": blocks, "structuredContent": structured, "isError": false,
                    "_meta": {"private": "private-output"},
                });
                check(&value, Some(&expected));

                let mut unknown = planned.plan().clone();
                *unknown.pulls[0].fields.last_mut().unwrap() = "tool_response.run_bind_v2".into();
                assert_eq!(
                    crate::client::pull::plan_jobs(&unknown, harness, &value).err(),
                    Some("plan tool fields are not an exact supported set")
                );
            }
            for tool in other {
                let (planned, value) = plan_for(harness, actor, deliver(), tool);
                let planned = planned.unwrap();
                assert_eq!(entries(&planned), audit_only);
                crate::client::pull::plan_jobs(planned.plan(), harness, &value).unwrap();
            }
        }
        for tool in NEAR_MISSES {
            let (planned, _) = plan_for(Harness::CLAUDE_CODE, &claude, deliver(), tool);
            assert_eq!(entries(&planned.unwrap()), audit_only, "{tool}");
        }
        // Without its call id a tool event plans nothing; a blank one plans
        // no receipt entry, and the generic entry stays.
        let missing = native("PostToolUse", DASHED[0], None);
        assert!(plan_claude(&claude, &missing).is_none());
        for blank in ["", "  "] {
            let value = native("PostToolUse", DASHED[0], Some(blank));
            let planned = plan_claude(&claude, &value).unwrap();
            assert_eq!(entries(&planned), audit_only);
            crate::client::pull::plan_jobs(planned.plan(), Harness::CLAUDE_CODE, &value).unwrap();
        }
        // A root admission whose payload marks a child gets no plan at all; a
        // child gets only the generic entry.
        let marked = PullAsk {
            child_marked: true,
            ..deliver()
        };
        let (planned, _) = plan_for(Harness::CLAUDE_CODE, &claude, marked, DASHED[0]);
        assert!(planned.is_none());
        let child = admission(HookKind::PostToolUse, "agent-7");
        let (planned, _) = plan_for(Harness::CLAUDE_CODE, &child, marked, DASHED[0]);
        assert_eq!(entries(&planned.unwrap()), audit_only);
        // Only `PostToolUse`, and only from a configured generation.
        let pre = admission(HookKind::PreToolUse, "s1");
        let value = native("PreToolUse", DASHED[0], Some("pre-call"));
        assert!(plan_claude(&pre, &value).is_none());
        let unpaired = PullAsk {
            offer: PullOffer {
                generation: 13,
                ..OFFER
            },
            ..deliver()
        };
        let (planned, _) = plan_for(Harness::CLAUDE_CODE, &claude, unpaired, DASHED[0]);
        assert!(planned.is_none());
        // Search and generic `PreToolUse` entries match the search-only
        // configuration exactly.
        let mut codex_pre = admission(HookKind::PreToolUse, "s1");
        codex_pre.address = codex_address;
        for (index, (harness, actor, tool)) in [
            (Harness::CLAUDE_CODE, &pre, "Bash"),
            (Harness::CLAUDE_CODE, &pre, "Grep"),
            (Harness::CODEX, &codex_pre, "Bash"),
        ]
        .into_iter()
        .enumerate()
        {
            let value = native("PreToolUse", tool, Some(&format!("pre-{index}")));
            let with = state.plan_now(harness, actor, &payload(&value), deliver(), 3);
            let without = search.plan_now(harness, actor, &payload(&value), deliver(), 3);
            let with = with.map(|planned| entries(&planned));
            assert!(with.is_some(), "{tool}");
            assert_eq!(with, without.map(|planned| entries(&planned)), "{tool}");
        }
        assert_eq!(state.memory().active, 0);
    }

    /// The store successive states share, as a daemon's store is across restarts.
    fn shared_store() -> Arc<Mutex<bridge_core::Storage>> {
        let limits = bridge_core::Limits::new(64);
        Arc::new(Mutex::new(
            bridge_core::Storage::open_in_memory(limits).unwrap(),
        ))
    }

    /// A state of a new run over `store`.
    fn new_run(store: &Arc<Mutex<bridge_core::Storage>>) -> PullState {
        PullState::new(config(), Arc::clone(store) as Arc<dyn Custody>).unwrap()
    }

    /// The stored rows of `actor` at its address.
    fn stored_rows(
        store: &Arc<Mutex<bridge_core::Storage>>,
        actor: &HookAdmission,
    ) -> Vec<StoredPullCookie> {
        let address = actor.address.to_canonical_string();
        let mut rows = store
            .lock()
            .unwrap()
            .pull_cookies(&address, &actor.native_id)
            .unwrap();
        rows.sort_by(|a, b| a.producer.cmp(&b.producer));
        rows
    }

    /// The first planned producer's request for `actor` at `epoch`.
    fn first_request(state: &PullState, actor: &HookAdmission, epoch: u64) -> PullRequestV1 {
        let call = is_tool_event(actor.kind).then(|| {
            static CALLS: AtomicUsize = AtomicUsize::new(0);
            format!("probe-{}", CALLS.fetch_add(1, Ordering::SeqCst))
        });
        state
            .plan_now(
                Harness::CLAUDE_CODE,
                actor,
                &payload(actor.kind, call.as_deref()),
                deliver(),
                epoch,
            )
            .unwrap()
            .plan()
            .pulls[0]
            .request
            .clone()
    }

    /// The cookie text and `same_context` the first producer of `actor` sees.
    fn seen(state: &PullState, actor: &HookAdmission, epoch: u64) -> Option<(String, bool)> {
        first_request(state, actor, epoch)
            .last_delivered
            .map(|last| (last.cookie.unwrap().as_str().to_owned(), last.same_context))
    }

    /// Delivers one item with `update` from the first producer of `actor` and
    /// flushes it.
    fn deliver_cookie(
        state: &PullState,
        actor: &HookAdmission,
        call: Option<&str>,
        epoch: u64,
        update: PullCookieUpdate,
    ) {
        let planned = state
            .plan_now(
                Harness::CLAUDE_CODE,
                actor,
                &payload(actor.kind, call),
                deliver(),
                epoch,
            )
            .unwrap();
        let pulled = play(planned, Some(epoch), |plan| {
            Some(vec![reply(
                &plan.pulls[0],
                PullStatus::Ok,
                &["item"],
                update,
            )])
        })
        .unwrap();
        flush(state, pulled, epoch);
    }

    /// The root's prompt hook.
    fn prompt_root() -> HookAdmission {
        admission(HookKind::UserPromptSubmit, "s1")
    }

    #[test]
    fn a_new_run_reports_a_new_context_until_a_new_commit() {
        let store = shared_store();
        let root = prompt_root();
        deliver_cookie(&new_run(&store), &root, None, 3, cookie("m1"));
        let second = new_run(&store);
        assert_eq!(seen(&second, &root, 4), Some(("m1".into(), false)));
        deliver_cookie(&second, &root, None, 4, cookie("m2"));
        assert_eq!(seen(&second, &root, 4), Some(("m2".into(), true)));
    }

    /// A managed root can keep its endpoint epoch across a restart, so the
    /// epoch alone never proves the context.
    #[test]
    fn the_same_endpoint_epoch_does_not_prove_the_context_across_runs() {
        let store = shared_store();
        let root = prompt_root();
        let first = new_run(&store);
        deliver_cookie(&first, &root, None, 3, cookie("m1"));
        assert_eq!(seen(&first, &root, 3), Some(("m1".into(), true)));
        drop(first);
        let second = new_run(&store);
        assert_eq!(seen(&second, &root, 3), Some(("m1".into(), false)));
    }

    #[test]
    fn a_new_run_starts_above_every_earlier_generation_and_version() {
        let store = shared_store();
        let root = prompt_root();
        let first = new_run(&store);
        first.observe(&admission(HookKind::SessionStart, "s1"));
        deliver_cookie(&first, &root, None, 3, cookie("m1"));
        deliver_cookie(&first, &root, None, 3, cookie("m2"));
        let highest = stored_rows(&store, &root)
            .iter()
            .map(|row| row.generation.max(row.version))
            .max()
            .unwrap()
            .max(first_request(&first, &root, 3).actor.context_gen);
        drop(first);
        assert!(first_request(&new_run(&store), &root, 3).actor.context_gen > highest);
    }

    #[test]
    fn a_session_start_between_plan_and_flush_refuses_the_write() {
        let store = shared_store();
        let state = new_run(&store);
        let root = prompt_root();
        let planned = state
            .plan_now(
                Harness::CLAUDE_CODE,
                &root,
                &payload(root.kind, None),
                deliver(),
                3,
            )
            .unwrap();
        let pulled = play(planned, Some(3), |plan| {
            Some(vec![reply(
                &plan.pulls[0],
                PullStatus::Ok,
                &["item"],
                cookie("m1"),
            )])
        })
        .unwrap();
        state.observe(&admission(HookKind::SessionStart, "s1"));
        flush(&state, pulled, 3);
        assert!(stored_rows(&store, &root).is_empty());
    }

    #[test]
    fn shadow_and_system_states_touch_neither_table_nor_counter() {
        let next_run = |store: &Arc<Mutex<bridge_core::Storage>>| {
            store.lock().unwrap().begin_pull_run().unwrap()
        };
        let shadow = PullAsk {
            offer: PullOffer {
                generation: 11,
                ..OFFER
            },
            ..deliver()
        };
        let exercise = |state: &PullState| {
            let root = prompt_root();
            let planned = state
                .plan_now(
                    Harness::CLAUDE_CODE,
                    &root,
                    &payload(root.kind, None),
                    shadow,
                    3,
                )
                .unwrap();
            let pulled = play(planned, Some(3), |plan| {
                Some(vec![reply(
                    &plan.pulls[0],
                    PullStatus::Ok,
                    &["shadow"],
                    cookie("s1"),
                )])
            })
            .unwrap();
            flush(state, pulled, 3);
        };
        // A deliver-capable daemon opened its one run; its shadow plans add
        // no row and no further run.
        let store = shared_store();
        exercise(&new_run(&store));
        assert!(stored_rows(&store, &prompt_root()).is_empty());
        assert_eq!(next_run(&store), 2);
        // A shadow-only daemon opens none.
        let store = shared_store();
        let mut only_shadow = config();
        only_shadow.deliver.clear();
        let state = PullState::new(only_shadow, Arc::clone(&store) as Arc<dyn Custody>).unwrap();
        exercise(&state);
        assert!(stored_rows(&store, &prompt_root()).is_empty());
        assert_eq!(next_run(&store), 1);
        #[cfg(target_os = "linux")]
        {
            let mut only_shadow = config();
            only_shadow.deliver.clear();
            let store = shared_store();
            let custody = Arc::clone(&store) as Arc<dyn Custody>;
            let system =
                PullState::system(only_shadow, custody, Duration::from_secs(3), || true).unwrap();
            exercise(&system);
            assert!(stored_rows(&store, &prompt_root()).is_empty());
            assert_eq!(next_run(&store), 1);
        }
    }

    /// Custody that requires the registry to be free on every call.
    struct Unlocked {
        /// The store.
        store: Arc<Mutex<bridge_core::Storage>>,
        /// The channel's registry.
        registry: Arc<Mutex<Registry>>,
        /// Calls made.
        calls: AtomicUsize,
    }

    impl Custody for Unlocked {
        /// Asserts the registry lock is free, then runs on the store.
        fn run(&self, action: &mut dyn FnMut(&mut bridge_core::Storage)) -> bool {
            assert!(
                self.registry.try_lock().is_ok(),
                "the cookie store was used under the registry lock"
            );
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.store.run(action)
        }
    }

    #[test]
    fn the_cookie_store_is_never_used_under_the_registry_lock() {
        let mut channel = channel(Arc::new(Sink::default()));
        let custody = Arc::new(Unlocked {
            store: shared_store(),
            registry: Arc::clone(&channel.registry),
            calls: AtomicUsize::new(0),
        });
        let state = PullState::new(config(), Arc::clone(&custody) as Arc<dyn Custody>).unwrap();
        channel.pull = Some(Arc::new(state));
        let admitted = draining();
        lock_registry(&channel.registry).fixture_install_inject_binding(&admitted.address, 3);
        let (daemon, hook) = UnixStream::pair().unwrap();
        let mut writer = daemon.try_clone().unwrap();
        let mut reader = BufReader::new(daemon);
        std::thread::scope(|scope| {
            scope.spawn(move || {
                let mut hook_in = BufReader::new(hook.try_clone().unwrap());
                let mut hook = hook;
                let HookReply::Plan(plan) = received(&mut hook_in) else {
                    panic!("expected a plan");
                };
                let results = vec![
                    reply(&plan.pulls[0], PullStatus::Ok, &["brief"], cookie("m1")),
                    reply(&plan.pulls[1], PullStatus::Empty, &[], cookie("q1")),
                ];
                complete(&mut hook, &plan, results);
                let HookReply::Channel(ChannelResponse::Inject { digest, .. }) =
                    received(&mut hook_in)
                else {
                    panic!("expected inject");
                };
                hook.write_all(&flushed_line(&digest)).unwrap();
                let _ = hook_in.read_to_end(&mut Vec::new());
            });
            let step = serve(
                &channel,
                Harness::CLAUDE_CODE,
                &admitted,
                &payload(admitted.kind, None),
                Some((deliver(), Some(3))),
                &mut reader,
                &mut writer,
            );
            reply_hook(
                &channel,
                crate::os::PeerIdentity {
                    pid: std::process::id(),
                    uid: 0,
                },
                Harness::CLAUDE_CODE,
                &admitted,
                step,
                &mut reader,
                &mut writer,
            );
            drop((reader, writer));
        });
        assert_eq!(stored_rows(&custody.store, &admitted).len(), 2);
        // Run, load, `empty` commit and flush commit, then the read above.
        assert!(custody.calls.load(Ordering::SeqCst) >= 4);
    }

    /// Custody that can be made unavailable.
    struct Flaky {
        /// The store.
        store: Arc<Mutex<bridge_core::Storage>>,
        /// While set, no call runs.
        down: AtomicBool,
    }

    impl Custody for Flaky {
        /// Runs on the store unless it is down.
        fn run(&self, action: &mut dyn FnMut(&mut bridge_core::Storage)) -> bool {
            !self.down.load(Ordering::SeqCst) && self.store.run(action)
        }
    }

    #[test]
    fn a_failed_read_plans_without_a_cookie_and_cannot_overwrite_it() {
        let store = shared_store();
        let custody = Arc::new(Flaky {
            store: Arc::clone(&store),
            down: AtomicBool::new(false),
        });
        let state = PullState::new(config(), Arc::clone(&custody) as Arc<dyn Custody>).unwrap();
        let root = prompt_root();
        deliver_cookie(&state, &root, None, 3, cookie("m1"));
        custody.down.store(true, Ordering::SeqCst);
        let planned = state
            .plan_now(
                Harness::CLAUDE_CODE,
                &root,
                &payload(root.kind, None),
                deliver(),
                3,
            )
            .unwrap();
        custody.down.store(false, Ordering::SeqCst);
        assert!(planned.plan().pulls[0].request.last_delivered.is_none());
        let pulled = play(planned, Some(3), |plan| {
            Some(vec![reply(
                &plan.pulls[0],
                PullStatus::Ok,
                &["item"],
                cookie("m2"),
            )])
        })
        .unwrap();
        flush(&state, pulled, 3);
        assert_eq!(stored_rows(&store, &root)[0].cookie.as_deref(), Some("m1"));
    }

    #[test]
    fn only_a_flushed_ok_or_a_valid_empty_writes_a_cookie() {
        // An `ok` the budget drops writes nothing.
        let store = shared_store();
        let mut small = config();
        small.budget = 2;
        let state = PullState::new(small, Arc::clone(&store) as Arc<dyn Custody>).unwrap();
        let root = prompt_root();
        deliver_cookie(&state, &root, None, 3, cookie("m1"));
        assert!(stored_rows(&store, &root).is_empty());
        // A wrong digest or no `flushed` keeps only the `empty` cookie, which
        // was written before the reply.
        for wrong_digest in [true, false] {
            let store = shared_store();
            let (_sink, mut channel) = bound_channel();
            channel.pull = Some(Arc::new(new_run(&store)));
            let root = draining();
            let planned = channel
                .pull
                .as_deref()
                .unwrap()
                .plan_now(
                    Harness::CLAUDE_CODE,
                    &root,
                    &payload(root.kind, None),
                    deliver(),
                    3,
                )
                .unwrap();
            let before_flush = Arc::clone(&store);
            let actor = draining();
            confirm_after(&channel, planned, move |hook, _, _| {
                let rows = stored_rows(&before_flush, &actor);
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].cookie.as_deref(), Some("q1"));
                if wrong_digest {
                    hook.write_all(&flushed_line("0000")).unwrap();
                }
                let _ = hook.shutdown(std::net::Shutdown::Write);
            });
            let rows = stored_rows(&store, &root);
            assert_eq!(rows.len(), 1, "wrong digest: {wrong_digest}");
            assert_eq!(rows[0].producer, "quota");
        }
    }

    #[test]
    fn keep_preserves_clear_removes_and_replace_stores() {
        let store = shared_store();
        let state = new_run(&store);
        let root = prompt_root();
        deliver_cookie(&state, &root, None, 3, cookie("m1"));
        let written = stored_rows(&store, &root);
        state.observe(&admission(HookKind::SessionStart, "s1"));
        deliver_cookie(&state, &root, None, 3, PullCookieUpdate::Keep);
        assert_eq!(stored_rows(&store, &root), written);
        assert_eq!(seen(&state, &root, 3), Some(("m1".into(), false)));
        deliver_cookie(&state, &root, None, 3, cookie("m2"));
        assert_eq!(seen(&state, &root, 3), Some(("m2".into(), true)));
        deliver_cookie(&state, &root, None, 3, PullCookieUpdate::Clear);
        assert_eq!(seen(&state, &root, 3), None);
    }

    #[test]
    fn actors_and_addresses_never_see_each_others_cookies() {
        let store = shared_store();
        let state = new_run(&store);
        let root = admission(HookKind::PreToolUse, "s1");
        let child = admission(HookKind::PreToolUse, "agent-7");
        let mut other = admission(HookKind::PreToolUse, "s1");
        other.address = bridge_core::NativeAddress::new(
            "host".to_owned(),
            Harness::CLAUDE_CODE,
            "store".to_owned(),
            "s2".to_owned(),
        )
        .unwrap();
        other.native_id = "s2".into();
        for (actor, call, text) in [
            (&root, "call-1", "root"),
            (&child, "call-2", "child"),
            (&other, "call-3", "other"),
        ] {
            assert_eq!(seen(&state, actor, 3), None);
            deliver_cookie(&state, actor, Some(call), 3, cookie(text));
        }
        for (actor, text) in [(&root, "root"), (&child, "child"), (&other, "other")] {
            assert_eq!(seen(&state, actor, 3), Some((text.into(), true)));
            assert_eq!(stored_rows(&store, actor).len(), 1);
        }
    }

    /// A spent clock could repeat a generation, so nothing more is planned;
    /// the largest run still fits the protocol's integer range.
    #[test]
    fn a_spent_clock_stops_planning_within_the_integer_range() {
        let state = PullState::in_memory(config());
        {
            let mut memory = state.memory();
            memory.run = (1 << 31) - 1;
            memory.clock = CLOCK_LIMIT - 1;
            assert_eq!(memory.tick(), i64::MAX as u64);
        }
        let root = prompt_root();
        let plan = state.plan_now(
            Harness::CLAUDE_CODE,
            &root,
            &payload(root.kind, None),
            deliver(),
            3,
        );
        assert!(plan.is_none());
        assert!(state.memory().exhausted);
        assert_eq!(state.memory().active, 0);
    }

    /// Custody whose third call stalls: the run and the cookie load pass, the
    /// commit is slow.
    struct SlowCommit {
        /// The store.
        store: Arc<Mutex<bridge_core::Storage>>,
        /// Calls made.
        calls: AtomicUsize,
    }

    impl Custody for SlowCommit {
        /// Stalls the third call past the plan's safe reply time.
        fn run(&self, action: &mut dyn FnMut(&mut bridge_core::Storage)) -> bool {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 2 {
                std::thread::sleep(Duration::from_millis(900));
            }
            self.store.run(action)
        }
    }

    #[test]
    fn a_late_empty_commit_starts_no_drain_and_leaves_push_queued() {
        let (sink, mut channel) = bound_channel();
        let custody = Arc::new(SlowCommit {
            store: shared_store(),
            calls: AtomicUsize::new(0),
        });
        let mut short = config();
        short.events.insert(
            Harness::CLAUDE_CODE.as_str().into(),
            vec![(HookKind::UserPromptSubmit, 400)],
        );
        let state = PullState::new(short, Arc::clone(&custody) as Arc<dyn Custody>).unwrap();
        channel.pull = Some(Arc::new(state));
        let admitted = draining();
        let (daemon, hook) = UnixStream::pair().unwrap();
        let mut writer = daemon.try_clone().unwrap();
        let mut reader = BufReader::new(daemon);
        std::thread::scope(|scope| {
            let client = scope.spawn(move || {
                let mut hook_in = BufReader::new(hook.try_clone().unwrap());
                let mut hook = hook;
                let HookReply::Plan(plan) = received(&mut hook_in) else {
                    panic!("expected a plan");
                };
                let results = vec![
                    reply(&plan.pulls[0], PullStatus::Empty, &[], cookie("m1")),
                    reply(&plan.pulls[1], PullStatus::Empty, &[], cookie("q1")),
                ];
                complete(&mut hook, &plan, results);
                received(&mut hook_in)
            });
            let step = serve(
                &channel,
                Harness::CLAUDE_CODE,
                &admitted,
                &payload(admitted.kind, None),
                Some((deliver(), Some(3))),
                &mut reader,
                &mut writer,
            );
            reply_hook(
                &channel,
                crate::os::PeerIdentity {
                    pid: std::process::id(),
                    uid: 0,
                },
                Harness::CLAUDE_CODE,
                &admitted,
                step,
                &mut reader,
                &mut writer,
            );
            assert!(matches!(
                client.join().unwrap(),
                HookReply::Channel(ChannelResponse::Ok)
            ));
        });
        assert_eq!(sink.drains.load(Ordering::SeqCst), 0);
        assert_eq!(
            sink.queued_state(),
            (DeliveryState::Unhanded, "none".to_owned())
        );
    }

    /// Set in the child process that runs the failing-write scenario.
    const WRITE_CHILD: &str = "BRIDGE_TEST_PULL_WRITE_CHILD";

    /// The scenario runs in a child process so its log can be read.
    #[test]
    fn a_failed_cookie_write_keeps_the_cookie_and_push_and_logs_no_value() {
        if std::env::var_os(WRITE_CHILD).is_some() {
            fail_a_cookie_write();
            return log_a_shadow_tool_result();
        }
        let name = std::thread::current().name().unwrap().to_owned();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--nocapture"])
            .env(WRITE_CHILD, "1")
            .output()
            .unwrap();
        let log = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{log}");
        let failures: Vec<&str> = log
            .lines()
            .filter(|line| line.contains("pull_store_unavailable"))
            .collect();
        assert_eq!(failures.len(), 1, "{log}");
        assert!(failures[0].contains(r#""code":"write""#), "{log}");
        for value in ["old-cookie", "m1", "q1", "brief"] {
            assert!(!log.contains(&format!("\"{value}\"")), "{value}: {log}");
        }
        // The result line carries digests of the session, the call and each
        // item text (without trailing whitespace), never the values.
        let result: serde_json::Value = log
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find(|line| line["event"] == "pull_result" && line["producer"] == "nudge")
            .unwrap();
        assert_eq!(result["session_digest"], sha256_hex(b"private-session"));
        assert_eq!(result["tool_use_digest"], sha256_hex(b"private-call"));
        assert_eq!(
            result["item_digests"],
            format!(
                "{},{}",
                sha256_hex(b"private hint"),
                sha256_hex(b"private tail")
            )
        );
        for value in [
            "private-session",
            "private-call",
            "private hint",
            "private tail",
        ] {
            assert!(!log.contains(value), "{value}: {log}");
        }
        assert!(log.contains(r#""item_digests":"none""#), "{log}");
    }

    /// One shadow tool event with distinctive native values and two items.
    fn log_a_shadow_tool_result() {
        let state = PullState::in_memory(config());
        let mut native = payload(HookKind::PreToolUse, Some("private-call"));
        native.session_id = "private-session".into();
        let planned = state
            .plan_now(
                Harness::CLAUDE_CODE,
                &admission(HookKind::PreToolUse, "s1"),
                &native,
                PullAsk {
                    offer: PullOffer {
                        generation: 11,
                        ..OFFER
                    },
                    ..deliver()
                },
                3,
            )
            .unwrap();
        play(planned, Some(3), |plan| {
            Some(vec![reply(
                &plan.pulls[0],
                PullStatus::Ok,
                &["private hint\n", "private tail"],
                cookie("n1"),
            )])
        })
        .unwrap();
    }

    /// Delivers one item and a push frame while the flush commit cannot write.
    fn fail_a_cookie_write() {
        let (sink, mut channel) = bound_channel();
        let store = shared_store();
        let custody = Arc::new(Flaky {
            store: Arc::clone(&store),
            down: AtomicBool::new(false),
        });
        let state = PullState::new(config(), Arc::clone(&custody) as Arc<dyn Custody>).unwrap();
        let root = draining();
        deliver_cookie(&state, &prompt_root(), None, 3, cookie("old-cookie"));
        channel.pull = Some(Arc::new(state));
        let planned = channel
            .pull
            .as_deref()
            .unwrap()
            .plan_now(
                Harness::CLAUDE_CODE,
                &root,
                &payload(root.kind, None),
                deliver(),
                3,
            )
            .unwrap();
        let down = Arc::clone(&custody);
        confirm_after(&channel, planned, move |hook, _, digest| {
            down.down.store(true, Ordering::SeqCst);
            hook.write_all(&flushed_line(digest)).unwrap();
        });
        assert_eq!(
            sink.queued_state(),
            (DeliveryState::HookSubmitted, "hook_submitted".to_owned())
        );
        let rows = stored_rows(&store, &root);
        assert_eq!(rows[0].producer, "memory");
        assert_eq!(rows[0].cookie.as_deref(), Some("old-cookie"));
    }
}
