//! Opt-in Pull v1: one Bridge-authored request on a producer's stdin and one reply
//! on its stdout. DTOs, a strict bounded codec and the std-only single-event
//! [`serve_once`] helper; no sockets, processes, threads, retries or storage.
//!
//! Decoding never creates grant, credential or caller authority. Every request field
//! is a bounded Bridge observation, and `native` is an opaque Bridge-projected
//! allowlist that producers interpret with their own parsers. See `docs/pull-v1.md`.

use crate::{
    HarnessName, MAX_ID_BYTES, MAX_KIND_BYTES, MAX_PAYLOAD_BYTES, MAX_REQUEST_BYTES, NativeAddress,
    Payload, ProtocolError, decode_strict_object, validate_count, validate_id,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};
use std::{
    collections::BTreeMap,
    fmt,
    io::{self, Read, Write},
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

/// Exact protocol tag carried by every request and reply.
pub const PULL_PROTOCOL_V1: &str = "bridge.pull.v1";
/// Request frame ceiling in bytes, excluding the optional final newline.
pub const MAX_PULL_REQUEST_BYTES: usize = MAX_REQUEST_BYTES;
/// Reply frame ceiling in bytes, excluding the final newline.
pub const MAX_PULL_REPLY_BYTES: usize = 256 * 1024;
/// Largest `max_bytes` a request may grant, and the largest total reply text.
pub const MAX_PULL_TEXT_BYTES: usize = MAX_PAYLOAD_BYTES;
/// Largest `deadline_ms` a request may carry.
pub const MAX_PULL_DEADLINE_MS: u32 = 60_000;
/// Most items one reply may carry.
pub const MAX_PULL_ITEMS: usize = 4;
/// Largest cookie in bytes.
pub const MAX_PULL_COOKIE_BYTES: usize = 2048;
/// Most integer counters one diagnostic may carry besides `code` and `ms`.
pub const MAX_PULL_DIAG_COUNTERS: usize = 4;
/// Largest diagnostic code or counter name in bytes.
pub const MAX_PULL_DIAG_NAME_BYTES: usize = 32;
/// Most top-level keys in the projected `native` object.
pub const MAX_PULL_NATIVE_KEYS: usize = 32;
/// Largest event name, event source or actor role in bytes.
pub const MAX_PULL_LABEL_BYTES: usize = 64;

/// Protocol tag; the only accepted wire value is [`PULL_PROTOCOL_V1`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum PullProtocol {
    /// `bridge.pull.v1`.
    #[default]
    #[serde(rename = "bridge.pull.v1")]
    V1,
}

/// Whether Bridge may deliver the reply or only observes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PullMode {
    /// Bridge may deliver the reply items into the actor's context.
    Deliver,
    /// Observation only: the producer must answer exactly as for `deliver` and
    /// must perform no side effect (no writes, binds, notifications or state).
    Shadow,
}

/// Native hook event that triggered the pull.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullEvent {
    /// Native hook event name, for example `SessionStart`; 1–64 control-free bytes.
    pub name: String,
    /// Optional native event source, for example `compact`; 1–64 control-free bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// Recipient session as identified by Bridge; an identifier, never an authority.
/// Debug output redacts the address, which names the native session.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullActor {
    /// Canonical four-component native address (see the wire v1 grammar).
    pub address: String,
    /// Canonical harness name; must equal the address harness component.
    pub harness: String,
    /// Opaque Bridge role label, for example `root`; 1–64 control-free bytes.
    pub role: String,
    /// Bridge context generation; increases when the native context is replaced.
    pub context_gen: u64,
}
impl fmt::Debug for PullActor {
    /// Shows harness, role and generation; the native session address stays private.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PullActor")
            .field("address", &"<redacted>")
            .field("harness", &self.harness)
            .field("role", &self.role)
            .field("context_gen", &self.context_gen)
            .finish()
    }
}

/// Opaque producer state, 1–2048 control-free bytes; Debug never shows content.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PullCookie(String);
impl PullCookie {
    /// Validates and wraps cookie text without copying it into errors.
    pub fn new(value: impl Into<String>) -> Result<Self, ProtocolError> {
        let cookie = Self(value.into());
        cookie.validate()?;
        Ok(cookie)
    }
    /// Revalidates the nonempty, bounded, control-free cookie domain.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        validate_id("cookie", &self.0, MAX_PULL_COOKIE_BYTES)
    }
    /// Borrows the exact cookie text; the caller owns its disclosure.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl fmt::Debug for PullCookie {
    /// Prints a fixed placeholder independent of content and length.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PullCookie(<redacted>)")
    }
}

/// What Bridge last delivered from this producer to this actor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullLastDelivered {
    /// Stored cookie; absent (or `null`) means Bridge holds no cookie.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie: Option<PullCookie>,
    /// True iff Bridge committed the stored cookie in the actor's current context
    /// generation (`actor.context_gen`), so the content it describes is still in the
    /// actor's native context. False means that content may be gone (for example
    /// after a compaction) and should be delivered again.
    pub same_context: bool,
}

/// One Bridge-authored pull request (producer stdin).
///
/// Decoding ignores unknown fields at every object level so Bridge can extend the
/// request additively; duplicate keys anywhere are still rejected. Debug output
/// redacts the opaque request ID, the actor address, the cookie and the whole
/// `native` object.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct PullRequestV1 {
    /// Protocol tag, exactly `bridge.pull.v1`.
    pub protocol: PullProtocol,
    /// Exact correlation identity echoed by the reply; 1–256 control-free bytes.
    pub request_id: String,
    /// Deliver or side-effect-free shadow.
    pub mode: PullMode,
    /// Producer answer budget in milliseconds, 1..=[`MAX_PULL_DEADLINE_MS`].
    pub deadline_ms: u32,
    /// Ceiling on total reply item text bytes, 1..=[`MAX_PULL_TEXT_BYTES`].
    pub max_bytes: u32,
    /// Triggering native event.
    pub event: PullEvent,
    /// Recipient session.
    pub actor: PullActor,
    /// Last delivery state; absent when Bridge never delivered from this producer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_delivered: Option<PullLastDelivered>,
    /// Bridge-projected native hook fields from the producer's allowlist. Values are
    /// opaque native JSON; the top-level `prompt` key is never permitted.
    pub native: Map<String, Value>,
}
impl PullRequestV1 {
    /// Validates every bounded field; never checks or grants authority.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        validate_id("request_id", &self.request_id, MAX_ID_BYTES)?;
        if self.deadline_ms == 0 || self.deadline_ms > MAX_PULL_DEADLINE_MS {
            return Err(ProtocolError::new("deadline_ms", "outside 1..=60000"));
        }
        if self.max_bytes == 0 || self.max_bytes as usize > MAX_PULL_TEXT_BYTES {
            return Err(ProtocolError::new("max_bytes", "outside 1..=65536"));
        }
        validate_id("event.name", &self.event.name, MAX_PULL_LABEL_BYTES)?;
        if let Some(source) = &self.event.source {
            validate_id("event.source", source, MAX_PULL_LABEL_BYTES)?;
        }
        let address = NativeAddress::parse(&self.actor.address)?;
        if address.canonical() != self.actor.address {
            return Err(ProtocolError::new("actor.address", "not canonical"));
        }
        if HarnessName::parse(&self.actor.harness)? != address.harness {
            return Err(ProtocolError::new(
                "actor.harness",
                "address harness mismatch",
            ));
        }
        validate_id("actor.role", &self.actor.role, MAX_PULL_LABEL_BYTES)?;
        validate_count("actor.context_gen", self.actor.context_gen)?;
        if let Some(cookie) = self
            .last_delivered
            .as_ref()
            .and_then(|last| last.cookie.as_ref())
        {
            cookie.validate()?;
        }
        if self.native.len() > MAX_PULL_NATIVE_KEYS {
            return Err(ProtocolError::new("native", "too many keys"));
        }
        for key in self.native.keys() {
            validate_id("native", key, MAX_PULL_LABEL_BYTES)?;
        }
        if self.native.contains_key("prompt") {
            return Err(ProtocolError::new("native", "prompt is never projected"));
        }
        Ok(())
    }
}
impl fmt::Debug for PullRequestV1 {
    /// Shows mode, bounds and event only; request ID, session address, cookie and
    /// native fields stay private.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PullRequestV1")
            .field("request_id", &"<redacted>")
            .field("mode", &self.mode)
            .field("deadline_ms", &self.deadline_ms)
            .field("max_bytes", &self.max_bytes)
            .field("event", &self.event)
            .field("actor", &self.actor)
            .field("last_delivered", &self.last_delivered)
            .field("native", &"<redacted>")
            .finish()
    }
}

/// Closed reply status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PullStatus {
    /// One to [`MAX_PULL_ITEMS`] items for delivery.
    Ok,
    /// Nothing new; no items. The cookie may still be kept, replaced or cleared.
    Empty,
    /// The producer could not answer; no items and the cookie is kept.
    Unavailable,
}

/// One context item; Debug never shows its text.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PullItem {
    /// Item kind, 1–64 bytes of `[a-z0-9._-]` starting with a letter.
    pub kind: String,
    /// Nonempty text; tab/LF/CR allowed, every other control character rejected.
    pub text: Payload,
}
impl PullItem {
    /// Builds a validated item without copying text into errors.
    pub fn new(kind: impl Into<String>, text: impl Into<String>) -> Result<Self, ProtocolError> {
        let text = Payload::new(text).map_err(|_| {
            ProtocolError::new("items.text", "empty, oversized or forbidden controls")
        })?;
        let item = Self {
            kind: kind.into(),
            text,
        };
        item.validate()?;
        Ok(item)
    }
    /// Validates the closed kind grammar and nonempty bounded text.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        let kind = self.kind.as_bytes();
        if kind.is_empty()
            || kind.len() > MAX_KIND_BYTES
            || !kind[0].is_ascii_lowercase()
            || !kind
                .iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(c))
        {
            return Err(ProtocolError::new("items.kind", "invalid item kind"));
        }
        if self.text.validate().is_err() || self.text.as_str().is_empty() {
            return Err(ProtocolError::new(
                "items.text",
                "empty, oversized or forbidden controls",
            ));
        }
        Ok(())
    }
}
impl fmt::Debug for PullItem {
    /// Shows the kind only; item text is payload.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PullItem")
            .field("kind", &self.kind)
            .field("text", &"<redacted>")
            .finish()
    }
}

/// Tri-state cookie update; the wire distinguishes an absent key from `null`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum PullCookieUpdate {
    /// Key absent: Bridge keeps its stored cookie unchanged.
    #[default]
    Keep,
    /// String: Bridge replaces its stored cookie.
    Replace(PullCookie),
    /// `null`: Bridge clears its stored cookie.
    Clear,
}
impl PullCookieUpdate {
    /// True for the absent-key form; used to omit the key when encoding.
    pub fn is_keep(&self) -> bool {
        matches!(self, Self::Keep)
    }
}
impl Serialize for PullCookieUpdate {
    /// Encodes `Replace` as a string and `Clear` as `null`; `Keep` is never encoded
    /// because the owning field skips it.
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Replace(cookie) => cookie.serialize(s),
            Self::Keep | Self::Clear => s.serialize_none(),
        }
    }
}
impl<'de> Deserialize<'de> for PullCookieUpdate {
    /// Decodes a present key: `null` clears, a string replaces. An absent key uses
    /// the field default, `Keep`.
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(match Option::<PullCookie>::deserialize(d)? {
            Some(cookie) => Self::Replace(cookie),
            None => Self::Clear,
        })
    }
}

/// Closed producer diagnostic: wire object `{code, ms, <counter>: int, ...}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullDiag {
    /// Closed diagnostic code, 1–32 bytes of `[a-z_]`.
    pub code: String,
    /// Producer-measured handling time in milliseconds.
    pub ms: u64,
    /// At most [`MAX_PULL_DIAG_COUNTERS`] named nonnegative counters; names follow
    /// the code grammar and are neither `code` nor `ms`.
    pub counters: BTreeMap<String, u64>,
}
impl PullDiag {
    /// Builds a diagnostic with no counters; validated with the reply.
    pub fn new(code: impl Into<String>, ms: u64) -> Self {
        Self {
            code: code.into(),
            ms,
            counters: BTreeMap::new(),
        }
    }
    /// Validates the closed code and counter grammar and bounds.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        diag_name("diag.code", &self.code)?;
        validate_count("diag.ms", self.ms)?;
        if self.counters.len() > MAX_PULL_DIAG_COUNTERS {
            return Err(ProtocolError::new("diag", "too many counters"));
        }
        for (name, value) in &self.counters {
            diag_name("diag", name)?;
            if name == "code" || name == "ms" {
                return Err(ProtocolError::new("diag", "reserved counter name"));
            }
            validate_count("diag", *value)?;
        }
        Ok(())
    }
}
/// Validates the `[a-z_]{1,32}` diagnostic name grammar.
fn diag_name(field: &'static str, value: &str) -> Result<(), ProtocolError> {
    if value.is_empty()
        || value.len() > MAX_PULL_DIAG_NAME_BYTES
        || !value.bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
    {
        return Err(ProtocolError::new(field, "invalid diagnostic name"));
    }
    Ok(())
}
impl Serialize for PullDiag {
    /// Encodes `code`, `ms`, then counters in name order as one flat object.
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = s.serialize_map(Some(2 + self.counters.len()))?;
        map.serialize_entry("code", &self.code)?;
        map.serialize_entry("ms", &self.ms)?;
        for (name, value) in &self.counters {
            map.serialize_entry(name, value)?;
        }
        map.end()
    }
}
impl<'de> Deserialize<'de> for PullDiag {
    /// Requires string `code` and integer `ms`; every other key must be a
    /// nonnegative integer counter. Errors carry no input text.
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let mut map = Map::<String, Value>::deserialize(d)?;
        let code = match map.remove("code") {
            Some(Value::String(code)) => code,
            _ => return Err(D::Error::custom("diag code")),
        };
        let ms = map
            .remove("ms")
            .and_then(|ms| ms.as_u64())
            .ok_or_else(|| D::Error::custom("diag ms"))?;
        let mut counters = BTreeMap::new();
        for (name, value) in map {
            let value = value
                .as_u64()
                .ok_or_else(|| D::Error::custom("diag counter"))?;
            counters.insert(name, value);
        }
        Ok(Self { code, ms, counters })
    }
}

/// One producer reply (producer stdout). Unknown fields are rejected at every
/// level; Debug output redacts the opaque request ID, item text and the cookie.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PullReplyV1 {
    /// Protocol tag, exactly `bridge.pull.v1`.
    pub protocol: PullProtocol,
    /// Exact request correlation identity.
    pub request_id: String,
    /// Closed status; constrains items and cookie.
    pub status: PullStatus,
    /// Items in delivery order; absent on the wire means none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<PullItem>,
    /// Absent keeps, string replaces, `null` clears the stored cookie.
    #[serde(default, skip_serializing_if = "PullCookieUpdate::is_keep")]
    pub cookie: PullCookieUpdate,
    /// Required producer diagnostic.
    pub diag: PullDiag,
}
impl PullReplyV1 {
    /// Builds an unvalidated reply correlated with `request`; validate before use.
    pub fn for_request(
        request: &PullRequestV1,
        status: PullStatus,
        items: Vec<PullItem>,
        cookie: PullCookieUpdate,
        diag: PullDiag,
    ) -> Self {
        Self {
            protocol: PullProtocol::V1,
            request_id: request.request_id.clone(),
            status,
            items,
            cookie,
            diag,
        }
    }
    /// Validates standalone bounds and the status/items/cookie combination.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        validate_id("request_id", &self.request_id, MAX_ID_BYTES)?;
        if self.items.len() > MAX_PULL_ITEMS {
            return Err(ProtocolError::new("items", "too many items"));
        }
        for item in &self.items {
            item.validate()?;
        }
        if self.text_bytes() > MAX_PULL_TEXT_BYTES {
            return Err(ProtocolError::new("items", "text too large"));
        }
        match (self.status, self.items.is_empty(), &self.cookie) {
            (PullStatus::Ok, false, _)
            | (PullStatus::Empty, true, _)
            | (PullStatus::Unavailable, true, PullCookieUpdate::Keep) => (),
            _ => {
                return Err(ProtocolError::new(
                    "status",
                    "invalid status/items/cookie combination",
                ));
            }
        }
        if let PullCookieUpdate::Replace(cookie) = &self.cookie {
            cookie.validate()?;
        }
        self.diag.validate()
    }
    /// Validates the reply and its binding to `request`: exact request ID and total
    /// item text within the request's `max_bytes`.
    pub fn validate_for(&self, request: &PullRequestV1) -> Result<(), ProtocolError> {
        self.validate()?;
        if self.request_id != request.request_id {
            return Err(ProtocolError::new("request_id", "correlation mismatch"));
        }
        if self.text_bytes() > request.max_bytes as usize {
            return Err(ProtocolError::new("items", "text exceeds max_bytes"));
        }
        Ok(())
    }
    /// Total UTF-8 bytes of all item texts.
    pub fn text_bytes(&self) -> usize {
        self.items.iter().map(|item| item.text.as_str().len()).sum()
    }
}
impl fmt::Debug for PullReplyV1 {
    /// Shows status, item kinds and diagnostics; no request ID, text or cookie.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PullReplyV1")
            .field("request_id", &"<redacted>")
            .field("status", &self.status)
            .field("items", &self.items)
            .field("cookie", &self.cookie)
            .field("diag", &self.diag)
            .finish()
    }
}

/// Decodes one request frame (no newline) of at most [`MAX_PULL_REQUEST_BYTES`].
/// Rejects duplicate keys, non-objects, trailing data and invalid known fields;
/// ignores unknown fields.
pub fn decode_pull_request(bytes: &[u8]) -> Result<PullRequestV1, ProtocolError> {
    let value = decode_strict_object(bytes, MAX_PULL_REQUEST_BYTES)?;
    let request: PullRequestV1 = serde_json::from_value(value)
        .map_err(|_| ProtocolError::new("request", "invalid known pull fields"))?;
    request.validate()?;
    Ok(request)
}
/// Validates and encodes one request frame without a newline.
pub fn encode_pull_request(request: &PullRequestV1) -> Result<Vec<u8>, ProtocolError> {
    request.validate()?;
    let bytes = serde_json::to_vec(request)
        .map_err(|_| ProtocolError::new("request", "encoding failed"))?;
    if bytes.len() > MAX_PULL_REQUEST_BYTES {
        return Err(ProtocolError::new("frame", "request frame too large"));
    }
    Ok(bytes)
}
/// Decodes one reply frame (no newline) of at most [`MAX_PULL_REPLY_BYTES`] and
/// validates it against `request`. Rejects duplicate and unknown keys.
pub fn decode_pull_reply(
    bytes: &[u8],
    request: &PullRequestV1,
) -> Result<PullReplyV1, ProtocolError> {
    let value = decode_strict_object(bytes, MAX_PULL_REPLY_BYTES)?;
    let reply: PullReplyV1 = serde_json::from_value(value)
        .map_err(|_| ProtocolError::new("reply", "invalid or unknown pull fields"))?;
    reply.validate_for(request)?;
    Ok(reply)
}
/// Validates and encodes one reply frame without a newline. Request binding is
/// checked separately with [`PullReplyV1::validate_for`].
pub fn encode_pull_reply(reply: &PullReplyV1) -> Result<Vec<u8>, ProtocolError> {
    reply.validate()?;
    let bytes =
        serde_json::to_vec(reply).map_err(|_| ProtocolError::new("reply", "encoding failed"))?;
    if bytes.len() > MAX_PULL_REPLY_BYTES {
        return Err(ProtocolError::new("frame", "reply frame too large"));
    }
    Ok(bytes)
}

/// Producer handler result; [`serve_once`] adds protocol, request ID and `diag.ms`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullAnswer {
    /// Closed status; constrains `items` and `cookie` as [`PullReplyV1`] states.
    pub status: PullStatus,
    /// Items in delivery order.
    pub items: Vec<PullItem>,
    /// Cookie update; the default keeps the stored cookie.
    pub cookie: PullCookieUpdate,
    /// Closed diagnostic code, `[a-z_]{1,32}`.
    pub code: String,
    /// At most [`MAX_PULL_DIAG_COUNTERS`] named nonnegative diagnostic counters.
    pub counters: BTreeMap<String, u64>,
}
impl PullAnswer {
    /// Status `ok` with the given items; the cookie is kept unless changed.
    pub fn ok(items: Vec<PullItem>, code: impl Into<String>) -> Self {
        Self::with_status(PullStatus::Ok, items, code)
    }
    /// Status `empty`: nothing new to deliver.
    pub fn empty(code: impl Into<String>) -> Self {
        Self::with_status(PullStatus::Empty, Vec::new(), code)
    }
    /// Status `unavailable`: the producer could not answer; the cookie must be kept.
    pub fn unavailable(code: impl Into<String>) -> Self {
        Self::with_status(PullStatus::Unavailable, Vec::new(), code)
    }
    /// Replaces the cookie update (`Keep`, `Replace` or `Clear`).
    pub fn with_cookie(mut self, cookie: PullCookieUpdate) -> Self {
        self.cookie = cookie;
        self
    }
    /// Adds or replaces one diagnostic counter.
    pub fn with_counter(mut self, name: impl Into<String>, value: u64) -> Self {
        self.counters.insert(name.into(), value);
        self
    }
    /// Shared constructor with no counters and a kept cookie.
    fn with_status(status: PullStatus, items: Vec<PullItem>, code: impl Into<String>) -> Self {
        Self {
            status,
            items,
            cookie: PullCookieUpdate::Keep,
            code: code.into(),
            counters: BTreeMap::new(),
        }
    }
}

/// Payload-free [`serve_once`] failure. Nothing was written to the output unless
/// the variant is [`PullServeError::Write`], which may follow a partial write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PullServeError {
    /// Reading the request failed with this I/O kind; the handler did not run.
    Read(io::ErrorKind),
    /// The request was oversized or invalid; the handler did not run.
    InvalidRequest(ProtocolError),
    /// The handler's answer failed reply validation for this request.
    InvalidReply(ProtocolError),
    /// Writing or flushing the reply failed with this I/O kind.
    Write(io::ErrorKind),
}
impl fmt::Display for PullServeError {
    /// Uses the same payload-free description as Debug.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for PullServeError {}

/// Serves exactly one pull event over caller-supplied std I/O.
///
/// Reads `input` until EOF, accepting one request frame of at most
/// [`MAX_PULL_REQUEST_BYTES`] plus one optional final LF; reading stops early only
/// once the input is already too large. The writer (bridge-hook) must therefore
/// close the child's stdin after writing the request line, otherwise this call
/// blocks. The request is decoded and validated, `handler` runs once, and the
/// reply is validated against the request (correlation, status combination,
/// `max_bytes`), written to `output` as one LF-terminated line and flushed.
/// `diag.ms` is the elapsed time since the call started. Returns the written status.
/// On any request or reply error nothing is written and the handler's effects are
/// the caller's; the caller chooses the process exit status. This reusable form
/// never enforces `deadline_ms` and never terminates the process; see
/// [`serve_stdio`] for the dedicated producer process.
pub fn serve_once<R, W, F>(input: R, output: W, handler: F) -> Result<PullStatus, PullServeError>
where
    R: Read,
    W: Write,
    F: FnOnce(&PullRequestV1) -> PullAnswer,
{
    serve(input, output, handler, Instant::now(), None)
}

/// Exit status of a dedicated [`serve_stdio`] process whose deadline passed.
pub const PULL_DEADLINE_EXIT_CODE: i32 = 124;

/// Serves one pull event on the process's locked stdin and stdout and enforces the
/// request deadline by terminating the process.
///
/// Only for a dedicated single-purpose producer process (for example a CLI that a
/// hook starts per event), called once. Same exchange as [`serve_once`], plus a
/// watchdog thread that holds a wall-clock deadline measured from this call:
/// [`MAX_PULL_DEADLINE_MS`] while the request is read (stdin must reach EOF),
/// then the request's `deadline_ms`. When the deadline passes before the reply
/// write has started, the process exits immediately with status
/// [`PULL_DEADLINE_EXIT_CODE`] and writes nothing, even while the handler is
/// still running; a handler result that arrives later is never written. If the
/// deadline passes during an already started write, the process exits the same
/// way and stdout may hold a truncated line without its final LF, which is not a
/// valid reply. The bound holds without any parent: a hook parent that died
/// leaves no late producer behind (Linux and macOS, std threads only). The
/// `std::process::exit` path runs no destructors of other threads.
///
/// Otherwise this returns like [`serve_once`], after the watchdog thread has
/// stopped and been joined, also when the handler panics. A failure to start
/// the watchdog returns [`PullServeError::Read`] before reading, writing or
/// running the handler.
pub fn serve_stdio<F>(handler: F) -> Result<PullStatus, PullServeError>
where
    F: FnOnce(&PullRequestV1) -> PullAnswer,
{
    let started = Instant::now();
    let watch = Watch::start(started + Duration::from_millis(u64::from(MAX_PULL_DEADLINE_MS)))
        .map_err(|error| PullServeError::Read(error.kind()))?;
    serve(
        io::stdin().lock(),
        io::stdout().lock(),
        handler,
        started,
        Some(&watch),
    )
}

/// Shared exchange; `watch` adds the dedicated-process deadline hooks.
fn serve<R, W, F>(
    input: R,
    mut output: W,
    handler: F,
    started: Instant,
    watch: Option<&Watch>,
) -> Result<PullStatus, PullServeError>
where
    R: Read,
    W: Write,
    F: FnOnce(&PullRequestV1) -> PullAnswer,
{
    let mut frame = Vec::new();
    input
        .take(MAX_PULL_REQUEST_BYTES as u64 + 2)
        .read_to_end(&mut frame)
        .map_err(|error| PullServeError::Read(error.kind()))?;
    if frame.last() == Some(&b'\n') {
        frame.pop();
    }
    let request = decode_pull_request(&frame).map_err(PullServeError::InvalidRequest)?;
    if let Some(watch) = watch {
        watch.tighten(started + Duration::from_millis(u64::from(request.deadline_ms)));
    }
    let answer = handler(&request);
    let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let diag = PullDiag {
        code: answer.code,
        ms,
        counters: answer.counters,
    };
    let reply =
        PullReplyV1::for_request(&request, answer.status, answer.items, answer.cookie, diag);
    reply
        .validate_for(&request)
        .map_err(PullServeError::InvalidReply)?;
    let mut bytes = encode_pull_reply(&reply).map_err(PullServeError::InvalidReply)?;
    bytes.push(b'\n');
    if let Some(watch) = watch {
        watch.admit_write();
    }
    output
        .write_all(&bytes)
        .and_then(|()| output.flush())
        .map_err(|error| PullServeError::Write(error.kind()))?;
    Ok(reply.status)
}

/// Deadline shared by the serving thread and its watchdog. `Some` holds the
/// running deadline; `None` means serving finished and the watchdog must stop.
struct Deadline {
    /// Current deadline; every exit decision is made while holding this lock, so
    /// the serving thread and the watchdog never both terminate the process.
    state: Mutex<Option<Instant>>,
    /// Wakes the watchdog when the deadline tightens or serving finishes.
    changed: Condvar,
}
impl Deadline {
    /// Locks the state; the lock is never held across a panic, so poisoning is
    /// only a formality and the inner value stays consistent.
    fn lock(&self) -> MutexGuard<'_, Option<Instant>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Watchdog loop: sleeps until the deadline and terminates the process with
    /// [`PULL_DEADLINE_EXIT_CODE`] if serving has not finished; returns once the
    /// state becomes `None`.
    fn watch(&self) {
        let mut state = self.lock();
        while let Some(deadline) = *state {
            let now = Instant::now();
            if now >= deadline {
                std::process::exit(PULL_DEADLINE_EXIT_CODE);
            }
            state = self
                .changed
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

/// Owned watchdog thread of one [`serve_stdio`] call; dropping it stops and joins
/// the thread on every return or unwind path.
struct Watch {
    /// State shared with the watchdog thread.
    deadline: Arc<Deadline>,
    /// Watchdog thread, joined on drop.
    thread: Option<JoinHandle<()>>,
}
impl Watch {
    /// Starts the watchdog with an initial deadline; fails only if the thread
    /// cannot be spawned, in which case nothing else was started.
    fn start(deadline: Instant) -> io::Result<Self> {
        let shared = Arc::new(Deadline {
            state: Mutex::new(Some(deadline)),
            changed: Condvar::new(),
        });
        let watched = Arc::clone(&shared);
        let thread = thread::Builder::new()
            .name("pull-deadline".into())
            .spawn(move || watched.watch())?;
        Ok(Self {
            deadline: shared,
            thread: Some(thread),
        })
    }
    /// Moves the deadline earlier, never later, and wakes the watchdog.
    fn tighten(&self, deadline: Instant) {
        let mut state = self.deadline.lock();
        if let Some(current) = *state {
            *state = Some(current.min(deadline));
        }
        self.deadline.changed.notify_all();
    }
    /// Admits the reply write only before the deadline; otherwise terminates the
    /// process with [`PULL_DEADLINE_EXIT_CODE`] without writing, so a late handler
    /// result is never emitted.
    fn admit_write(&self) {
        let state = self.deadline.lock();
        if state.is_some_and(|deadline| Instant::now() >= deadline) {
            std::process::exit(PULL_DEADLINE_EXIT_CODE);
        }
    }
}
impl Drop for Watch {
    /// Marks serving finished, wakes the watchdog and joins it. The watchdog never
    /// blocks on anything but this state, so the join cannot deadlock.
    fn drop(&mut self) {
        *self.deadline.lock() = None;
        self.deadline.changed.notify_all();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
