//! Fenced dispatch attempts over an ordered, frozen manifest.
//!
//! One attempt owns an ordered list of pending events of one recipient. It
//! freezes — before anything can leave the process — the exact recipient,
//! the actual actor, the endpoint epoch, the granted capabilities, the
//! effective path, the rendered manifest bytes with their hash, and the
//! hand-off deadline. The attempt is first `reserved` under a lease, then
//! persisted as `invoking` *before* any possible hand-off (a socket write
//! or a hook payload reply), and only afterwards offered to a carrier or
//! returned to a hook. Outcomes are distinct evidence tiers — never one
//! boolean "delivered".
//!
//! Uncertainty is owned, never retried blindly: an expired `invoking`
//! deadline or a carrier reporting uncertainty becomes `outcome_unknown`
//! plus a retained incident, and the event is never dispatched again until
//! an audited operator authorization records the possible duplicate risk. A
//! reservation that could not invoke is reclaimed without review, and a
//! positively known-unsent attempt is closed before the bounded automatic
//! retry. Nothing here invokes a real native host: the [`DispatchCarrier`]
//! trait is the contract-faithful substitute for the `bridge-native-host`
//! interface.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Mutex, MutexGuard};

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

use crate::framing::{
    MAX_FRAMED_BYTES, MAX_RECIPIENT_NOTE_BYTES, RecipientNote, compact_member_bytes,
    frame_with_senders, framed_batch_bytes, hook_context_bytes,
};
use crate::recovery::{bound_text, open_incident_in, record_evidence_row, resolve_hold_incidents};
use crate::storage::{
    NEWER_SNAPSHOT, Storage, bump_counter, corrupt, delivery, from_sql, source_tag,
    supersede_stale_snapshots, to_sql,
};
use crate::types::{CoreError, Envelope, Mode, NativeAddress, sha256_hex};

/// Shared priority buckets. Parameters match ELIGIBLE, with ?2 the clock in ms.
macro_rules! priority_order {
    () => {
        "CASE WHEN e.urgent = 0 AND e.accepted_at_ms <= ?2 - 30000 THEN 0
              WHEN e.urgent = 1 THEN 1 ELSE 2 END"
    };
}

/// Head selection leaves the existing keep-all boost for fresh normal work.
const DISPATCH_ORDER: &str = concat!(
    priority_order!(),
    ", e.accepted_at_ms - CASE WHEN e.urgent = 0 AND e.accepted_at_ms > ?2 - 30000
                             AND e.policy_class = 'keep_all' THEN 30000 ELSE 0 END,
     CASE WHEN e.urgent = 0 AND e.accepted_at_ms > ?2 - 30000
                    AND e.policy_class = 'keep_all' THEN 0 ELSE 1 END, e.acceptance_seq"
);

/// A compatible frame follows priority buckets, then durable acceptance order.
const FRAME_ORDER: &str = concat!(priority_order!(), ", e.acceptance_seq");

/// Largest number of events in an explicit BATCH manifest.
const MAX_MANIFEST_MEMBERS: usize = 32;

/// Upper bound for serialized member references alongside the rendered manifest.
/// This leaves room for the escaped manifest, fences and the coordinator RPC in 1 MiB.
const MEMBER_REFERENCE_BYTES: usize = 512 * 1024;

/// Allows for the hook JSON fields outside the twice-escaped manifest.
const HOOK_CONTEXT_WIRE_BYTES: usize = 500 * 1024;

/// Largest share of the bounded hook reply a system drain may leave to
/// context assembled outside custody. At this bound no frame fits; above it
/// the reservation is invalid.
pub const MAX_HOOK_RESERVED_WIRE_BYTES: usize = HOOK_CONTEXT_WIRE_BYTES;

/// Allows for coordinator envelopes, correlation tickets and transport framing.
const HOOK_RECORD_WIRE_BYTES: usize = 900 * 1024;

/// Automatic attempts allowed for one ordinary event before refusal, and
/// proven no-message outcomes allowed per managed event and endpoint epoch.
const MAX_AUTOMATIC_ATTEMPTS: u32 = 5;

/// Maximum released pre-invocation reservations per managed event and epoch.
const MAX_RELEASED_RESERVATIONS: u32 = 20;

/// Internal route discriminator set by the protected Codex worker. It carries
/// no identity or authorization authority.
const LIVE_RESUME_ROUTE: &str = "codex-live-resume:";

/// Protected Codex MESSAGE route whose exact native owner decides wake-only
/// eligibility at handoff. This tag does not attest an idle lifecycle.
pub const CODEX_OWNER_RECHECK_ROUTE: &str = "codex-owner-recheck:";

/// Tag core puts on the frozen proof of an urgent message reserved for a
/// running recipient ([`Attestation::with_active_input`]). It carries no
/// identity or authorization authority.
pub const ACTIVE_INPUT_ROUTE: &str = "owner-active-input:";

/// Matches an event (alias `e`) still owned by the current Codex owner recheck.
pub(crate) const OWNER_RECHECK_IN_FLIGHT: &str =
    "e.delivery IN ('reserved','invoking') AND EXISTS (
    SELECT 1 FROM attempts a JOIN bindings b ON b.recipient = a.recipient
    WHERE a.attempt_seq = e.attempt_seq AND a.recipient = e.recipient
      AND a.endpoint_epoch = b.endpoint_epoch AND a.state = e.delivery
      AND a.effective_mode = 'message' AND a.proof_ref GLOB :owner_route)";

/// Minimum delay between conditional handoffs in a source store, in milliseconds.
const OWNER_RECHECK_MS: u64 = 60_000;

/// Hold while the last verified bridge lifecycle is still active.
pub const OWNER_NOT_IDLE: &str = "native owner recipient is not positively idle";

/// Hold after the exact native owner reports that the session is closing or finished.
pub const OWNER_FINISHED: &str = "native owner session is closing or finished";

/// Hold after the exact native owner reports a pending interaction.
pub const OWNER_AWAITING_INPUT: &str = "native owner is awaiting input";

/// Durable attempt-note marker for a correlated resume without a message write.
const RESUME_ACCEPTED_TIER: &str = "resume_accepted_no_message";

/// Delay before the first automatic retry of a known-unsent attempt;
/// doubled for every further attempt up to [`RETRY_CAP_MS`].
const RETRY_BASE_MS: u64 = 1_000;

/// Longest automatic retry delay.
const RETRY_CAP_MS: u64 = 300_000;

/// Longest accepted recheck horizon for a held or unreceipted hand-off.
const MAX_RECHECK_MS: u64 = 24 * 3_600_000;

/// Longest accepted lease or hand-off window.
const MAX_WINDOW_MS: u64 = 24 * 3_600_000;

/// Effective delivery path chosen for one attempt.
///
/// `Auto` is resolved into one of these before any hand-off; the requested
/// mode stays immutable on the event and both are recorded on the attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectiveMode {
    /// Native hook at a natural context point; never wakes the recipient.
    Inject,
    /// Native queue/message carrier.
    Message,
}

impl EffectiveMode {
    /// Storage/wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            EffectiveMode::Inject => "inject",
            EffectiveMode::Message => "message",
        }
    }

    /// Parses the storage text form strictly (no default).
    pub(crate) fn parse(value: &str) -> Result<Self, CoreError> {
        match value {
            "inject" => Ok(EffectiveMode::Inject),
            "message" => Ok(EffectiveMode::Message),
            other => Err(corrupt(format!("unknown effective mode {other:?}"))),
        }
    }
}

/// Durable state of one dispatch attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptState {
    /// Reserved under a lease; not yet handed to any carrier.
    Reserved,
    /// Persisted before a possible hand-off; side effects may exist.
    Invoking,
    /// Native queue/inbox accepted the hand-off.
    NativeAccepted,
    /// Native side holds the event non-terminally; recheck by deadline.
    NativeHeld,
    /// The write completed without a receipt (ordinary for an idle
    /// recipient); positive closure is awaited before alerting.
    WrittenNoReceipt,
    /// Hook payload handed out; model context not yet proven.
    HookSubmitted,
    /// The message was not handed off; the note records any separate native
    /// activity, such as a positively accepted resume.
    KnownUnsent,
    /// Possible hand-off with unknown effect; never automatically retried.
    OutcomeUnknown,
    /// Carrier refused permanently before acceptance.
    PermanentRefusal,
    /// Reclaimed reservation that never invoked.
    Closed,
}

impl AttemptState {
    /// Storage text form.
    pub const fn as_str(self) -> &'static str {
        match self {
            AttemptState::Reserved => "reserved",
            AttemptState::Invoking => "invoking",
            AttemptState::NativeAccepted => "native_accepted",
            AttemptState::NativeHeld => "native_held",
            AttemptState::WrittenNoReceipt => "written_no_receipt",
            AttemptState::HookSubmitted => "hook_submitted",
            AttemptState::KnownUnsent => "known_unsent",
            AttemptState::OutcomeUnknown => "outcome_unknown",
            AttemptState::PermanentRefusal => "permanent_refusal",
            AttemptState::Closed => "closed",
        }
    }

    /// Parses the storage text form strictly; unknown texts are integrity
    /// errors, never defaults.
    pub(crate) fn parse(value: &str) -> Result<Self, CoreError> {
        match value {
            "reserved" => Ok(AttemptState::Reserved),
            "invoking" => Ok(AttemptState::Invoking),
            "native_accepted" => Ok(AttemptState::NativeAccepted),
            "native_held" => Ok(AttemptState::NativeHeld),
            "written_no_receipt" => Ok(AttemptState::WrittenNoReceipt),
            "hook_submitted" => Ok(AttemptState::HookSubmitted),
            "known_unsent" => Ok(AttemptState::KnownUnsent),
            "outcome_unknown" => Ok(AttemptState::OutcomeUnknown),
            "permanent_refusal" => Ok(AttemptState::PermanentRefusal),
            "closed" => Ok(AttemptState::Closed),
            other => Err(corrupt(format!("unknown attempt state {other:?}"))),
        }
    }

    /// Whether a hand-off may exist while the attempt is in this state.
    pub const fn possibly_handed_off(self) -> bool {
        !matches!(
            self,
            AttemptState::Reserved
                | AttemptState::KnownUnsent
                | AttemptState::PermanentRefusal
                | AttemptState::Closed
        )
    }
}

/// The recipient lifecycle observation used to resolve `auto` and to gate
/// every invocation.
///
/// Only [`Lifecycle::Active`] and [`Lifecycle::Inactive`] are positive
/// observations. Disconnected, not-loaded and unobservable recipients are
/// [`Lifecycle::Unknown`]; a pending approval or input prompt is
/// [`Lifecycle::AwaitingInput`]. Neither of the last two is ever inactive,
/// and neither may trigger a wake, a message or a permission answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lifecycle {
    /// Recipient is working; auto selects inject.
    Active,
    /// Recipient is idle; auto selects message.
    Inactive,
    /// Recipient waits for an approval or input; hold, never answer or wake.
    AwaitingInput,
    /// Disconnected, not loaded or unobservable: hold, never wake.
    Unknown,
}

/// Native paths the adapter has loaded and may use for this recipient.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    /// A qualified root hook can drain inject events.
    pub inject: bool,
    /// A qualified native queue operation can accept messages.
    pub message: bool,
}

impl Capabilities {
    /// Frozen text form recorded on the attempt (for example
    /// `inject,message`; `none` when neither is granted).
    pub fn as_text(&self) -> String {
        match (self.inject, self.message) {
            (true, true) => "inject,message".to_string(),
            (true, false) => "inject".to_string(),
            (false, true) => "message".to_string(),
            (false, false) => "none".to_string(),
        }
    }

    /// Whether the given path is granted.
    pub const fn allows(&self, mode: EffectiveMode) -> bool {
        match mode {
            EffectiveMode::Inject => self.inject,
            EffectiveMode::Message => self.message,
        }
    }
}

/// An adapter's attestation of one recipient endpoint at one instant.
///
/// Only the protected native adapter binding may create one, through
/// [`Attestation::verified`], after it validated the exact acting actor, the
/// logical address, the endpoint epoch and the current lifecycle. The type
/// has no public fields and no `Deserialize`, so neither a request body nor
/// a configuration file can mint it; a label, a PID or an environment value
/// is never native proof. Core then fails closed on anything inconsistent —
/// an actor that is not the addressed actor, a mismatched address, a stale
/// epoch or a missing capability. Core cannot itself prove that the adapter's
/// evidence is genuine: that proof lives in the adapter, and its reference is
/// frozen on every attempt for audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attestation {
    /// Exact logical address of the attested session.
    pub(crate) address: NativeAddress,
    /// Native identifier of the actor that is actually acting.
    pub(crate) actor_id: String,
    /// Monotonically fenced endpoint epoch of the live binding.
    pub(crate) endpoint_epoch: u64,
    /// Current lifecycle observation of the addressed session.
    pub(crate) lifecycle: Lifecycle,
    /// Loaded, qualified capabilities for this binding.
    pub(crate) capabilities: Capabilities,
    /// Reference to the protected binding record that validated the above.
    pub(crate) proof_ref: String,
    /// The selected carrier can render multiple keep-all members in one handoff.
    multi_event_frames: bool,
    /// The proven native owner also accepts input for a running session.
    active_input: bool,
    /// The only producers this route accepts; `None` accepts every one.
    producers: Option<AcceptedProducers>,
}

/// Most producers one route can name.
pub const MAX_ACCEPTED_PRODUCERS: usize = 8;

/// The only producers a restricted recipient accepts, all of one account.
///
/// Publisher names are unique only within the store of one account. An adapter
/// that serves a store must narrow the list with [`Self::within`] before core
/// sees it, because core compares names alone.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedProducers {
    /// UID of the account whose store holds these publishers.
    pub account: u32,
    /// Publisher names; an empty list accepts nothing.
    pub names: Vec<crate::PublisherId>,
}

impl AcceptedProducers {
    /// The list as the store of `account` must apply it: unchanged for the named
    /// account, empty for every other one.
    pub fn within(&self, account: u32) -> Self {
        let mut own = self.clone();
        if own.account != account {
            own.names.clear();
        }
        own
    }

    /// Whether `publisher` is one of the names.
    pub(crate) fn accepts(&self, publisher: &str) -> bool {
        self.names.iter().any(|name| name.as_str() == publisher)
    }

    /// The SQL condition on an event row `e` that selects only these publishers.
    fn condition(&self) -> String {
        let names: Vec<String> = self
            .names
            .iter()
            .map(|name| format!("'{}'", name.as_str().replace('\'', "''")))
            .collect();
        format!(" AND e.publisher_id IN ({})", names.join(","))
    }
}

impl Attestation {
    /// Builds the attestation of one verified endpoint observation.
    ///
    /// To be called only by the protected adapter binding, after it
    /// validated every argument against native evidence. `actor_id` is the
    /// exact native identifier of the acting actor (a Codex thread id, a
    /// Claude session id for the root actor, a Claude agent id for a child);
    /// it must equal the address's own native session id for the attempt to
    /// be allowed, so a child actor sharing a root session can never drain
    /// root-context data, while a child with its own attested address
    /// receives its own. `endpoint_epoch` is at least 1. `proof_ref` names
    /// the protected binding record (non-empty, at most 256 bytes, no
    /// control characters) and is frozen on the attempt.
    pub fn verified(
        address: NativeAddress,
        actor_id: impl Into<String>,
        endpoint_epoch: u64,
        lifecycle: Lifecycle,
        capabilities: Capabilities,
        proof_ref: impl Into<String>,
    ) -> Result<Self, CoreError> {
        address.validate()?;
        let actor_id = actor_id.into();
        let proof_ref = proof_ref.into();
        for (field, value) in [("actor_id", &actor_id), ("proof_ref", &proof_ref)] {
            if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
                return Err(CoreError::InvalidEnvelope(format!(
                    "{field} must be 1 to 256 bytes without control characters"
                )));
            }
        }
        if endpoint_epoch == 0 || endpoint_epoch > crate::types::MAX_SQLITE_INT {
            return Err(CoreError::InvalidEnvelope(
                "endpoint_epoch must be between 1 and the supported bound".into(),
            ));
        }
        Ok(Attestation {
            address,
            actor_id,
            endpoint_epoch,
            lifecycle,
            capabilities,
            proof_ref,
            multi_event_frames: false,
            active_input: false,
            producers: None,
        })
    }

    /// Sets the selected carrier's keep-all framing capability.
    ///
    /// Only a protected adapter can opt in, after selecting a compatible route.
    pub fn with_multi_event_frames(mut self, enabled: bool) -> Self {
        self.multi_event_frames = enabled;
        self
    }

    /// Lets an active recipient take urgent messages on the message path.
    ///
    /// Only a protected adapter can opt in, after proving a live native owner
    /// that accepts input for a running session. Other message work keeps
    /// waiting for an idle recipient. Without an active lifecycle this changes
    /// nothing.
    pub fn with_active_input(mut self, enabled: bool) -> Self {
        self.active_input = enabled;
        self
    }

    /// Limits the route to the named producers; `None` removes the limit.
    ///
    /// Core refuses new events of any other publisher once the binding is
    /// observed and never selects or invokes one under this attestation.
    pub fn with_producers(mut self, producers: Option<AcceptedProducers>) -> Self {
        self.producers = producers;
        self
    }

    /// The only producers this route accepts, or `None` without a limit.
    pub fn producers(&self) -> Option<&AcceptedProducers> {
        self.producers.as_ref()
    }

    /// Whether the adapter opted this route into active input.
    pub fn active_input(&self) -> bool {
        self.active_input
    }

    /// Whether this is a running recipient whose owner accepts input now.
    pub(crate) fn takes_active_input(&self) -> bool {
        self.active_input && self.lifecycle == Lifecycle::Active
    }

    /// The urgent-only view of a running recipient, under its own route tag.
    ///
    /// It replaces a Codex recheck tag, so the recheck timer and its wake-only
    /// rule never apply to this route.
    fn active_input_route(&self) -> Self {
        let mut route = self.clone();
        route.proof_ref = format!("{ACTIVE_INPUT_ROUTE}{}", binding_proof(&self.proof_ref));
        route
    }

    /// Whether the protected adapter opted this route into keep-all framing.
    pub fn multi_event_frames(&self) -> bool {
        self.multi_event_frames
    }

    /// The attested logical address.
    pub fn address(&self) -> &NativeAddress {
        &self.address
    }

    /// The native identifier of the acting actor.
    pub fn actor_id(&self) -> &str {
        &self.actor_id
    }

    /// The attested endpoint epoch.
    pub fn endpoint_epoch(&self) -> u64 {
        self.endpoint_epoch
    }

    /// The attested lifecycle observation.
    pub fn lifecycle(&self) -> Lifecycle {
        self.lifecycle
    }

    /// The loaded native capabilities attested for this endpoint.
    pub fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    /// The protected binding reference supporting this attestation.
    pub fn proof_ref(&self) -> &str {
        &self.proof_ref
    }
}

/// Strips the owner route tag, leaving the adapter's own binding reference.
fn binding_proof(proof_ref: &str) -> &str {
    [ACTIVE_INPUT_ROUTE, CODEX_OWNER_RECHECK_ROUTE]
        .into_iter()
        .find_map(|route| proof_ref.strip_prefix(route))
        .unwrap_or(proof_ref)
}

/// The capability that owns one attempt's transitions.
///
/// Handed only to the code that reserved the attempt; every transition
/// verifies every field against the stored row, so a stale or forged fence
/// refuses without a new invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptFence {
    /// Monotonic attempt number within the store.
    pub attempt_seq: u64,
    /// Canonical address text of the recipient the attempt is bound to.
    pub recipient: String,
    /// Endpoint epoch the attempt was reserved under.
    pub endpoint_epoch: u64,
    /// Hash of the frozen manifest bytes.
    pub manifest_hash: String,
}

/// One event frozen into an attempt's manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberRef {
    /// Publisher of the member event.
    pub publisher: String,
    /// Event id of the member event.
    pub event_id: String,
    /// Frozen envelope hash of the member event at reservation time.
    pub envelope_hash: String,
}

/// One durable attempt as read back from storage.
///
/// Core freezes the source content, recipient and route. The delivering daemon
/// may attach an in-memory presentation note at hand-off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptRecord {
    /// The fence owning this attempt.
    pub fence: AttemptFence,
    /// Current durable state.
    pub state: AttemptState,
    /// Requested mode of the head event (`auto` stays `auto`).
    pub requested_mode: Mode,
    /// Effective path chosen for this attempt.
    pub effective_mode: EffectiveMode,
    /// Frozen native identifier of the actor that acted.
    pub actor: String,
    /// Frozen reference to the protected binding proof of the attestation.
    pub proof_ref: String,
    /// Frozen text of the granted capabilities.
    pub granted: String,
    /// Ordered member events frozen into the manifest.
    pub members: Vec<MemberRef>,
    /// The frozen source-wrapped content covered by the attempt fence.
    pub manifest: String,
    /// Presentation line attached by the delivering daemon, outside the durable fence.
    #[serde(skip)]
    pub recipient_note: Option<RecipientNote>,
    /// Producer scope that can retire the first member, if it was published in
    /// one. Kept in memory for the owner route and never serialized.
    #[serde(skip)]
    pub delivery_scope: Option<String>,
    /// Absolute deadline after which a silent `invoking` attempt becomes
    /// an unknown outcome (Unix epoch milliseconds).
    pub deadline_ms: u64,
    /// Reservation lease deadline while `reserved`.
    pub lease_expires_ms: Option<u64>,
    /// Recheck deadline while held or written without receipt.
    pub recheck_ms: Option<u64>,
    /// Whether an earlier possible hand-off of a member was manually
    /// authorized to be repeated (possible duplicate).
    pub duplicate_risk: bool,
    /// Creation time in Unix epoch milliseconds.
    pub created_ms: u64,
    /// Age of the first frozen member at reservation, for diagnostic timings only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept_to_dispatch_ms: Option<u64>,
    /// Last update time in Unix epoch milliseconds.
    pub updated_ms: u64,
    /// Free-form evidence/audit note (never a secret).
    pub note: Option<String>,
}

impl AttemptRecord {
    /// Whether this urgent message was reserved for a running recipient.
    pub fn active_input(&self) -> bool {
        self.proof_ref.starts_with(ACTIVE_INPUT_ROUTE)
    }

    /// Whether `proof_ref` names the binding this attempt was reserved under,
    /// ignoring the owner route tag of an active-input reservation.
    pub fn same_binding(&self, proof_ref: &str) -> bool {
        self.proof_ref == proof_ref
            || (self.active_input() && binding_proof(&self.proof_ref) == binding_proof(proof_ref))
    }

    /// Returns recipient text, omitting the note if the frame has no room for it.
    pub fn recipient_text(&self) -> std::borrow::Cow<'_, str> {
        self.recipient_note
            .as_ref()
            .map_or(std::borrow::Cow::Borrowed(&self.manifest), |note| {
                note.append_to(&self.manifest)
            })
    }
}

/// A carrier outcome with its evidence tier.
///
/// Mirrors the `bridge-native-host` outcome taxonomy: acceptance is
/// positive evidence only, holds are non-terminal with a recheck deadline,
/// refusal is permanent before acceptance, known-unsent needs positive proof
/// that nothing was written, and unknown means a possible hand-off whose
/// effect cannot be established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Native queue/inbox accepted; `evidence` names the positive fact.
    NativeAccepted {
        /// Positive evidence description (tier, not prose proof).
        evidence: String,
    },
    /// The exact hand-off was observed as conversation input.
    ContextObserved {
        /// Positive transcript evidence description.
        evidence: String,
    },
    /// Held non-terminally; recheck no later than `recheck_ms`.
    NativeHeld {
        /// Recheck deadline in Unix epoch milliseconds.
        recheck_ms: u64,
    },
    /// The write completed but no receipt exists yet; positive closure is
    /// attempted before `receipt_deadline_ms`, then it becomes an incident.
    WrittenNoReceipt {
        /// What was written and how it can be confirmed.
        evidence: String,
        /// Deadline in Unix epoch milliseconds for positive closure.
        receipt_deadline_ms: u64,
    },
    /// Hook payload handed out after a full flush; submission evidence.
    HookSubmitted {
        /// Submission evidence description.
        evidence: String,
    },
    /// Positively known never-sent (the carrier proved no write happened).
    KnownUnsent {
        /// How non-sending was established; must be non-empty.
        evidence: String,
    },
    /// The verified recipient is temporarily busy or its endpoint changed,
    /// with positive proof that no native effect occurred. The event remains
    /// queued for a fresh attestation; this wait does not consume the ordinary
    /// transport-failure budget. Never use for a missing or malformed receipt.
    DeferredKnownUnsent {
        /// Positive correlated refusal or local pre-write fence evidence.
        evidence: String,
    },
    /// A correlated native resume was accepted, while no message byte was
    /// written. This may have started native work; it is not zero-effect proof.
    ResumeAcceptedNoMessage {
        /// Positive correlated resume evidence; must be non-empty.
        evidence: String,
    },
    /// Possible hand-off, unknown effect; retained for reconciliation.
    OutcomeUnknown {
        /// Why the outcome could not be established.
        reason: String,
    },
    /// Permanent refusal before acceptance.
    PermanentRefusal {
        /// Refusal reason.
        reason: String,
    },
}

/// Selects timing windows of one dispatch drive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DispatchTiming {
    /// How long a reservation may wait to be invoked before it is reclaimed.
    pub lease_ms: u64,
    /// How long after invocation a silent attempt waits before it becomes an
    /// unknown outcome (the hook or carrier hand-off deadline).
    pub handoff_ms: u64,
}

impl Default for DispatchTiming {
    /// Thirty seconds to invoke, sixty seconds to hand off.
    fn default() -> Self {
        DispatchTiming {
            lease_ms: 30_000,
            handoff_ms: 60_000,
        }
    }
}

impl DispatchTiming {
    /// Refuses zero or day-exceeding windows.
    fn validate(&self) -> Result<(), CoreError> {
        for (name, value) in [("lease_ms", self.lease_ms), ("handoff_ms", self.handoff_ms)] {
            if value == 0 || value > MAX_WINDOW_MS {
                return Err(CoreError::InvalidEnvelope(format!(
                    "dispatch timing {name} must be between 1 and {MAX_WINDOW_MS}"
                )));
            }
        }
        Ok(())
    }
}

/// What a reservation attempt found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selection {
    /// An attempt was reserved (or, for a hook drain, already invoking).
    Attempt(Box<AttemptRecord>),
    /// No eligible pending work for this recipient and path.
    Idle,
    /// Eligible work exists but is held, visibly, for this reason; nothing
    /// was reserved and nothing may be woken.
    Held(String),
}

/// Result of a system source's serialized decision for one hook request.
pub enum InjectDrain {
    /// Durably invoking frames, or an empty list when no frame was selected.
    Frames(Vec<AttemptRecord>),
    /// The addressed actor's binding is older than its persisted epoch. No attempt was reserved.
    Superseded,
}

/// What a fenced invocation request resulted in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invoked {
    /// `invoking` is durably persisted; the carrier may now hand off.
    Invoking(Box<AttemptRecord>),
    /// Conditions changed between reservation and invocation; the
    /// reservation was released untouched and nothing was invoked.
    Released(String),
}

/// Contract-faithful substitute for the `bridge-native-host` interface.
///
/// The real adapter module provides attested addresses, loaded capabilities,
/// endpoint epochs, qualified message operations and immutable evidence;
/// this trait carries exactly the observations and outcomes core dispatch
/// needs, so tests drive synthetic carriers and real adapters implement the
/// same contract. Inject delivery does not use a carrier: a qualified hook
/// calls [`Storage::drain_inject`] itself. Implementations must never touch
/// a working session on behalf of a test.
pub trait DispatchCarrier {
    /// Attests the recipient endpoint right now.
    ///
    /// Called before a reservation and once more immediately before
    /// invocation (a cheap recheck). An error means the endpoint cannot be
    /// attested; core treats it as a hold, never as inactive.
    fn attest(&mut self, recipient: &NativeAddress) -> Result<Attestation, String>;

    /// Performs the one hand-off of the frozen attempt.
    ///
    /// Called at most once per attempt, after `invoking` is durable. The
    /// carrier must send [`AttemptRecord::recipient_text`] to the
    /// attested endpoint; any return (including a panic, which the driver
    /// converts to an unknown outcome) is reconciled as evidence and never
    /// silently retried.
    fn send(&mut self, attempt: &AttemptRecord) -> Outcome;
}

/// Result of one [`dispatch_message`] drive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchReport {
    /// Nothing eligible for the message path.
    Idle,
    /// Eligible work is held for the given visible reason.
    Held(String),
    /// A hand-off was attempted and recorded.
    Sent {
        /// The attempt's durable state after the outcome was recorded.
        state: AttemptState,
        /// Number of events frozen into the manifest.
        events: usize,
    },
}

/// One selected pending event, for diagnostics and operator listings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingEvent {
    /// Publisher of the event.
    pub publisher: String,
    /// Event id.
    pub event_id: String,
    /// Policy class name (keep_all / latest / batch).
    pub policy_class: String,
}

/// Resolves the effective path for one event from its requested mode and
/// the recipient's observed lifecycle.
///
/// `inject` and `message` stay themselves; `auto` selects inject while
/// active and message while inactive. Disconnected, awaiting-input and
/// unobservable recipients never resolve: the caller must hold, never wake.
pub fn resolve_mode(requested: Mode, lifecycle: Lifecycle) -> Option<EffectiveMode> {
    match (requested, lifecycle) {
        (Mode::Inject, _) => Some(EffectiveMode::Inject),
        (Mode::Message, _) => Some(EffectiveMode::Message),
        (Mode::Auto, Lifecycle::Active) => Some(EffectiveMode::Inject),
        (Mode::Auto, Lifecycle::Inactive) => Some(EffectiveMode::Message),
        (Mode::Auto, Lifecycle::AwaitingInput | Lifecycle::Unknown) => None,
    }
}

/// Locks the shared store, recovering from a poisoned mutex.
///
/// Every mutation is one SQLite transaction, so a panic in another thread
/// can leave no half-applied state behind; continuing is safe.
pub fn lock_storage(storage: &Mutex<Storage>) -> MutexGuard<'_, Storage> {
    storage
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The SQL predicate for unhanded dispatch candidates, independent of retry delay.
///
/// Parameters: `?1` recipient text, `?2` current time. A candidate is pending
/// and unexpired. It is independent or released by a predecessor's custody
/// state, positive delivery evidence, audited disposition or operator waiver.
const DISPATCH_CANDIDATE: &str =
    "e.state = 'pending' AND e.delivery = 'unhanded' AND e.recipient = ?1
    AND (e.expires_at_ms IS NULL OR e.expires_at_ms > ?2)
    AND NOT EXISTS (SELECT 1 FROM managed_deliveries m
        WHERE m.publisher_id=e.publisher_id AND m.event_id=e.event_id
          AND (m.outcome!='active' OR
               (m.feedback_sender IS NULL AND (m.deadline_ms<=?2 OR m.sends_made>=5))))
    AND NOT EXISTS (SELECT 1 FROM incidents i
        WHERE i.publisher_id=e.publisher_id AND i.event_id=e.event_id
          AND i.kind='managed_retry_epoch_exhausted' AND i.state='open')
    AND (e.predecessor IS NULL OR e.predecessor_waived = 1 OR EXISTS (
        SELECT 1 FROM events p
        WHERE p.publisher_id = e.publisher_id AND p.event_id = e.predecessor
          AND (p.state IN ('superseded','expired','undeliverable_retired')
               OR p.delivery IN ('accepted', 'hook_submitted', 'disposed'))))
    AND NOT EXISTS (SELECT 1 FROM delivery_scopes s
        WHERE s.producer = e.publisher_id AND s.scope_key = e.delivery_scope_key
          AND s.closed_ms IS NOT NULL AND s.action = 'retire_unhanded')";

/// A dispatch candidate can be reserved after its retry delay elapses.
const RETRY_READY: &str = " AND e.not_before_ms <= ?2";

/// A resume-tagged route cannot spend another wake on an event that already
/// has a positively accepted resume. The tag is supplied by the protected
/// adapter and is never treated as identity or authority.
const RESUME_HISTORY_GATE: &str = " AND NOT EXISTS (
    SELECT 1 FROM attempt_members am JOIN attempts a ON a.attempt_seq=am.attempt_seq
    WHERE am.publisher_id=e.publisher_id AND am.event_id=e.event_id
      AND a.note LIKE 'resume_accepted_no_message:%')";

/// Urgent messages whose active-input backoff has elapsed.
///
/// An active-input attempt that ends unsent or is released is refunded, so the
/// event's own retry count and time cannot slow it down, and that time would also
/// delay the other routes. The delay is derived from those attempts under the
/// current endpoint epoch instead: it doubles from [`RETRY_BASE_MS`] up to
/// [`OWNER_RECHECK_MS`] and applies to this route only.
fn active_input_ready() -> String {
    format!(
        "e.mode = 'message' AND e.urgent = 1 AND ?2 >= COALESCE((
             SELECT MAX(a.updated_ms)
                    + MIN({OWNER_RECHECK_MS}, {RETRY_BASE_MS} << MIN(COUNT(*) - 1, 6))
             FROM attempt_members am
             JOIN attempts a ON a.attempt_seq = am.attempt_seq
             JOIN bindings b ON b.recipient = a.recipient AND b.endpoint_epoch = a.endpoint_epoch
             WHERE am.publisher_id = e.publisher_id AND am.event_id = e.event_id
               AND a.state IN ('known_unsent','closed')
               AND a.proof_ref GLOB '{ACTIVE_INPUT_ROUTE}*'), 0)"
    )
}

/// Selects normal modes and admits urgent work only on its qualified path.
///
/// The predicate may use `?2`, the current time. The Codex recheck of an owner
/// that accepts active input leaves urgent messages to that route, so a refused
/// one is not also sent as a recheck.
fn path_modes(mode: EffectiveMode, attestation: &Attestation, tool_boundary: bool) -> String {
    match mode {
        EffectiveMode::Inject if tool_boundary => "(e.urgent = 1 OR e.mode IN ('inject','auto'))",
        EffectiveMode::Inject => "e.mode IN ('inject','auto')",
        EffectiveMode::Message if attestation.lifecycle == Lifecycle::Inactive => {
            "e.mode IN ('message','auto')"
        }
        EffectiveMode::Message if attestation.proof_ref.starts_with(ACTIVE_INPUT_ROUTE) => {
            return active_input_ready();
        }
        EffectiveMode::Message if attestation.takes_active_input() => {
            "e.mode IN ('message','auto') AND e.urgent = 0"
        }
        EffectiveMode::Message if owner_recheck(attestation) => "e.mode IN ('message','auto')",
        EffectiveMode::Message if attestation.capabilities.inject => {
            "e.mode = 'message' AND e.urgent = 0"
        }
        EffectiveMode::Message => "e.mode = 'message'",
    }
    .into()
}

/// Recognizes a conditional handoff on a verified live Codex owner route.
fn owner_recheck(attestation: &Attestation) -> bool {
    attestation.address.harness == crate::Harness::CODEX
        && attestation.lifecycle == Lifecycle::Active
        && attestation.proof_ref.starts_with(CODEX_OWNER_RECHECK_ROUTE)
}

/// All requested modes a path could ever take, for hold visibility.
const fn widest_modes(mode: EffectiveMode) -> &'static str {
    match mode {
        EffectiveMode::Inject => "('inject','auto')",
        EffectiveMode::Message => "('message','auto')",
    }
}

/// Retry delay after the given number of failed automatic attempts.
fn retry_delay_ms(attempts_made: u32) -> u64 {
    RETRY_BASE_MS
        .saturating_mul(1u64 << attempts_made.saturating_sub(1).min(20))
        .min(RETRY_CAP_MS)
}

/// Reads the stored endpoint epoch fence for a recipient, if any.
fn stored_epoch(connection: &Connection, recipient: &str) -> Result<Option<u64>, CoreError> {
    let value: Option<i64> = connection
        .query_row(
            "SELECT endpoint_epoch FROM bindings WHERE recipient = ?1",
            params![recipient],
            |row| row.get(0),
        )
        .optional()?;
    value.map(from_sql).transpose()
}

/// Records an attested epoch and the loaded capabilities, refusing a stale
/// epoch and resolving managed retry holds only on a newer epoch.
///
/// An equal epoch is the same endpoint; a greater epoch is a legitimate
/// renewal of the same logical session and fences every older attempt; a
/// smaller epoch is a stale endpoint and is refused before any
/// reservation. The capabilities are remembered so that publication can
/// refuse a mode this recipient is known not to support.
fn fence_binding(tx: &Connection, attestation: &Attestation, now_ms: u64) -> Result<(), CoreError> {
    let recipient = attestation.address.to_canonical_string();
    let epoch = attestation.endpoint_epoch;
    let previous = stored_epoch(tx, &recipient)?;
    if let Some(stored) = previous
        && epoch < stored
    {
        return Err(CoreError::Fence(format!(
            "stale endpoint epoch {epoch} for {recipient}; current epoch is {stored}"
        )));
    }
    tx.execute(
        "INSERT INTO bindings
             (recipient, endpoint_epoch, inject_capable, message_capable, updated_ms)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (recipient) DO UPDATE
           SET endpoint_epoch = excluded.endpoint_epoch,
               inject_capable = excluded.inject_capable,
               message_capable = excluded.message_capable,
               updated_ms = excluded.updated_ms",
        params![
            recipient,
            to_sql(epoch)?,
            attestation.capabilities.inject,
            attestation.capabilities.message,
            to_sql(now_ms)?
        ],
    )?;
    if previous.is_none_or(|stored| epoch > stored) {
        tx.execute(
            "UPDATE incidents SET state='resolved',updated_ms=?1,resolved_ms=?1,
             resolution='new attested endpoint epoch' WHERE kind='managed_retry_epoch_exhausted'
             AND state='open' AND EXISTS (
               SELECT 1 FROM events e JOIN attempts a ON a.attempt_seq=incidents.attempt_seq
               WHERE e.publisher_id=incidents.publisher_id AND e.event_id=incidents.event_id
                 AND e.recipient=?2 AND a.endpoint_epoch<?3)",
            params![to_sql(now_ms)?, recipient, to_sql(epoch)?],
        )?;
        // A new binding can arrive after the resume outcome was persisted.
        // Only shorten the delay when that outcome is still the latest attempt.
        tx.execute(
            "UPDATE events AS e SET not_before_ms=MIN(not_before_ms,?1)
             WHERE e.recipient=?2 AND e.state='pending' AND e.delivery='unhanded'
               AND EXISTS (
                 SELECT 1 FROM attempts a WHERE a.attempt_seq=(
                   SELECT MAX(am.attempt_seq) FROM attempt_members am
                   WHERE am.publisher_id=e.publisher_id AND am.event_id=e.event_id)
                   AND a.state='known_unsent' AND a.endpoint_epoch<?3
                   AND a.note LIKE 'resume_accepted_no_message:%')",
            params![
                to_sql(now_ms.saturating_add(RETRY_BASE_MS))?,
                recipient,
                to_sql(epoch)?
            ],
        )?;
    }
    Ok(())
}

/// Evaluates the attestation, pause and capability gates for a path.
///
/// Returns the visible hold reason when invocation must not happen. The
/// durable no-wake policy blocks the message path (which includes `auto`
/// resolved to message); it does not block a hook drain, which never wakes
/// the recipient. The acting actor must be the addressed actor (its native
/// id equals the address's session id): another actor sharing the session
/// never consumes the addressee's data, and that is a refusal, not a hold.
fn gate(
    tx: &Connection,
    attestation: &Attestation,
    mode: EffectiveMode,
) -> Result<Option<String>, CoreError> {
    if attestation.actor_id != attestation.address.native_session_id {
        return Err(CoreError::Fence(format!(
            "actor {} is not the addressed actor of {}; root-context data is never \
             consumed by another actor",
            attestation.actor_id,
            attestation.address.to_canonical_string()
        )));
    }
    if !attestation.capabilities.allows(mode) {
        return Ok(Some(format!(
            "capability {} is not loaded for this recipient",
            mode.as_str()
        )));
    }
    match (mode, attestation.lifecycle) {
        (EffectiveMode::Inject, Lifecycle::Active) => {}
        (EffectiveMode::Inject, other) => {
            return Ok(Some(format!(
                "inject needs an active recipient; observed {other:?}"
            )));
        }
        (EffectiveMode::Message, Lifecycle::Active | Lifecycle::Inactive) => {}
        (EffectiveMode::Message, Lifecycle::AwaitingInput) => {
            return Ok(Some(
                "recipient is awaiting approval or input; no message is sent".to_string(),
            ));
        }
        (EffectiveMode::Message, Lifecycle::Unknown) => {
            return Ok(Some(
                "recipient lifecycle is unknown, disconnected or not loaded; no wake".to_string(),
            ));
        }
    }
    if mode == EffectiveMode::Message {
        let recipient = attestation.address.to_canonical_string();
        let paused: Option<(Option<String>, i64)> = tx
            .query_row(
                "SELECT reason, no_wake FROM recipient_policies WHERE recipient = ?1",
                params![recipient],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((reason, 1)) = paused {
            return Ok(Some(format!(
                "no-wake policy active: {}",
                reason.unwrap_or_else(|| "paused".to_string())
            )));
        }
    }
    Ok(None)
}

/// Records or clears the visible hold of a recipient.
///
/// A hold exists only while eligible work is waiting; it keeps its original
/// start time so age is measured from the first held observation.
pub(crate) fn set_hold(
    tx: &Connection,
    recipient: &str,
    reason: Option<&str>,
    now_ms: u64,
) -> Result<(), CoreError> {
    match reason {
        Some(reason) => {
            tx.execute(
                "INSERT INTO recipient_holds (recipient, reason, since_ms, updated_ms)
                 VALUES (?1, ?2, ?3, ?3)
                 ON CONFLICT (recipient) DO UPDATE
                   SET reason = excluded.reason, updated_ms = excluded.updated_ms",
                params![recipient, reason, to_sql(now_ms)?],
            )?;
            tx.execute(
                "UPDATE incidents SET reason=?1,updated_ms=?2
                 WHERE kind='recipient_held' AND state='open' AND reason!=?1
                   AND EXISTS (SELECT 1 FROM events e WHERE e.publisher_id=incidents.publisher_id
                               AND e.event_id=incidents.event_id AND e.recipient=?3)",
                params![
                    crate::recovery::hold_incident_reason(recipient, reason),
                    to_sql(now_ms)?,
                    recipient
                ],
            )?;
        }
        None => {
            tx.execute(
                "DELETE FROM recipient_holds WHERE recipient = ?1",
                params![recipient],
            )?;
            resolve_hold_incidents(tx, recipient, now_ms)?;
        }
    }
    Ok(())
}

/// Reads the owner hold of a recipient: its reason and the time of its last
/// recheck. Holds with any other reason are not owner holds.
fn owner_hold(tx: &Connection, recipient: &str) -> Result<Option<(String, u64)>, CoreError> {
    let row: Option<(String, i64)> = tx
        .query_row(
            "SELECT reason, updated_ms FROM recipient_holds WHERE recipient=?1
             AND reason IN (?2,?3,?4)",
            params![
                recipient,
                OWNER_NOT_IDLE,
                OWNER_AWAITING_INPUT,
                OWNER_FINISHED
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    row.map(|(reason, last)| Ok((reason, from_sql(last)?)))
        .transpose()
}

/// Shows the reason an owner refused active input. The timer of an existing
/// owner hold belongs to the recheck of other work, so it is not restarted.
fn refuse_active_input(
    tx: &Connection,
    recipient: &str,
    reason: &str,
    now_ms: u64,
) -> Result<(), CoreError> {
    let existing = owner_hold(tx, recipient)?;
    set_hold(tx, recipient, Some(reason), now_ms)?;
    if let Some((_, last)) = existing {
        tx.execute(
            "UPDATE recipient_holds SET updated_ms = ?1 WHERE recipient = ?2",
            params![to_sql(last)?, recipient],
        )?;
    }
    Ok(())
}

/// Opens or checks a durable owner hold before attempting a wake-only handoff.
/// The caller advances the timestamp only when actually reserving a recheck.
fn owner_recheck_hold(
    tx: &Connection,
    recipient: &str,
    now_ms: u64,
) -> Result<(String, bool), CoreError> {
    if let Some((reason, last)) = owner_hold(tx, recipient)? {
        return Ok((reason, now_ms.saturating_sub(last) >= OWNER_RECHECK_MS));
    }
    set_hold(tx, recipient, Some(OWNER_NOT_IDLE), now_ms)?;
    Ok((OWNER_NOT_IDLE.into(), false))
}

/// A selected custody member before the attempt freezes its rendered bytes.
struct FramedMember {
    /// Publisher identity from the durable event key.
    publisher: String,
    /// Event identity from the durable event key.
    event_id: String,
    /// Integrity-checked event to render.
    envelope: Envelope,
    /// Allowlisted publisher tag used by legacy frames.
    tag: String,
    /// Custody acceptance time in Unix milliseconds.
    accepted_at_ms: u64,
    /// Exact origin of a managed root message, when recorded.
    sender_address: Option<String>,
}

impl FramedMember {
    /// Borrows the display inputs needed to render this member.
    fn render_input(&self) -> (&str, &Envelope, u64, Option<&str>) {
        (
            &self.tag,
            &self.envelope,
            self.accepted_at_ms,
            self.sender_address.as_deref(),
        )
    }
}

/// Loads and integrity-checks a stored envelope with its custody display facts.
///
/// The canonical bytes must parse, validate, hash to the stored hash and
/// name the expected key; anything else is an integrity error and the event
/// is never dispatched from those bytes.
fn load_envelope(
    connection: &Connection,
    publisher: &str,
    event_id: &str,
) -> Result<(Envelope, u64, Option<String>), CoreError> {
    let (bytes, hash, accepted_at_ms, sender_address, urgent): (
        Vec<u8>,
        String,
        i64,
        Option<String>,
        bool,
    ) = connection
        .query_row(
            "SELECT e.envelope_json, e.envelope_hash, e.accepted_at_ms, m.feedback_sender, e.urgent
             FROM events e LEFT JOIN managed_deliveries m USING(publisher_id,event_id)
             WHERE e.publisher_id = ?1 AND e.event_id = ?2",
            params![publisher, event_id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .map_err(|error| match error {
            rusqlite::Error::QueryReturnedNoRows => {
                CoreError::Fence(format!("no such event {publisher}/{event_id}"))
            }
            other => CoreError::from(other),
        })?;
    if bytes.is_empty() {
        return Err(corrupt(format!(
            "payload of {publisher}/{event_id} was compacted and cannot be dispatched"
        )));
    }
    let envelope = Envelope::from_canonical_bytes(&bytes)
        .map_err(|error| corrupt(format!("stored {publisher}/{event_id} is invalid: {error}")))?;
    if envelope.envelope_hash().as_str() != hash
        || envelope.publisher.as_str() != publisher
        || envelope.event_id.as_str() != event_id
        || envelope.urgent != urgent
    {
        return Err(corrupt(format!(
            "stored {publisher}/{event_id} no longer matches its frozen hash or key"
        )));
    }
    Ok((envelope, from_sql(accepted_at_ms)?, sender_address))
}

/// Moves an event whose stored form cannot be dispatched out of rotation.
///
/// The event is marked `refused` with a retained incident so the operator
/// sees it, dependents stay blocked on it, and the rest of the traffic
/// proceeds.
fn quarantine(
    tx: &Connection,
    publisher: &str,
    event_id: &str,
    reason: &str,
    now_ms: u64,
) -> Result<(), CoreError> {
    tx.execute(
        "UPDATE events SET delivery = ?1, attempt_seq = NULL
         WHERE publisher_id = ?2 AND event_id = ?3 AND delivery = 'unhanded'",
        params![delivery::REFUSED, publisher, event_id],
    )?;
    open_incident_in(
        tx,
        publisher,
        event_id,
        None,
        "storage_integrity",
        reason,
        now_ms,
    )?;
    Ok(())
}

/// Loads a full attempt record, or `None` when the attempt does not exist.
pub(crate) fn load_attempt(
    connection: &Connection,
    attempt_seq: u64,
) -> Result<Option<AttemptRecord>, CoreError> {
    /// One `attempts` row in `SELECT` order: state, requested mode, effective
    /// mode, recipient, actor, endpoint epoch, granted capabilities, manifest,
    /// manifest hash, lease expiry, deadline, recheck, duplicate-risk flag,
    /// created, updated, note and proof reference. Text columns are parsed
    /// into typed values afterwards; a malformed one is a corrupt-store error.
    type Row = (
        String,
        String,
        String,
        String,
        String,
        i64,
        String,
        String,
        String,
        Option<i64>,
        i64,
        Option<i64>,
        i64,
        i64,
        i64,
        Option<String>,
        String,
    );
    let row: Option<Row> = connection
        .query_row(
            "SELECT state, requested_mode, effective_mode, recipient, actor, endpoint_epoch,
                    granted, manifest, manifest_hash, lease_expires_ms, deadline_ms,
                    recheck_ms, duplicate_risk, created_ms, updated_ms, note, proof_ref
             FROM attempts WHERE attempt_seq = ?1",
            params![to_sql(attempt_seq)?],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                    row.get(8)?,
                    row.get(9)?,
                    row.get(10)?,
                    row.get(11)?,
                    row.get(12)?,
                    row.get(13)?,
                    row.get(14)?,
                    row.get(15)?,
                    row.get(16)?,
                ))
            },
        )
        .optional()?;
    let Some((
        state,
        requested,
        effective,
        recipient,
        actor,
        epoch,
        granted,
        manifest,
        manifest_hash,
        lease,
        deadline,
        recheck,
        risk,
        created,
        updated,
        note,
        proof_ref,
    )) = row
    else {
        return Ok(None);
    };
    let mut members_statement = connection.prepare(
        "SELECT member.publisher_id, member.event_id, member.envelope_hash,
                CASE WHEN member.ordinal = 0 THEN event.accepted_at_ms END,
                CASE WHEN member.ordinal = 0 THEN NULLIF(event.delivery_scope_key, '') END
         FROM attempt_members member LEFT JOIN events event USING (publisher_id, event_id)
         WHERE member.attempt_seq = ?1 ORDER BY member.ordinal",
    )?;
    let mut head_accepted_at = None;
    let mut delivery_scope = None;
    let members: Vec<MemberRef> = members_statement
        .query_map(params![to_sql(attempt_seq)?], |row| {
            if let Some(accepted) = row.get::<_, Option<i64>>(3)? {
                head_accepted_at = Some(accepted);
            }
            if let Some(scope) = row.get(4)? {
                delivery_scope = Some(scope);
            }
            Ok(MemberRef {
                publisher: row.get(0)?,
                event_id: row.get(1)?,
                envelope_hash: row.get(2)?,
            })
        })?
        .collect::<Result<_, _>>()?;
    let created_ms = from_sql(created)?;
    Ok(Some(AttemptRecord {
        fence: AttemptFence {
            attempt_seq,
            recipient,
            endpoint_epoch: from_sql(epoch)?,
            manifest_hash,
        },
        state: AttemptState::parse(&state)?,
        requested_mode: Mode::parse(&requested)
            .map_err(|error| corrupt(format!("stored requested mode: {error}")))?,
        effective_mode: EffectiveMode::parse(&effective)?,
        actor,
        proof_ref,
        granted,
        members,
        manifest,
        recipient_note: None,
        delivery_scope,
        deadline_ms: from_sql(deadline)?,
        lease_expires_ms: lease.map(from_sql).transpose()?,
        recheck_ms: recheck.map(from_sql).transpose()?,
        duplicate_risk: risk != 0,
        created_ms,
        accept_to_dispatch_ms: head_accepted_at
            .map(from_sql)
            .transpose()?
            .map(|accepted| created_ms.saturating_sub(accepted)),
        updated_ms: from_sql(updated)?,
        note,
    }))
}

/// Loads the attempt named by a fence and verifies every fence field.
fn verified_attempt(
    connection: &Connection,
    fence: &AttemptFence,
) -> Result<AttemptRecord, CoreError> {
    let record = load_attempt(connection, fence.attempt_seq)?
        .ok_or_else(|| CoreError::Fence(format!("no such attempt {}", fence.attempt_seq)))?;
    if record.fence != *fence {
        return Err(CoreError::Fence(format!(
            "fence mismatch on attempt {}: recipient, epoch or manifest differ from the stored attempt",
            fence.attempt_seq
        )));
    }
    Ok(record)
}

/// Sets the delivery state of members still owned by an attempt.
/// Completed managed policies accept positive delivery updates only; other
/// late outcomes stay as evidence and cannot restore admission or rotation.
fn set_member_delivery(
    tx: &Connection,
    attempt_seq: u64,
    new_delivery: &str,
    keep_owner: bool,
) -> Result<(), CoreError> {
    tx.execute(
        "UPDATE events SET delivery = ?1,
             attempt_seq = CASE WHEN ?2 THEN attempt_seq ELSE NULL END
         WHERE attempt_seq = ?3
           AND (?1 IN ('accepted','hook_submitted') OR NOT EXISTS(
               SELECT 1 FROM managed_deliveries m WHERE m.publisher_id=events.publisher_id
               AND m.event_id=events.event_id AND m.outcome!='active'))
           AND (publisher_id, event_id) IN
               (SELECT publisher_id, event_id FROM attempt_members WHERE attempt_seq = ?3)",
        params![new_delivery, keep_owner, to_sql(attempt_seq)?],
    )?;
    Ok(())
}

/// Closes an uninvoked reservation and returns its members to rotation.
///
/// The reservation never counted as an automatic attempt, so the retry
/// budget is restored.
pub(crate) fn release_reservation(
    tx: &Connection,
    attempt_seq: u64,
    note: &str,
    now_ms: u64,
) -> Result<(), CoreError> {
    tx.execute(
        "UPDATE events SET delivery = 'unhanded', attempt_seq = NULL,
             attempts_made = MAX(attempts_made - 1, 0)
         WHERE attempt_seq = ?1 AND delivery = 'reserved'",
        params![to_sql(attempt_seq)?],
    )?;
    tx.execute(
        "UPDATE attempts SET state = 'closed', note = ?1, updated_ms = ?2, lease_expires_ms = NULL
         WHERE attempt_seq = ?3 AND state = 'reserved'",
        params![note, to_sql(now_ms)?, to_sql(attempt_seq)?],
    )?;
    Ok(())
}

/// Finds a managed original's exhausted no-message or released-reservation
/// budget for an epoch. Existing history is read without modification.
/// Active-input attempts never count: an urgent message stays available to the
/// other routes however often that one fails.
fn managed_epoch_exhausted(
    tx: &Connection,
    publisher: &str,
    event: &str,
    epoch: u64,
) -> Result<Option<u64>, CoreError> {
    for (state, limit) in [
        ("known_unsent", MAX_AUTOMATIC_ATTEMPTS),
        ("closed", MAX_RELEASED_RESERVATIONS),
    ] {
        let seq: Option<i64> = tx
            .query_row(
                "SELECT am.attempt_seq FROM attempt_members am
                 JOIN attempts a ON a.attempt_seq=am.attempt_seq
                 JOIN managed_deliveries m ON m.publisher_id=am.publisher_id AND m.event_id=am.event_id
                 WHERE am.publisher_id=?1 AND am.event_id=?2 AND a.endpoint_epoch=?3
                   AND (a.state=?4 OR (?4='known_unsent'
                       AND a.state IN ('invoking','native_held','written_no_receipt','outcome_unknown',
                                       'native_accepted','hook_submitted','permanent_refusal')
                       AND EXISTS (SELECT 1 FROM evidence e WHERE e.publisher_id=am.publisher_id
                           AND e.event_id=am.event_id AND e.attempt_seq=am.attempt_seq
                           AND e.tier='known_unsent')))
                   AND m.feedback_sender IS NOT NULL AND m.outcome='active'
                   AND a.proof_ref NOT GLOB ?10
                   AND NOT (a.state='known_unsent' AND a.proof_ref GLOB ?6
                     AND COALESCE(a.note, '') IN (?7,?8,?9))
                 ORDER BY am.attempt_seq DESC LIMIT 1 OFFSET ?5",
                params![
                    publisher, event, to_sql(epoch)?, state, limit - 1,
                    format!("{CODEX_OWNER_RECHECK_ROUTE}*"),
                    format!("known_unsent: deferred; {OWNER_NOT_IDLE}"),
                    format!("known_unsent: deferred; {OWNER_AWAITING_INPUT}"),
                    format!("known_unsent: deferred; {OWNER_FINISHED}"),
                    format!("{ACTIVE_INPUT_ROUTE}*"),
                ],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(seq) = seq {
            return Ok(Some(from_sql(seq)?));
        }
    }
    Ok(None)
}

/// Clears a path's hold unless a hook or active input (`keep_message_work`)
/// leaves message work waiting, including candidates in retry backoff and work
/// owned by a current owner recheck.
fn clear_path_hold(
    tx: &Connection,
    recipient: &str,
    keep_message_work: bool,
    now_ms: u64,
) -> Result<(), CoreError> {
    if keep_message_work {
        let waiting: bool = tx.query_row(
            &format!(
                "SELECT EXISTS (SELECT 1 FROM events e
                 WHERE ({DISPATCH_CANDIDATE} AND NOT {NEWER_SNAPSHOT} AND e.mode IN {})
                    OR (e.recipient = ?1 AND e.state = 'pending' AND {OWNER_RECHECK_IN_FLIGHT}))",
                widest_modes(EffectiveMode::Message)
            ),
            params![
                recipient,
                to_sql(now_ms)?,
                format!("{CODEX_OWNER_RECHECK_ROUTE}*")
            ],
            |row| row.get(0),
        )?;
        if waiting {
            return Ok(());
        }
    }
    set_hold(tx, recipient, None, now_ms)
}

/// Reserves the next attempt inside the caller's transaction.
///
/// Shared by [`Storage::reserve_next`] and [`Storage::drain_inject`]; see
/// the former for the full rules. Reconciles obsolete snapshots before
/// looking for eligible work, including old rows returned by a reservation.
/// A frame takes no second event that would bring it, with its note, above
/// `frame_limit` bytes.
fn reserve_in(
    tx: &Connection,
    attestation: &Attestation,
    mode: EffectiveMode,
    now_ms: u64,
    timing: &DispatchTiming,
    tool_boundary: bool,
    (note_bytes, frame_limit, split): (usize, usize, &mut bool),
) -> Result<Selection, CoreError> {
    if note_bytes > MAX_RECIPIENT_NOTE_BYTES {
        return Err(CoreError::InvalidEnvelope(
            "invalid recipient_note byte budget".into(),
        ));
    }
    attestation.address.validate()?;
    let recipient = attestation.address.to_canonical_string();
    let now = to_sql(now_ms)?;
    fence_binding(tx, attestation, now_ms)?;
    supersede_stale_snapshots(tx, Some(&recipient))?;
    let mut route_gate = attestation
        .producers
        .as_ref()
        .map_or_else(String::new, AcceptedProducers::condition);
    if mode == EffectiveMode::Message && attestation.proof_ref.starts_with(LIVE_RESUME_ROUTE) {
        route_gate.push_str(RESUME_HISTORY_GATE);
    }
    let active_input =
        mode == EffectiveMode::Message && attestation.proof_ref.starts_with(ACTIVE_INPUT_ROUTE);
    let keep_message_work = mode == EffectiveMode::Inject || active_input;
    let hold = gate(tx, attestation, mode)?;
    if let Some(reason) = hold {
        let waiting: bool = tx.query_row(
            &format!(
                "SELECT EXISTS (SELECT 1 FROM events e WHERE {DISPATCH_CANDIDATE}{RETRY_READY}{route_gate}
                 AND NOT {NEWER_SNAPSHOT} AND (e.mode IN {} OR (e.urgent = 1 AND {})))",
                widest_modes(mode),
                tool_boundary
            ),
            params![recipient, now],
            |row| row.get(0),
        )?;
        if waiting {
            set_hold(tx, &recipient, Some(&reason), now_ms)?;
            return Ok(Selection::Held(reason));
        }
        clear_path_hold(tx, &recipient, keep_message_work, now_ms)?;
        return Ok(Selection::Idle);
    }

    let conditional_owner = mode == EffectiveMode::Message && owner_recheck(attestation);
    let modes = path_modes(mode, attestation, tool_boundary);
    // Head selection loop: a `latest` head whose producer lost lineage
    // authority is held visibly (delivery + retained incident) and skipped,
    // so stale old-producer snapshots can never be selected after an
    // audited transfer or an ambiguous migration. The loop is bounded by
    // the eligible set size.
    let (head_publisher, head_event, policy_class, scope, urgent) = loop {
        let head: Option<(String, String, String, String, String, bool)> = tx
            .query_row(
                &format!(
                    "SELECT e.publisher_id, e.event_id, e.policy_class, e.scope_key, e.lineage_key, e.urgent
                     FROM events e
                     WHERE {DISPATCH_CANDIDATE}{RETRY_READY}{route_gate} AND NOT {NEWER_SNAPSHOT} AND ({modes})
                     ORDER BY {DISPATCH_ORDER}
                     LIMIT 1"
                ),
                params![recipient, now],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((publisher, event, policy_class, scope, lineage_key, urgent)) = head else {
            if !conditional_owner {
                clear_path_hold(tx, &recipient, keep_message_work, now_ms)?;
            }
            return Ok(Selection::Idle);
        };
        if policy_class == "latest"
            && let Some(reason) = crate::storage::lineage_block(tx, &publisher, &lineage_key)?
        {
            crate::storage::hold_for_lineage(tx, &publisher, &event, &reason, now_ms)?;
            continue;
        }
        if let Some(seq) =
            managed_epoch_exhausted(tx, &publisher, &event, attestation.endpoint_epoch)?
        {
            open_incident_in(
                tx,
                &publisher,
                &event,
                Some(seq),
                "managed_retry_epoch_exhausted",
                "message remains pending until a new attested endpoint epoch",
                now_ms,
            )?;
            continue;
        }
        break (publisher, event, policy_class, scope, urgent);
    };

    let owner_hold_reason = if conditional_owner {
        let (reason, due) = owner_recheck_hold(tx, &recipient, now_ms)?;
        if !due {
            return Ok(Selection::Held(reason));
        }
        Some(reason)
    } else {
        None
    };

    let mut candidates = vec![(head_publisher.clone(), head_event.clone())];
    let keep_all_backlog = attestation.multi_event_frames
        && policy_class == "keep_all"
        && (mode == EffectiveMode::Inject || attestation.lifecycle == Lifecycle::Inactive);
    // Keep the selected head's verified scope even if acceptance clock skew
    // makes another member precede it by durable acceptance sequence.
    let frame_scope = if keep_all_backlog {
        match load_envelope(tx, &head_publisher, &head_event) {
            Ok((envelope, _, _)) => Some(envelope),
            Err(CoreError::Integrity(reason)) => {
                quarantine(tx, &head_publisher, &head_event, &reason, now_ms)?;
                return Ok(Selection::Held(format!(
                    "event {head_publisher}/{head_event} was quarantined: {reason}"
                )));
            }
            Err(other) => return Err(other),
        }
    } else {
        None
    };
    if policy_class == "batch" {
        let mut statement = tx.prepare(&format!(
            "SELECT e.publisher_id, e.event_id FROM events e
             WHERE {DISPATCH_CANDIDATE}{RETRY_READY}{route_gate} AND ({modes}) AND e.scope_key = ?3 AND e.urgent = ?4
             ORDER BY e.acceptance_seq LIMIT {MAX_MANIFEST_MEMBERS}"
        ))?;
        candidates = statement
            .query_map(params![recipient, now, scope, urgent], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?
            .collect::<Result<_, _>>()?;
    }

    let mut keep_all_page = if keep_all_backlog {
        Some(tx.prepare(&format!(
            "SELECT e.publisher_id, e.event_id, {bucket}, e.acceptance_seq FROM events e
             JOIN events h ON h.publisher_id = ?3 AND h.event_id = ?4
             WHERE {DISPATCH_CANDIDATE}{RETRY_READY}{route_gate} AND ({modes}) AND e.publisher_id = h.publisher_id
               AND e.policy_class = 'keep_all' AND e.mode = h.mode
               AND e.delivery_scope_key = h.delivery_scope_key
               AND ({bucket}, e.acceptance_seq) > (?5,?6)
             ORDER BY {FRAME_ORDER} LIMIT 64",
            bucket = priority_order!()
        ))?)
    } else {
        None
    };
    let mut bounded = candidates.into_iter();
    let mut page = std::collections::VecDeque::new();
    let mut cursor = (-1_i64, 0_i64);
    let mut exhausted = false;
    let candidates = std::iter::from_fn(|| -> Option<Result<(String, String), rusqlite::Error>> {
        let Some(query) = &mut keep_all_page else {
            return bounded.next().map(Ok);
        };
        if page.is_empty() && !exhausted {
            let fetched = (|| -> rusqlite::Result<Vec<(String, String, i64, i64)>> {
                query
                    .query_map(
                        params![
                            recipient,
                            now,
                            head_publisher,
                            head_event,
                            cursor.0,
                            cursor.1
                        ],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                    )?
                    .collect()
            })();
            match fetched {
                Ok(rows) => {
                    exhausted = rows.len() < 64;
                    page.extend(rows);
                }
                Err(error) => return Some(Err(error)),
            }
        }
        page.pop_front().map(|(publisher, event, rank, seq)| {
            cursor = (rank, seq);
            Ok((publisher, event))
        })
    });

    let mut members: Vec<FramedMember> = Vec::new();
    let mut compact_bytes = 0;
    let mut references = 0;
    for candidate in candidates {
        let (publisher, event_id) = candidate?;
        let (envelope, accepted_at_ms, sender_address) =
            match load_envelope(tx, &publisher, &event_id) {
                Ok(envelope) => envelope,
                Err(CoreError::Integrity(reason)) => {
                    if members.is_empty() {
                        quarantine(tx, &publisher, &event_id, &reason, now_ms)?;
                        return Ok(Selection::Held(format!(
                            "event {publisher}/{event_id} was quarantined: {reason}"
                        )));
                    }
                    continue;
                }
                Err(other) => return Err(other),
            };
        if let Some(scope) = &frame_scope {
            if !crate::storage::same_frame_scope(scope, &envelope) {
                continue;
            }
            if let Some(seq) =
                managed_epoch_exhausted(tx, &publisher, &event_id, attestation.endpoint_epoch)?
            {
                open_incident_in(
                    tx,
                    &publisher,
                    &event_id,
                    Some(seq),
                    "managed_retry_epoch_exhausted",
                    "message remains pending until a new attested endpoint epoch",
                    now_ms,
                )?;
                continue;
            }
        }
        let Some(tag) = source_tag(tx, &publisher)? else {
            if members.is_empty() {
                let reason = format!("publisher {publisher} has no registered source tag");
                set_hold(tx, &recipient, Some(&reason), now_ms)?;
                return Ok(Selection::Held(reason));
            }
            continue;
        };
        let member = FramedMember {
            publisher,
            event_id,
            envelope,
            tag,
            accepted_at_ms,
            sender_address,
        };
        if keep_all_backlog {
            let member_bytes = compact_member_bytes(member.render_input())?;
            // The two IDs can at most double under JSON escaping. The fixed
            // reference fields, delimiters and fingerprint need less than 128 bytes.
            let reference_bytes = (member.publisher.len() + member.event_id.len()) * 2 + 128;
            if !members.is_empty()
                && (framed_batch_bytes(
                    member.envelope.kind.as_str(),
                    members.len() + 1,
                    compact_bytes + member_bytes,
                    note_bytes,
                ) > frame_limit
                    || references + reference_bytes > MEMBER_REFERENCE_BYTES)
            {
                *split = true;
                break;
            }
            compact_bytes += member_bytes;
            references += reference_bytes;
        }
        members.push(member);
        if (!keep_all_backlog || members.len() == 1)
            && frame_with_senders(members.iter().map(FramedMember::render_input))
                .map_or(true, |frame| {
                    members.len() > 1 && frame.len() + note_bytes > frame_limit
                })
        {
            if members.len() == 1 {
                let FramedMember {
                    publisher,
                    event_id,
                    ..
                } = members.remove(0);
                let reason = format!("event {publisher}/{event_id} cannot be framed");
                quarantine(tx, &publisher, &event_id, &reason, now_ms)?;
                return Ok(Selection::Held(reason));
            }
            members.pop();
            break;
        }
    }
    let manifest = frame_with_senders(members.iter().map(FramedMember::render_input))?;
    debug_assert!(manifest.len() <= MAX_FRAMED_BYTES);
    let manifest_hash = sha256_hex(manifest.as_bytes());
    // Preserve the carrier's idle-only AUTO fence when injection is available.
    let requested_mode = if members.iter().any(|member| member.envelope.urgent)
        && (attestation.capabilities.inject || conditional_owner)
    {
        Mode::Auto
    } else {
        members[0].envelope.mode
    };

    let mut duplicate_risk = false;
    for FramedMember {
        publisher,
        event_id,
        envelope,
        ..
    } in &members
    {
        if envelope.metadata.contains_key("predecessor") {
            crate::recovery::note_expired_predecessor(tx, publisher, event_id, now_ms)?;
        }
        let risk: i64 = tx.query_row(
            "SELECT duplicate_risk FROM events WHERE publisher_id = ?1 AND event_id = ?2",
            params![publisher, event_id],
            |row| row.get(0),
        )?;
        duplicate_risk |= risk != 0;
    }

    let attempt_seq = bump_counter(tx, "attempt_seq")?;
    let lease = now_ms.saturating_add(timing.lease_ms);
    let mut deadline = now_ms.saturating_add(timing.handoff_ms);
    for FramedMember {
        publisher,
        event_id,
        ..
    } in &members
    {
        let managed: Option<i64> = tx
            .query_row(
                "SELECT CASE WHEN m.feedback_sender IS NULL THEN m.deadline_ms
                  ELSE COALESCE(e.expires_at_ms,?3) END
                 FROM managed_deliveries m JOIN events e USING(publisher_id,event_id)
                 WHERE m.publisher_id=?1 AND m.event_id=?2",
                params![publisher, event_id, to_sql(crate::MAX_SQLITE_INT)?],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(managed) = managed {
            deadline = deadline.min(from_sql(managed)?);
        }
    }
    tx.execute(
        "INSERT INTO attempts
             (attempt_seq, state, requested_mode, effective_mode, recipient, actor,
              endpoint_epoch, granted, manifest, manifest_hash, lease_expires_ms,
              deadline_ms, recheck_ms, duplicate_risk, created_ms, updated_ms, note, proof_ref)
         VALUES (?1, 'reserved', ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL, ?12, ?13, ?13, NULL, ?14)",
        params![
            to_sql(attempt_seq)?,
            requested_mode.as_str(),
            mode.as_str(),
            recipient,
            attestation.actor_id,
            to_sql(attestation.endpoint_epoch)?,
            attestation.capabilities.as_text(),
            manifest,
            manifest_hash,
            to_sql(lease)?,
            to_sql(deadline)?,
            duplicate_risk,
            now,
            attestation.proof_ref,
        ],
    )?;
    for (
        ordinal,
        FramedMember {
            publisher,
            event_id,
            envelope,
            ..
        },
    ) in members.iter().enumerate()
    {
        tx.execute(
            "INSERT INTO attempt_members (attempt_seq, ordinal, publisher_id, event_id, envelope_hash)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                to_sql(attempt_seq)?,
                to_sql(ordinal as u64)?,
                publisher,
                event_id,
                envelope.envelope_hash().as_str(),
            ],
        )?;
        tx.execute(
            "UPDATE events SET delivery = 'reserved', attempt_seq = ?1,
                 attempts_made = MIN(attempts_made + 1, 4294967295)
             WHERE publisher_id = ?2 AND event_id = ?3",
            params![to_sql(attempt_seq)?, publisher, event_id],
        )?;
    }
    if let Some(reason) = owner_hold_reason {
        set_hold(tx, &recipient, Some(&reason), now_ms)?;
    } else if !active_input {
        // An active-input hold keeps its age until the owner takes the message.
        clear_path_hold(tx, &recipient, keep_message_work, now_ms)?;
    }
    let record = load_attempt(tx, attempt_seq)?
        .ok_or_else(|| corrupt("a freshly inserted attempt disappeared".into()))?;
    Ok(Selection::Attempt(Box::new(record)))
}

/// Flips a validated reservation to `invoking` inside the caller's
/// transaction.
fn invoke_in(tx: &Connection, attempt_seq: u64, now_ms: u64) -> Result<(), CoreError> {
    // A reservation is not a handoff. Both paths enforce the same durable
    // retirement fence immediately before committing possible native effect.
    let retired: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM attempt_members m JOIN events e
           ON e.publisher_id = m.publisher_id AND e.event_id = m.event_id
         JOIN delivery_scopes s ON s.producer = e.publisher_id
           AND s.scope_key = e.delivery_scope_key
         WHERE m.attempt_seq = ?1 AND s.closed_ms IS NOT NULL
           AND s.action = 'retire_unhanded')",
        params![to_sql(attempt_seq)?],
        |row| row.get(0),
    )?;
    if retired {
        return Err(CoreError::Fence(
            "producer delivery scope retired before invoking".into(),
        ));
    }
    let bounded: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM attempt_members a
        JOIN managed_deliveries m USING(publisher_id,event_id)
        JOIN events e USING(publisher_id,event_id) WHERE a.attempt_seq=?1
        AND (m.outcome!='active' OR
             (m.feedback_sender IS NULL AND (m.deadline_ms<=?2 OR m.sends_made>=5)) OR
             (m.feedback_sender IS NOT NULL AND e.expires_at_ms<=?2)))",
        params![to_sql(attempt_seq)?, to_sql(now_ms)?],
        |r| r.get(0),
    )?;
    if bounded {
        return Err(CoreError::Fence(
            "bounded delivery no longer permits invocation".into(),
        ));
    }
    tx.execute("UPDATE managed_deliveries SET sends_made=MIN(sends_made+1,4294967295) WHERE EXISTS(
        SELECT 1 FROM attempt_members a WHERE a.attempt_seq=?1 AND a.publisher_id=managed_deliveries.publisher_id
        AND a.event_id=managed_deliveries.event_id)",params![to_sql(attempt_seq)?])?;
    tx.execute(
        "UPDATE attempts SET state = 'invoking', lease_expires_ms = NULL, updated_ms = ?1
         WHERE attempt_seq = ?2 AND state = 'reserved'",
        params![to_sql(now_ms)?, to_sql(attempt_seq)?],
    )?;
    set_member_delivery(tx, attempt_seq, delivery::INVOKING, true)
}

impl Storage {
    /// Returns the highest stored endpoint epoch across bindings and attempts.
    ///
    /// An empty store returns zero, so a coordinator can allocate epoch one.
    /// Invalid non-positive stored epochs are reported as integrity errors.
    pub fn max_endpoint_epoch(&self) -> Result<u64, CoreError> {
        let (minimum, maximum): (Option<i64>, Option<i64>) = self.connection.query_row(
            "SELECT MIN(epoch), MAX(epoch) FROM (
                SELECT endpoint_epoch AS epoch FROM bindings
                UNION ALL SELECT endpoint_epoch AS epoch FROM attempts
            )",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if minimum.is_some_and(|epoch| epoch <= 0) {
            return Err(corrupt("stored endpoint epoch is not positive".into()));
        }
        maximum.map_or(Ok(0), from_sql)
    }

    /// Records an attested endpoint without dispatching anything.
    ///
    /// An adapter calls this when a session connects or renews, so the
    /// loaded capabilities and the endpoint epoch are known before the first
    /// event arrives: publication then refuses, before acceptance, a mode this
    /// recipient is known not to support, and a stale endpoint is fenced.
    /// A stale epoch is a [`CoreError::Fence`] refusal.
    ///
    /// An attestation with a producer limit ([`Attestation::with_producers`]) also
    /// makes publication refuse every other producer, until this store observes the
    /// address without a limit under a newer epoch, or closes.
    pub fn observe_binding(
        &mut self,
        attestation: &Attestation,
        now_ms: u64,
    ) -> Result<(), CoreError> {
        let tx = self.begin()?;
        fence_binding(&tx, attestation, now_ms)?;
        tx.commit()?;
        self.admission.observe_producers(attestation);
        Ok(())
    }

    /// Reserves the next attempt for one recipient on one path.
    ///
    /// Runs in one transaction. Fails closed on a stale endpoint epoch or a
    /// non-addressed actor ([`CoreError::Fence`]). A pause (message path),
    /// an unloaded capability, an unknown or disconnected recipient or a
    /// pending approval are returned as a visible [`Selection::Held`] with a
    /// durable hold record — never as an invocation. Urgent work takes
    /// precedence over fresh normal work. After 30 seconds, eligible normal
    /// events move ahead of all urgent events in acceptance order. Dependents still
    /// wait for predecessors, and expired events are ineligible. Batch siblings
    /// and compatible keep-all siblings on an opted-in idle or hook carrier
    /// are frozen in acceptance order under each member's
    /// registered source tag, and the attempt is stored as `reserved` with
    /// recipient, actor, endpoint epoch, granted capabilities, effective
    /// path, manifest bytes, manifest hash and hand-off deadline.
    /// For a managed root, the frozen hand-off deadline is no later than
    /// its absolute delivery deadline; ordinary attempts keep their timing.
    ///
    /// The message path takes `message` and takes `auto` with positive
    /// idle or an exact Codex owner that will check idle at handoff. An
    /// active observation on that route imposes a durable recheck interval.
    /// The inject path takes `inject` and `auto` and needs an active recipient.
    pub fn reserve_next(
        &mut self,
        attestation: &Attestation,
        mode: EffectiveMode,
        now_ms: u64,
        timing: &DispatchTiming,
    ) -> Result<Selection, CoreError> {
        let note_bytes = self
            .recipient_note
            .as_ref()
            .map_or(0, RecipientNote::framed_bytes);
        self.reserve_next_with_note_budget(attestation, mode, now_ms, timing, note_bytes)
    }

    /// Reserves with the destination daemon's presentation budget for coordinated delivery.
    pub fn reserve_next_with_note_budget(
        &mut self,
        attestation: &Attestation,
        mode: EffectiveMode,
        now_ms: u64,
        timing: &DispatchTiming,
        note_bytes: usize,
    ) -> Result<Selection, CoreError> {
        timing.validate()?;
        let tx = self.begin()?;
        let reserve = |view: &Attestation| {
            reserve_in(
                &tx,
                view,
                mode,
                now_ms,
                timing,
                true,
                (note_bytes, MAX_FRAMED_BYTES, &mut false),
            )
        };
        let selection = if mode == EffectiveMode::Message && attestation.takes_active_input() {
            let mut selection = reserve(&attestation.active_input_route())?;
            // Other message work follows the rules of an owner without active
            // input: the Codex recheck, or waiting for idle.
            if selection == Selection::Idle && owner_recheck(attestation) {
                selection = reserve(attestation)?;
            }
            match selection {
                Selection::Idle => {
                    let recipient = attestation.address.to_canonical_string();
                    if crate::recovery::message_work_waiting(&tx, &recipient, now_ms)? {
                        Selection::Held(owner_recheck_hold(&tx, &recipient, now_ms)?.0)
                    } else {
                        // A recheck in flight still owns its hold and timer.
                        if !owner_recheck(attestation) {
                            set_hold(&tx, &recipient, None, now_ms)?;
                        }
                        Selection::Idle
                    }
                }
                selected => selected,
            }
        } else {
            reserve(attestation)?
        };
        tx.commit()?;
        Ok(selection)
    }

    /// Drains the inject path for a hook: reserve and persist `invoking`
    /// in one transaction.
    ///
    /// The returned attempt is already `invoking`, so the caller may write
    /// [`AttemptRecord::recipient_text`] to the hook reply only after this
    /// returns: the possible hand-off is committed before any payload
    /// leaves. On any error or hold nothing was committed and no payload may
    /// be written. The hook then reports `HookSubmitted` with
    /// [`Storage::record_outcome`] after a full flush; silence past the
    /// deadline becomes an unknown outcome, never a re-offer.
    pub fn drain_inject(
        &mut self,
        attestation: &Attestation,
        now_ms: u64,
        timing: &DispatchTiming,
    ) -> Result<Selection, CoreError> {
        self.drain_hook(attestation, now_ms, timing, true)
    }

    /// Drains a qualified hook, admitting urgent work only at a tool boundary.
    pub fn drain_hook(
        &mut self,
        attestation: &Attestation,
        now_ms: u64,
        timing: &DispatchTiming,
        tool_boundary: bool,
    ) -> Result<Selection, CoreError> {
        timing.validate()?;
        let recipient_note = self.recipient_note.clone();
        let note_bytes = recipient_note
            .as_ref()
            .map_or(0, RecipientNote::framed_bytes);
        let tx = self.begin()?;
        let selection = reserve_in(
            &tx,
            attestation,
            EffectiveMode::Inject,
            now_ms,
            timing,
            tool_boundary,
            (note_bytes, MAX_FRAMED_BYTES, &mut false),
        )?;
        let selection = match selection {
            Selection::Attempt(mut record) => {
                invoke_in(&tx, record.fence.attempt_seq, now_ms)?;
                record.state = AttemptState::Invoking;
                record.lease_expires_ms = None;
                record.recipient_note = recipient_note;
                Selection::Attempt(record)
            }
            other => other,
        };
        tx.commit()?;
        Ok(selection)
    }

    /// Freezes one hook delivery and any immediately ready keep-all continuation frames.
    ///
    /// All frames remain independent attempts within the one native hook flush.
    /// Stops before the next frame would exceed the bounded hook or coordinator reply.
    /// All returned attempts are durably invoking, and none may be offered again
    /// until its own original fence has positive no-effect evidence.
    pub fn drain_hook_frames(
        &mut self,
        attestation: &Attestation,
        now_ms: u64,
        timing: &DispatchTiming,
        tool_boundary: bool,
    ) -> Result<Vec<AttemptRecord>, CoreError> {
        self.drain_hook_frames_reserving(attestation, now_ms, timing, tool_boundary, 0)
    }

    /// Like [`Storage::drain_hook_frames`], but leaves `reserved_wire_bytes` of
    /// the bounded hook reply to context assembled outside custody (opt-in pull
    /// items, measured like a twice-escaped frame). A frame that does not fit
    /// beside them is not reserved and stays queued.
    pub fn drain_hook_frames_reserving(
        &mut self,
        attestation: &Attestation,
        now_ms: u64,
        timing: &DispatchTiming,
        tool_boundary: bool,
        reserved_wire_bytes: usize,
    ) -> Result<Vec<AttemptRecord>, CoreError> {
        let note = self.recipient_note.clone();
        let note_bytes = note.as_ref().map_or(0, RecipientNote::framed_bytes);
        let mut records = self.drain_hook_frames_within(
            attestation,
            now_ms,
            timing,
            tool_boundary,
            note_bytes,
            HOOK_CONTEXT_WIRE_BYTES.saturating_sub(reserved_wire_bytes),
        )?;
        for record in &mut records {
            record.recipient_note = note.clone();
        }
        Ok(records)
    }

    /// Drains hooks using the destination's note budget without sharing its note text.
    pub fn drain_hook_frames_with_note_budget(
        &mut self,
        attestation: &Attestation,
        now_ms: u64,
        timing: &DispatchTiming,
        tool_boundary: bool,
        note_bytes: usize,
    ) -> Result<Vec<AttemptRecord>, CoreError> {
        self.drain_hook_frames_within(
            attestation,
            now_ms,
            timing,
            tool_boundary,
            note_bytes,
            HOOK_CONTEXT_WIRE_BYTES,
        )
    }

    /// Drains for the system coordinator, identifying a superseded binding before reserving work.
    ///
    /// The epoch comparison and frame selection share one immediate transaction.
    /// Other refusals and storage failures remain errors.
    pub fn drain_system_inject(
        &mut self,
        attestation: &Attestation,
        now_ms: u64,
        timing: &DispatchTiming,
        tool_boundary: bool,
        note_bytes: usize,
    ) -> Result<InjectDrain, CoreError> {
        self.drain_system_inject_reserving(
            attestation,
            now_ms,
            timing,
            tool_boundary,
            note_bytes,
            0,
        )
    }

    /// Like [`Storage::drain_system_inject`], but leaves `reserved_wire_bytes`
    /// of the bounded hook reply to context assembled outside custody,
    /// measured like a twice-escaped frame beside the note budget.
    ///
    /// A frame that does not fit is not reserved and stays queued for a later
    /// attempt. A reservation above [`MAX_HOOK_RESERVED_WIRE_BYTES`] is
    /// refused before any transaction starts.
    pub fn drain_system_inject_reserving(
        &mut self,
        attestation: &Attestation,
        now_ms: u64,
        timing: &DispatchTiming,
        tool_boundary: bool,
        note_bytes: usize,
        reserved_wire_bytes: usize,
    ) -> Result<InjectDrain, CoreError> {
        timing.validate()?;
        if reserved_wire_bytes > MAX_HOOK_RESERVED_WIRE_BYTES {
            return Err(CoreError::InvalidEnvelope(
                "invalid hook reserved_wire_bytes budget".into(),
            ));
        }
        attestation.address.validate()?;
        to_sql(now_ms)?;
        let tx = self.begin()?;
        if note_bytes <= MAX_RECIPIENT_NOTE_BYTES
            && attestation.actor_id == attestation.address.native_session_id
            && stored_epoch(&tx, &attestation.address.to_canonical_string())?
                .is_some_and(|epoch| epoch > attestation.endpoint_epoch)
        {
            tx.commit()?;
            return Ok(InjectDrain::Superseded);
        }
        Self::drain_hook_frames_in(
            tx,
            attestation,
            now_ms,
            timing,
            tool_boundary,
            note_bytes,
            HOOK_CONTEXT_WIRE_BYTES - reserved_wire_bytes,
        )
        .map(InjectDrain::Frames)
    }

    /// Drains hook frames while their twice-escaped size (with the note
    /// budget) stays within `hook_budget` and the coordinator record bound,
    /// and the reply's text within the harness's [`hook_context_bytes`].
    fn drain_hook_frames_within(
        &mut self,
        attestation: &Attestation,
        now_ms: u64,
        timing: &DispatchTiming,
        tool_boundary: bool,
        note_bytes: usize,
        hook_budget: usize,
    ) -> Result<Vec<AttemptRecord>, CoreError> {
        timing.validate()?;
        Self::drain_hook_frames_in(
            self.begin()?,
            attestation,
            now_ms,
            timing,
            tool_boundary,
            note_bytes,
            hook_budget,
        )
    }

    /// Selects and commits all invoking frames inside the caller's validated transaction.
    ///
    /// Whatever `hook_budget` leaves out of the whole hook reply is context
    /// assembled outside custody, at four wire bytes per byte of text. An event
    /// that does not fit beside that context stays queued and is logged as
    /// `push_deferred`; one too large for any reply of its harness goes out only
    /// in a reply of its own. The caller bounds how many replies can defer it, by
    /// draining without such context from time to time.
    fn drain_hook_frames_in(
        mut tx: Transaction<'_>,
        attestation: &Attestation,
        now_ms: u64,
        timing: &DispatchTiming,
        tool_boundary: bool,
        note_bytes: usize,
        hook_budget: usize,
    ) -> Result<Vec<AttemptRecord>, CoreError> {
        let ceiling = hook_context_bytes(attestation.address.harness).unwrap_or(usize::MAX);
        let mut context_bytes = (HOOK_CONTEXT_WIRE_BYTES - hook_budget).div_ceil(4);
        let mut records = Vec::new();
        let mut hook_bytes = 0;
        let mut ipc_bytes = 0;
        loop {
            let room = ceiling.saturating_sub(context_bytes).min(MAX_FRAMED_BYTES);
            let mut split = false;
            let savepoint = tx.savepoint()?;
            let selection = reserve_in(
                &savepoint,
                attestation,
                EffectiveMode::Inject,
                now_ms,
                timing,
                tool_boundary,
                (note_bytes, room, &mut split),
            )?;
            let Selection::Attempt(mut record) = selection else {
                savepoint.commit()?;
                break;
            };
            // The manifest is escaped twice: as additionalContext inside the
            // native stdout JSON, then as a string in the channel response.
            let encoded = serde_json::to_vec(&record.manifest)
                .expect("a manifest string is serializable")
                .len();
            let record_bytes = serde_json::to_vec(&record)
                .expect("a validated attempt record is serializable")
                .len();
            let frame_note = if record.manifest.len() + note_bytes <= MAX_FRAMED_BYTES {
                note_bytes
            } else {
                0
            };
            let frame_bytes = record.manifest.len() + frame_note;
            if frame_bytes > room && context_bytes > 0 {
                // With no frame taken yet, only context assembled outside
                // custody is in the way; a frame behind another is an ordinary
                // backlog split and is not logged.
                let code = if frame_bytes > ceiling {
                    Some("larger_than_hook_reply")
                } else {
                    records.is_empty().then_some("beside_items")
                };
                if let Some(code) = code {
                    crate::service::log_event(
                        "warn",
                        "push_deferred",
                        &[("code", code), ("bytes", &frame_bytes.to_string())],
                    );
                }
                break;
            }
            // Each note byte can expand to at most four bytes across two JSON
            // encodings. IPC carries only the frozen source content.
            let hook_frame_bytes = encoded * 2 + frame_note * 4;
            if hook_bytes + hook_frame_bytes > hook_budget
                || ipc_bytes + record_bytes > HOOK_RECORD_WIRE_BYTES
            {
                break;
            }
            invoke_in(&savepoint, record.fence.attempt_seq, now_ms)?;
            record.state = AttemptState::Invoking;
            record.lease_expires_ms = None;
            savepoint.commit()?;
            context_bytes += frame_bytes;
            hook_bytes += hook_frame_bytes;
            ipc_bytes += record_bytes;
            records.push(*record);
            if !split {
                break;
            }
        }
        tx.commit()?;
        Ok(records)
    }

    /// Persists `invoking` for a reserved attempt before any hand-off.
    ///
    /// Re-verifies the whole fence, the lease, the stored endpoint epoch,
    /// the fresh attestation (same address, same epoch, addressed actor,
    /// capability, lifecycle and pause), and that every member is still
    /// pending, unexpired and current in its snapshot scope. If a condition
    /// changed since reservation, [`Invoked::Released`] explains why no
    /// invocation took place. A forged or stale fence, a wrong state or
    /// an expired lease or completed/exhausted managed policy is a
    /// [`CoreError::Fence`] refusal. Managed native calls are counted in the
    /// same transaction as the possible-effect transition.
    pub fn mark_invoking(
        &mut self,
        fence: &AttemptFence,
        attestation: &Attestation,
        now_ms: u64,
    ) -> Result<Invoked, CoreError> {
        let tx = self.begin()?;
        let record = verified_attempt(&tx, fence)?;
        if record.state != AttemptState::Reserved {
            return Err(CoreError::Fence(format!(
                "attempt {} is {}, not reserved",
                fence.attempt_seq,
                record.state.as_str()
            )));
        }
        if let Some(deadline) = record.lease_expires_ms
            && deadline <= now_ms
        {
            return Err(CoreError::Fence(format!(
                "attempt {} lease expired at {deadline}",
                fence.attempt_seq
            )));
        }
        let release = |tx: Transaction<'_>, reason: String| -> Result<Invoked, CoreError> {
            release_reservation(&tx, fence.attempt_seq, &reason, now_ms)?;
            supersede_stale_snapshots(&tx, Some(&record.fence.recipient))?;
            tx.commit()?;
            Ok(Invoked::Released(reason))
        };
        if attestation.address.to_canonical_string() != record.fence.recipient
            || attestation.endpoint_epoch != record.fence.endpoint_epoch
        {
            return release(
                tx,
                "the attested endpoint no longer matches the reserved address or epoch".into(),
            );
        }
        if attestation.producers.as_ref().is_some_and(|producers| {
            let mut members = record.members.iter();
            members.any(|member| !producers.accepts(&member.publisher))
        }) {
            return release(tx, "the recipient does not accept this producer".into());
        }
        let active_input = record.active_input() && attestation.takes_active_input();
        let route = active_input.then(|| attestation.active_input_route());
        let attestation = route.as_ref().unwrap_or(attestation);
        // Work selected for an idle recipient never enters a running turn.
        if !active_input
            && record.effective_mode == EffectiveMode::Message
            && attestation.takes_active_input()
            && !record.proof_ref.starts_with(CODEX_OWNER_RECHECK_ROUTE)
        {
            return release(tx, OWNER_NOT_IDLE.into());
        }
        if [
            LIVE_RESUME_ROUTE,
            CODEX_OWNER_RECHECK_ROUTE,
            ACTIVE_INPUT_ROUTE,
        ]
        .into_iter()
        .any(|prefix| {
            record.proof_ref.starts_with(prefix) != attestation.proof_ref.starts_with(prefix)
        }) || (record.proof_ref.starts_with(CODEX_OWNER_RECHECK_ROUTE)
            && (!owner_recheck(attestation) || record.proof_ref != attestation.proof_ref))
            || (active_input && record.proof_ref != attestation.proof_ref)
        {
            return release(
                tx,
                "the fenced native route changed since reservation".into(),
            );
        }
        if record.members.len() > 1 {
            let keep_all: bool = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM attempt_members m
                   JOIN events e USING (publisher_id,event_id)
                   WHERE m.attempt_seq=?1 AND e.policy_class='keep_all')",
                params![to_sql(fence.attempt_seq)?],
                |row| row.get(0),
            )?;
            if keep_all
                && (!attestation.multi_event_frames
                    || (record.effective_mode == EffectiveMode::Message
                        && attestation.lifecycle != Lifecycle::Inactive)
                    || attestation.proof_ref != record.proof_ref)
            {
                return release(
                    tx,
                    "the keep-all framing route changed since reservation".into(),
                );
            }
        }
        if stored_epoch(&tx, &record.fence.recipient)? != Some(record.fence.endpoint_epoch) {
            return release(
                tx,
                "the endpoint epoch advanced since the reservation".into(),
            );
        }
        if let Some(reason) = gate(&tx, attestation, record.effective_mode)? {
            return release(tx, reason);
        }
        if record.effective_mode == EffectiveMode::Message
            && record.requested_mode == Mode::Auto
            && attestation.lifecycle != Lifecycle::Inactive
            && !owner_recheck(attestation)
            && !active_input
        {
            return release(
                tx,
                "the recipient is no longer inactive; auto waits for its hook".into(),
            );
        }
        if record.effective_mode == EffectiveMode::Message
            && record.granted == "message"
            && !owner_recheck(attestation)
            && !active_input
            && attestation.lifecycle == Lifecycle::Active
            && attestation.capabilities.inject
            && tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM attempt_members m JOIN events e
                 USING (publisher_id,event_id) WHERE m.attempt_seq = ?1 AND e.urgent = 1)",
                params![to_sql(fence.attempt_seq)?],
                |row| row.get::<_, bool>(0),
            )?
        {
            return release(
                tx,
                "urgent message waits for the recipient's tool boundary".into(),
            );
        }
        // Cheap pre-invocation lineage authority fence: a `latest` member
        // whose producer lost the lineage between reservation and now is
        // held visibly (bytes and any evidence untouched) and the
        // reservation — still uninvoked — is released untouched.
        {
            let mut statement = tx.prepare(
                "SELECT m.publisher_id, m.event_id, e.lineage_key FROM attempt_members m
                 JOIN events e ON e.publisher_id = m.publisher_id AND e.event_id = m.event_id
                 WHERE m.attempt_seq = ?1 AND e.policy_class = 'latest'
                   AND e.lineage_key != ''",
            )?;
            let members: Vec<(String, String, String)> = statement
                .query_map(params![to_sql(fence.attempt_seq)?], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })?
                .collect::<Result<_, _>>()?;
            drop(statement);
            for (publisher, event_id, lineage_key) in members {
                if let Some(reason) = crate::storage::lineage_block(&tx, &publisher, &lineage_key)?
                {
                    crate::storage::hold_for_lineage(&tx, &publisher, &event_id, &reason, now_ms)?;
                    return release(tx, reason);
                }
            }
        }
        let live: i64 = tx.query_row(
            &format!(
                "SELECT COUNT(*) FROM attempt_members m JOIN events e
               ON e.publisher_id = m.publisher_id AND e.event_id = m.event_id
             WHERE m.attempt_seq = ?1 AND e.state = 'pending' AND e.delivery = 'reserved'
               AND e.attempt_seq = ?1 AND NOT {NEWER_SNAPSHOT}
               AND (e.expires_at_ms IS NULL OR e.expires_at_ms > ?2)"
            ),
            params![to_sql(fence.attempt_seq)?, to_sql(now_ms)?],
            |row| row.get(0),
        )?;
        if usize::try_from(live) != Ok(record.members.len()) {
            return release(
                tx,
                "a member expired, has a newer snapshot, or changed since reservation".into(),
            );
        }
        invoke_in(&tx, fence.attempt_seq, now_ms)?;
        let mut invoking = load_attempt(&tx, fence.attempt_seq)?
            .ok_or_else(|| corrupt("an invoking attempt disappeared".into()))?;
        tx.commit()?;
        invoking.recipient_note = self.recipient_note.clone();
        Ok(Invoked::Invoking(Box::new(invoking)))
    }

    /// Releases a reservation that will not be invoked (for example when
    /// the fresh attestation failed). Only a `reserved` attempt can be
    /// released; an invoking one is never reclaimed without review. Stale
    /// snapshots returned by a release are superseded if no effect is possible.
    pub fn release_attempt(
        &mut self,
        fence: &AttemptFence,
        reason: &str,
        now_ms: u64,
    ) -> Result<(), CoreError> {
        let tx = self.begin()?;
        let record = verified_attempt(&tx, fence)?;
        if record.state != AttemptState::Reserved {
            return Err(CoreError::Fence(format!(
                "attempt {} is {}; only a reserved attempt can be released",
                fence.attempt_seq,
                record.state.as_str()
            )));
        }
        release_reservation(&tx, fence.attempt_seq, reason, now_ms)?;
        supersede_stale_snapshots(&tx, Some(&record.fence.recipient))?;
        tx.commit()?;
        Ok(())
    }

    /// Records a carrier or hook outcome for an attempt.
    ///
    /// From `invoking`, `native_held` or `written_no_receipt` any outcome
    /// is accepted; the evidence tier is appended to the event's evidence
    /// log, member delivery states follow the tier, and
    /// - `OutcomeUnknown` opens a retained incident (never retried);
    /// - `PermanentRefusal` opens an incident and blocks dependents until
    ///   an audited disposition;
    /// - `KnownUnsent` needs non-empty positive evidence, closes the
    ///   attempt before settling each member it still owns. Outside a retired
    ///   lifetime, the bounded retry delay applies; managed originals with no
    ///   possible prior effect remain pending and pause after a finite per-epoch
    ///   budget. Other work keeps its retry budget. A replaced snapshot is
    ///   superseded. In a `retire_unhanded` lifetime, a member with
    ///   any retained possible-effect history stays in review with an incident;
    ///   only proved zero-effect work is disposed. Neither returns to rotation.
    ///
    /// - `DeferredKnownUnsent` requires the same positive zero-effect proof.
    ///   Other work refunds the temporary deferral's budget charge; managed
    ///   originals count it for retry backoff and wait for fresh attestation.
    /// - `ResumeAcceptedNoMessage` records a distinct positive resume in the
    ///   attempt note, refunds only this attempt's transport charge, and never
    ///   claims the resume was effect-free. A new attested epoch permits a
    ///   one-second message retry; the same event cannot resume again.
    ///
    /// Evidence is retained for every frozen member; disposed or newer-owned
    /// members and their incidents are unchanged.
    ///
    /// A late outcome for an `outcome_unknown` attempt may only be positive
    /// (accepted, hook submitted, known-unsent with proof, refusal): it
    /// resolves that attempt's own incident without another send. A late
    /// confirmed resume is accepted without changing the unknown message state.
    /// If an audited
    /// retry has since given the events to a newer attempt, the late outcome is
    /// kept as evidence only: it never closes, opens or changes the newer
    /// attempt's incidents or delivery state. A held or unreceipted
    /// outcome is rechecked by `recheck_ms`, clamped to a day. An already
    /// completed managed attempt also retains a late hold or unreceipted
    /// write without reopening its completed delivery.
    pub fn record_outcome(
        &mut self,
        fence: &AttemptFence,
        outcome: Outcome,
        now_ms: u64,
    ) -> Result<AttemptRecord, CoreError> {
        let tx = self.begin()?;
        let record = verified_attempt(&tx, fence)?;
        let late = record.state == AttemptState::OutcomeUnknown;
        match record.state {
            AttemptState::Invoking
            | AttemptState::NativeHeld
            | AttemptState::WrittenNoReceipt
            | AttemptState::OutcomeUnknown => {}
            other => {
                return Err(CoreError::Fence(format!(
                    "attempt {} is {}; it cannot take an outcome",
                    fence.attempt_seq,
                    other.as_str()
                )));
            }
        }
        if late && let Outcome::ResumeAcceptedNoMessage { evidence } = &outcome {
            if evidence.trim().is_empty()
                || !record.proof_ref.starts_with(LIVE_RESUME_ROUTE)
                || record.effective_mode != EffectiveMode::Message
            {
                return Err(CoreError::Fence(
                    "accepted resume requires its message route and positive evidence".into(),
                ));
            }
            to_sql(now_ms)?;
            // A late resume receipt cannot settle the possible message effect.
            // Keep the unknown attempt, its incidents and every member unchanged.
            return Ok(record);
        }
        let archived_hold = if late
            && matches!(
                outcome,
                Outcome::NativeHeld { .. } | Outcome::WrittenNoReceipt { .. }
            )
            && !record.members.is_empty()
        {
            let mut all_archived = true;
            for member in &record.members {
                let archived: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM managed_deliveries
                     WHERE publisher_id=?1 AND event_id=?2 AND outcome!='active')",
                    params![member.publisher, member.event_id],
                    |row| row.get(0),
                )?;
                all_archived &= archived;
            }
            all_archived
        } else {
            false
        };
        if late
            && !archived_hold
            && !matches!(
                outcome,
                Outcome::NativeAccepted { .. }
                    | Outcome::ContextObserved { .. }
                    | Outcome::HookSubmitted { .. }
                    | Outcome::KnownUnsent { .. }
                    | Outcome::DeferredKnownUnsent { .. }
                    | Outcome::PermanentRefusal { .. }
            )
        {
            return Err(CoreError::Fence(format!(
                "attempt {} is already outcome_unknown; only positive late evidence is accepted",
                fence.attempt_seq
            )));
        }
        apply_outcome(&tx, &record, outcome, now_ms)?;
        let updated = load_attempt(&tx, fence.attempt_seq)?
            .ok_or_else(|| corrupt("an attempt disappeared".into()))?;
        tx.commit()?;
        Ok(updated)
    }

    /// Reads one attempt by number, if it exists.
    pub fn attempt(&self, attempt_seq: u64) -> Result<Option<AttemptRecord>, CoreError> {
        load_attempt(&self.connection, attempt_seq)
    }

    /// Reads the newest attempt that includes the event, if any.
    pub fn latest_attempt(
        &self,
        publisher: &str,
        event_id: &str,
    ) -> Result<Option<AttemptRecord>, CoreError> {
        let seq: Option<i64> = self
            .connection
            .query_row(
                "SELECT MAX(attempt_seq) FROM attempt_members
                 WHERE publisher_id = ?1 AND event_id = ?2",
                params![publisher, event_id],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        match seq {
            Some(seq) => load_attempt(&self.connection, from_sql(seq)?),
            None => Ok(None),
        }
    }

    /// Lists recipients that currently have eligible unhanded work for the
    /// dispatch loop (bounded by `limit`), as one window of a rotation.
    ///
    /// The full order is: healthy recipients first, oldest waiting event
    /// first; recipients under a visible hold follow, least recently
    /// rechecked first. The window starts just after `after` (the last
    /// recipient of the previous window, or `None` for the start) and
    /// wraps around to the start of the order. Recipients whose work the
    /// message path cannot take right now (inject-only, active auto,
    /// predecessor-blocked, paused) keep unchanged sort keys, so for a
    /// stable set of recipients consecutive windows advance through the whole
    /// order and cannot stay pinned to the same `limit` recipients (tested
    /// with `ceil(n / limit)` windows for a static set). The sort keys move
    /// as work progresses (a recheck refreshes a hold, handling the oldest
    /// event ages a recipient), which can reorder recipients between
    /// windows, so no exact coverage bound is promised for a changing
    /// workload. An `after` that no longer has work restarts from the
    /// beginning. Retired `retire_unhanded` lifetimes are excluded, including
    /// unhanded rows left by older builds; diagnostics expose their fence.
    pub fn recipients_with_work(
        &self,
        now_ms: u64,
        limit: usize,
        after: Option<&NativeAddress>,
    ) -> Result<Vec<NativeAddress>, CoreError> {
        let mut statement = self.connection.prepare(
            "WITH work AS (
                 SELECT e.recipient AS recipient, h.recipient IS NOT NULL AS held,
                        COALESCE(h.updated_ms, MIN(e.accepted_at_ms)) AS waiting_since
                 FROM events e
                 LEFT JOIN recipient_holds h ON h.recipient = e.recipient
                 WHERE e.state = 'pending' AND e.delivery = 'unhanded' AND e.not_before_ms <= ?1
                   AND (e.expires_at_ms IS NULL OR e.expires_at_ms > ?1)
                   AND NOT EXISTS (SELECT 1 FROM delivery_scopes s
                       WHERE s.producer = e.publisher_id AND s.scope_key = e.delivery_scope_key
                         AND s.closed_ms IS NOT NULL AND s.action = 'retire_unhanded')
                 GROUP BY e.recipient)
             SELECT recipient FROM work
             ORDER BY ((held, waiting_since, recipient) <=
                       (SELECT c.held, c.waiting_since, c.recipient FROM work c
                        WHERE c.recipient = ?3)),
                      held, waiting_since, recipient
             LIMIT ?2",
        )?;
        let texts: Vec<String> = statement
            .query_map(
                params![
                    to_sql(now_ms)?,
                    to_sql(limit as u64)?,
                    after.map(NativeAddress::to_canonical_string)
                ],
                |row| row.get(0),
            )?
            .collect::<Result<_, _>>()?;
        texts
            .iter()
            .map(|text| {
                NativeAddress::parse(text)
                    .map_err(|error| corrupt(format!("stored recipient {text:?}: {error}")))
            })
            .collect()
    }

    /// Selects the next dispatchable pending events for one recipient with
    /// urgency and 30-second aging, for diagnostics.
    ///
    /// Ignores mode, lifecycle and path gating; superseded, expired,
    /// reserved and handed-off events, stale snapshots and retired
    /// lifetimes are never listed.
    pub fn next_pending(
        &self,
        recipient: &str,
        limit: usize,
    ) -> Result<Vec<PendingEvent>, CoreError> {
        let mut statement = self.connection.prepare(&format!(
            "SELECT publisher_id, event_id, policy_class FROM events e
             WHERE state = 'pending' AND delivery = 'unhanded' AND recipient = ?1
               AND NOT {NEWER_SNAPSHOT}
               AND NOT EXISTS (SELECT 1 FROM delivery_scopes s
                   WHERE s.producer = e.publisher_id AND s.scope_key = e.delivery_scope_key
                     AND s.closed_ms IS NOT NULL AND s.action = 'retire_unhanded')
             ORDER BY {DISPATCH_ORDER}
             LIMIT ?3"
        ))?;
        let rows = statement
            .query_map(
                params![
                    recipient,
                    to_sql(crate::service::current_unix_millis())?,
                    to_sql(limit as u64)?
                ],
                |row| {
                    Ok(PendingEvent {
                        publisher: row.get(0)?,
                        event_id: row.get(1)?,
                        policy_class: row.get(2)?,
                    })
                },
            )?
            .collect::<Result<_, _>>()?;
        Ok(rows)
    }
}

/// Applies an outcome to an attempt and its members inside the caller's
/// transaction.
///
/// Every outcome changes each member's delivery state and raises incidents
/// only while this attempt still owns that member, and only
/// closes incidents that this attempt raised. The attempt row and evidence
/// are retained; a confirmed resume uses a distinct note, not a no-effect tier.
/// A correlated owner lifecycle refusal keeps the owner hold visible.
pub(crate) fn apply_outcome(
    tx: &Transaction<'_>,
    record: &AttemptRecord,
    outcome: Outcome,
    now_ms: u64,
) -> Result<(), CoreError> {
    let seq = record.fence.attempt_seq;
    let now = to_sql(now_ms)?;
    let resumed = matches!(&outcome, Outcome::ResumeAcceptedNoMessage { .. });
    let conditional_owner = record.proof_ref.starts_with(CODEX_OWNER_RECHECK_ROUTE);
    let owner_hold = if conditional_owner || record.active_input() {
        match &outcome {
            Outcome::DeferredKnownUnsent { evidence } if evidence == OWNER_NOT_IDLE => {
                Some(OWNER_NOT_IDLE)
            }
            Outcome::DeferredKnownUnsent { evidence } if evidence == OWNER_AWAITING_INPUT => {
                Some(OWNER_AWAITING_INPUT)
            }
            Outcome::KnownUnsent { evidence } if evidence == OWNER_FINISHED => Some(OWNER_FINISHED),
            _ => None,
        }
    } else {
        None
    };
    let deferred = matches!(
        &outcome,
        Outcome::DeferredKnownUnsent { .. } | Outcome::ResumeAcceptedNoMessage { .. }
    ) || owner_hold.is_some();
    let (state, tier, detail, recheck) = match &outcome {
        Outcome::NativeAccepted { evidence } => (
            AttemptState::NativeAccepted,
            "native_accepted",
            evidence.clone(),
            None,
        ),
        Outcome::ContextObserved { evidence } => {
            // This outcome proves the exact manifest reached context.
            for member in &record.members {
                record_evidence_row(
                    tx,
                    &member.publisher,
                    &member.event_id,
                    seq,
                    "context_observed",
                    evidence,
                    now_ms,
                )?;
            }
            (
                AttemptState::NativeAccepted,
                "native_accepted",
                evidence.clone(),
                None,
            )
        }
        Outcome::NativeHeld { recheck_ms } => (
            AttemptState::NativeHeld,
            "native_held",
            format!("held; recheck by {recheck_ms}"),
            Some(clamp_recheck(*recheck_ms, now_ms)),
        ),
        Outcome::WrittenNoReceipt {
            evidence,
            receipt_deadline_ms,
        } => (
            AttemptState::WrittenNoReceipt,
            "written_no_receipt",
            evidence.clone(),
            Some(clamp_recheck(*receipt_deadline_ms, now_ms)),
        ),
        Outcome::HookSubmitted { evidence } => (
            AttemptState::HookSubmitted,
            "hook_emitted",
            evidence.clone(),
            None,
        ),
        Outcome::KnownUnsent { evidence } | Outcome::DeferredKnownUnsent { evidence } => {
            if evidence.trim().is_empty() {
                return Err(CoreError::InvalidEnvelope(
                    "known-unsent needs positive evidence that nothing was written".into(),
                ));
            }
            (
                AttemptState::KnownUnsent,
                "known_unsent",
                if deferred {
                    format!("deferred; {}", owner_hold.unwrap_or(evidence))
                } else {
                    evidence.clone()
                },
                None,
            )
        }
        Outcome::ResumeAcceptedNoMessage { evidence } => {
            if evidence.trim().is_empty()
                || record.state != AttemptState::Invoking
                || !record.proof_ref.starts_with(LIVE_RESUME_ROUTE)
                || record.effective_mode != EffectiveMode::Message
            {
                return Err(CoreError::Fence(
                    "accepted resume requires its message route and positive evidence".into(),
                ));
            }
            (
                AttemptState::KnownUnsent,
                RESUME_ACCEPTED_TIER,
                evidence.clone(),
                None,
            )
        }
        Outcome::OutcomeUnknown { reason } => (
            AttemptState::OutcomeUnknown,
            "unknown",
            reason.clone(),
            None,
        ),
        Outcome::PermanentRefusal { reason } => (
            AttemptState::PermanentRefusal,
            "refused",
            reason.clone(),
            None,
        ),
    };
    let detail = bound_text(&detail);
    tx.execute(
        "UPDATE attempts SET state = ?1, note = ?2, updated_ms = ?3, recheck_ms = ?4
         WHERE attempt_seq = ?5",
        params![
            state.as_str(),
            format!("{tier}: {detail}"),
            now,
            recheck.map(to_sql).transpose()?,
            to_sql(seq)?,
        ],
    )?;
    if !resumed {
        for member in &record.members {
            if state == AttemptState::OutcomeUnknown && tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM evidence WHERE publisher_id=?1 AND event_id=?2
                    AND attempt_seq=?3 AND tier IN ('native_accepted','hook_emitted','context_observed','application_processed','known_unsent'))",
                params![member.publisher,member.event_id,to_sql(seq)?], |row| row.get::<_,bool>(0),
            )? {
                continue;
            }
            record_evidence_row(
                tx,
                &member.publisher,
                &member.event_id,
                seq,
                tier,
                &detail,
                now_ms,
            )?;
        }
    }

    // Snapshot ownership before terminal transitions clear it. Evidence above
    // covers every frozen member; state and incidents below cover only owners.
    let mut owned_members = Vec::new();
    for member in &record.members {
        let owns: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM events e WHERE publisher_id = ?1 AND event_id = ?2 AND attempt_seq = ?3
                AND NOT EXISTS(SELECT 1 FROM managed_deliveries m WHERE m.publisher_id=e.publisher_id
                    AND m.event_id=e.event_id AND m.outcome!='active'))",
            params![member.publisher, member.event_id, to_sql(seq)?],
            |row| row.get(0),
        )?;
        if owns {
            owned_members.push(member);
        }
    }
    let current_owner_attempt = (conditional_owner || record.active_input())
        && record.state == AttemptState::Invoking
        && !owned_members.is_empty()
        && stored_epoch(tx, &record.fence.recipient)? == Some(record.fence.endpoint_epoch);
    if current_owner_attempt && state != AttemptState::KnownUnsent {
        if conditional_owner {
            set_hold(tx, &record.fence.recipient, None, now_ms)?;
        } else {
            clear_path_hold(tx, &record.fence.recipient, true, now_ms)?;
        }
    }
    match state {
        AttemptState::NativeAccepted => {
            set_member_delivery(tx, seq, delivery::ACCEPTED, false)?;
            resolve_attempt_incidents(
                tx,
                record,
                &owned_members,
                "positive evidence: native accepted",
                now_ms,
            )?;
        }
        AttemptState::HookSubmitted => {
            set_member_delivery(tx, seq, delivery::HOOK_SUBMITTED, false)?;
            resolve_attempt_incidents(
                tx,
                record,
                &owned_members,
                "positive evidence: hook emitted",
                now_ms,
            )?;
        }
        AttemptState::NativeHeld | AttemptState::WrittenNoReceipt => {
            set_member_delivery(tx, seq, delivery::HELD, true)?;
        }
        AttemptState::OutcomeUnknown => {
            set_member_delivery(tx, seq, delivery::REVIEW, true)?;
            for member in &owned_members {
                open_incident_in(
                    tx,
                    &member.publisher,
                    &member.event_id,
                    Some(seq),
                    "unknown_handoff",
                    &detail,
                    now_ms,
                )?;
            }
        }
        AttemptState::PermanentRefusal => {
            set_member_delivery(tx, seq, delivery::REFUSED, false)?;
            resolve_attempt_incidents(
                tx,
                record,
                &owned_members,
                "positive evidence: refused before acceptance",
                now_ms,
            )?;
            // A refusal of an attempt that no longer owns its events is
            // evidence only; it must not raise an incident on the newer one.
            for member in &owned_members {
                open_incident_in(
                    tx,
                    &member.publisher,
                    &member.event_id,
                    Some(seq),
                    "permanent_refusal",
                    &detail,
                    now_ms,
                )?;
            }
        }
        AttemptState::KnownUnsent => {
            return_unsent(
                tx,
                record,
                now_ms,
                deferred,
                resumed || owner_hold.is_some(),
                resumed,
            )?;
            if let Some(reason) = owner_hold
                && current_owner_attempt
            {
                if record.active_input() {
                    refuse_active_input(tx, &record.fence.recipient, reason, now_ms)?;
                } else {
                    set_hold(tx, &record.fence.recipient, Some(reason), now_ms)?;
                }
            }
            resolve_attempt_incidents(
                tx,
                record,
                &owned_members,
                if resumed {
                    "resume accepted; message not sent"
                } else {
                    "positive evidence: known unsent"
                },
                now_ms,
            )?;
        }
        AttemptState::Reserved | AttemptState::Invoking | AttemptState::Closed => {
            return Err(corrupt("an outcome mapped to a non-outcome state".into()));
        }
    }
    crate::managed::complete_in(tx, now_ms)?;
    Ok(())
}

/// Settles a single reported member without changing the shared attempt or its siblings.
pub(crate) fn settle_member_evidence(
    tx: &Transaction<'_>,
    mut record: AttemptRecord,
    publisher: &str,
    event_id: &str,
    tier: crate::recovery::EvidenceTier,
    now_ms: u64,
) -> Result<(), CoreError> {
    use crate::recovery::EvidenceTier;
    record
        .members
        .retain(|member| member.publisher == publisher && member.event_id == event_id);
    let destination = match tier {
        EvidenceTier::KnownUnsent => {
            return_unsent(tx, &record, now_ms, false, false, false)?;
            delivery::UNHANDED
        }
        EvidenceTier::HookEmitted => delivery::HOOK_SUBMITTED,
        _ => delivery::ACCEPTED,
    };
    if tier != EvidenceTier::KnownUnsent {
        tx.execute(
            "UPDATE events SET delivery=?1,attempt_seq=NULL
             WHERE publisher_id=?2 AND event_id=?3 AND attempt_seq=?4",
            params![
                destination,
                publisher,
                event_id,
                to_sql(record.fence.attempt_seq)?
            ],
        )?;
    }
    resolve_attempt_incidents(
        tx,
        &record,
        &[&record.members[0]],
        "positive evidence for this event",
        now_ms,
    )?;
    crate::managed::complete_in(tx, now_ms)?;
    Ok(())
}

/// Clamps a recheck deadline into `(now, now + MAX_RECHECK_MS]`.
fn clamp_recheck(requested_ms: u64, now_ms: u64) -> u64 {
    requested_ms.clamp(
        now_ms.saturating_add(1),
        now_ms.saturating_add(MAX_RECHECK_MS),
    )
}

/// Closes the open incidents that belong to one attempt's members with a
/// positive resolution, for outcomes that settle the uncertainty.
///
/// `members` is the ownership snapshot taken before terminal transitions.
/// Only incidents raised by this attempt (or unattributed ones, such as a
/// `migrated_unverified` incident that predates attempt numbering) close; a
/// newer attempt's incident on the same event stays open, so a late outcome
/// for an older attempt can never hide the newer attempt's uncertainty.
fn resolve_attempt_incidents(
    tx: &Connection,
    record: &AttemptRecord,
    members: &[&MemberRef],
    resolution: &str,
    now_ms: u64,
) -> Result<(), CoreError> {
    for member in members {
        tx.execute(
            "UPDATE incidents SET state = 'resolved', resolution = ?1, updated_ms = ?2,
                 resolved_ms = ?2
             WHERE publisher_id = ?3 AND event_id = ?4 AND state = 'open'
               AND (attempt_seq IS NULL OR attempt_seq = ?5)
               AND kind IN ('unknown_handoff', 'held_overdue', 'receipt_overdue',
                            'migrated_unverified')",
            params![
                resolution,
                to_sql(now_ms)?,
                member.publisher,
                member.event_id,
                to_sql(record.fence.attempt_seq)?
            ],
        )?;
    }
    Ok(())
}

/// Returns the members of a positively unsent attempt to rotation.
///
/// The attempt is already closed. Only members still owned by it change.
/// Retired lifetimes dispose zero-effect members or retain all possible
/// historical effects in review with an incident; they never reenter rotation.
/// Completed managed policies retain late no-send evidence without reactivation.
/// A managed original with no possible prior message effect stays queued after
/// a proven no-send, with exponential delays and a finite per-epoch budget.
/// Other members retain their transport-failure budget; temporary deferrals and
/// accepted resumes refund their respective charge without clearing history.
/// Confirmed owner lifecycle refusals and accepted resumes refund managed
/// originals as well.
/// Every active-input attempt returned here is deferred and refunded, whatever
/// its reason, and delays neither the other routes nor their budgets.
/// Immutable attempt history and retirement fences remain. A replaced snapshot
/// is superseded instead of retried when no historical effect is possible.
fn return_unsent(
    tx: &Transaction<'_>,
    record: &AttemptRecord,
    now_ms: u64,
    deferred: bool,
    refund_managed: bool,
    resumed: bool,
) -> Result<(), CoreError> {
    // Active input is an extra route: an attempt on it that is provably unsent,
    // for any reason, is deferred and charges no retry or send budget.
    let active_input = record.active_input();
    let deferred = deferred || active_input;
    let refund_managed = refund_managed || active_input;
    for member in &record.members {
        let row: Option<(i64, bool, bool, bool)> = tx
            .query_row(
                &format!(
                    "SELECT e.attempts_made, {NEWER_SNAPSHOT}, EXISTS (
                 SELECT 1 FROM delivery_scopes s WHERE s.producer = e.publisher_id
                 AND s.scope_key = e.delivery_scope_key AND s.closed_ms IS NOT NULL
                 AND s.action = 'retire_unhanded'), EXISTS (
                 SELECT 1 FROM managed_deliveries m WHERE m.publisher_id=e.publisher_id
                 AND m.event_id=e.event_id AND m.feedback_sender IS NOT NULL AND m.outcome='active')
                 FROM events e
             WHERE e.publisher_id = ?1 AND e.event_id = ?2 AND e.attempt_seq = ?3
               AND NOT EXISTS(SELECT 1 FROM managed_deliveries m WHERE m.publisher_id=e.publisher_id
                 AND m.event_id=e.event_id AND m.outcome!='active')"
                ),
                params![
                    member.publisher,
                    member.event_id,
                    to_sql(record.fence.attempt_seq)?
                ],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        let Some((attempts, newer, retired, original)) = row else {
            continue;
        };
        if (original || resumed) && !retired {
            // Inspect the shared history predicate without counting this closed
            // known-unsent attempt's still-owned transient delivery state.
            tx.execute(
                "UPDATE events SET delivery='unhanded' WHERE publisher_id=?1 AND event_id=?2 AND attempt_seq=?3",
                params![member.publisher, member.event_id, to_sql(record.fence.attempt_seq)?],
            )?;
            let possible: bool = tx.query_row(
                &format!(
                    "SELECT {} FROM events e WHERE publisher_id=?1 AND event_id=?2",
                    crate::universal::POSSIBLE_EFFECT
                ),
                params![member.publisher, member.event_id],
                |row| row.get(0),
            )?;
            if possible {
                tx.execute(
                    "UPDATE events SET delivery='review',attempt_seq=NULL WHERE publisher_id=?1 AND event_id=?2",
                    params![member.publisher, member.event_id],
                )?;
                if resumed && !original {
                    open_incident_in(
                        tx,
                        &member.publisher,
                        &member.event_id,
                        Some(record.fence.attempt_seq),
                        "resume_prior_message_effect",
                        "an earlier message handoff remains possible; automatic delivery is fenced",
                        now_ms,
                    )?;
                }
                continue;
            }
        }
        let attempts = if deferred && (!original || refund_managed) {
            let refunded = attempts
                .checked_sub(1)
                .filter(|value| *value >= 0)
                .ok_or_else(|| corrupt("deferred attempt has no charged budget".into()))?;
            tx.execute(
                "UPDATE events SET attempts_made = ?1 WHERE publisher_id = ?2
                 AND event_id = ?3 AND attempt_seq = ?4",
                params![
                    refunded,
                    member.publisher,
                    member.event_id,
                    to_sql(record.fence.attempt_seq)?
                ],
            )?;
            refunded
        } else {
            attempts
        };
        if retired {
            // Clear this known-unsent attempt's current state before consulting
            // the shared conservative history predicate; older effects remain.
            tx.execute(
                "UPDATE events SET delivery = 'unhanded', attempt_seq = NULL
                        WHERE publisher_id = ?1 AND event_id = ?2 AND attempt_seq = ?3",
                params![
                    member.publisher,
                    member.event_id,
                    to_sql(record.fence.attempt_seq)?
                ],
            )?;
            let possible: bool = tx.query_row(
                &format!(
                    "SELECT {} FROM events e WHERE e.publisher_id = ?1 AND e.event_id = ?2",
                    crate::universal::POSSIBLE_EFFECT
                ),
                params![member.publisher, member.event_id],
                |row| row.get(0),
            )?;
            tx.execute(
                "UPDATE events SET delivery = ?1 WHERE publisher_id = ?2 AND event_id = ?3",
                params![
                    if possible {
                        delivery::REVIEW
                    } else {
                        delivery::DISPOSED
                    },
                    member.publisher,
                    member.event_id
                ],
            )?;
            if possible {
                open_incident_in(
                    tx,
                    &member.publisher,
                    &member.event_id,
                    Some(record.fence.attempt_seq),
                    "retired_possible_effect",
                    "retired lifetime retains historical possible effects; automatic delivery is fenced",
                    now_ms,
                )?;
            }
            continue;
        }
        let attempts = u32::try_from(from_sql(attempts)?).unwrap_or(u32::MAX);
        if original
            && stored_epoch(tx, &record.fence.recipient)?
                .is_none_or(|epoch| epoch <= record.fence.endpoint_epoch)
            && let Some(seq) = managed_epoch_exhausted(
                tx,
                &member.publisher,
                &member.event_id,
                record.fence.endpoint_epoch,
            )?
        {
            open_incident_in(
                tx,
                &member.publisher,
                &member.event_id,
                Some(seq),
                "managed_retry_epoch_exhausted",
                "message remains pending until a new attested endpoint epoch",
                now_ms,
            )?;
        }
        if newer {
            tx.execute(
                "UPDATE events SET delivery = 'unhanded', attempt_seq = NULL
                 WHERE publisher_id = ?1 AND event_id = ?2",
                params![member.publisher, member.event_id],
            )?;
            supersede_stale_snapshots(tx, Some(&record.fence.recipient))?;
        } else if !original && attempts >= MAX_AUTOMATIC_ATTEMPTS {
            tx.execute(
                "UPDATE events SET delivery = 'refused', attempt_seq = NULL
                 WHERE publisher_id = ?1 AND event_id = ?2",
                params![member.publisher, member.event_id],
            )?;
            open_incident_in(
                tx,
                &member.publisher,
                &member.event_id,
                Some(record.fence.attempt_seq),
                "retries_exhausted",
                &format!("{attempts} automatic attempts ended known-unsent"),
                now_ms,
            )?;
        } else {
            tx.execute(
                "UPDATE events SET delivery = 'unhanded', attempt_seq = NULL, not_before_ms = ?1
                 WHERE publisher_id = ?2 AND event_id = ?3",
                params![
                    to_sql(
                        now_ms.saturating_add(
                            if resumed
                                && stored_epoch(tx, &record.fence.recipient)?
                                    .is_some_and(|epoch| epoch > record.fence.endpoint_epoch)
                            {
                                RETRY_BASE_MS
                            } else if active_input {
                                // `active_input_ready` delays the owner route
                                // alone; the other routes may take the event now.
                                0
                            } else {
                                retry_delay_ms(attempts)
                            }
                        )
                    )?,
                    member.publisher,
                    member.event_id
                ],
            )?;
        }
    }
    Ok(())
}

/// Attests a recipient through a carrier, converting a carrier panic into
/// an attestation failure.
///
/// A panicking `attest` is contained to this recipient: the caller treats
/// the returned error exactly like any other failed attestation (a visible
/// hold, or a released reservation), so one carrier defect can neither end
/// the pass for other recipients nor be mistaken for an inactive or
/// accepting endpoint. The panic payload is not copied into the reason.
pub(crate) fn attest_guarded(
    carrier: &mut dyn DispatchCarrier,
    recipient: &NativeAddress,
) -> Result<Attestation, String> {
    catch_unwind(AssertUnwindSafe(|| carrier.attest(recipient)))
        .unwrap_or_else(|_| Err("the carrier panicked during attestation".to_string()))
}

/// Drives one message-path dispatch for a recipient through a carrier.
///
/// Sequence: attest -> reserve (fenced, lease-bound, frozen manifest) ->
/// attest again (cheap recheck) -> persist `invoking` -> one carrier send
/// -> record the evidence tier. The storage lock is held only inside each
/// storage step, never across carrier calls. An attestation failure, a
/// pause, an unknown or disconnected recipient and a pending approval are
/// visible holds that invoke nothing; an attestation panic counts as an
/// attestation failure (the panic is contained, never propagated); a panic during the hand-off
/// is recorded as an unknown outcome. `clock` supplies Unix epoch milliseconds and is read
/// before each step.
pub fn dispatch_message(
    storage: &Mutex<Storage>,
    carrier: &mut dyn DispatchCarrier,
    recipient: &NativeAddress,
    clock: &dyn Fn() -> u64,
    timing: &DispatchTiming,
) -> Result<DispatchReport, CoreError> {
    dispatch_message_selected(storage, carrier, recipient, clock, timing, None)
}

/// Dispatches once, reusing only the attestation just obtained during carrier selection.
pub(crate) fn dispatch_message_selected(
    storage: &Mutex<Storage>,
    carrier: &mut dyn DispatchCarrier,
    recipient: &NativeAddress,
    clock: &dyn Fn() -> u64,
    timing: &DispatchTiming,
    selected: Option<Attestation>,
) -> Result<DispatchReport, CoreError> {
    let attestation = match selected.map_or_else(|| attest_guarded(carrier, recipient), Ok) {
        Ok(attestation) => attestation,
        Err(reason) => {
            let now_ms = clock();
            let reason = format!("endpoint attestation failed: {reason}");
            lock_storage(storage).record_hold(recipient, &reason, now_ms)?;
            return Ok(DispatchReport::Held(reason));
        }
    };
    if attestation.address != *recipient {
        let reason = "attested address does not match the recipient".to_string();
        lock_storage(storage).record_hold(recipient, &reason, clock())?;
        return Ok(DispatchReport::Held(reason));
    }
    let selection = lock_storage(storage).reserve_next(
        &attestation,
        EffectiveMode::Message,
        clock(),
        timing,
    )?;
    let reserved = match selection {
        Selection::Idle => return Ok(DispatchReport::Idle),
        Selection::Held(reason) => return Ok(DispatchReport::Held(reason)),
        Selection::Attempt(record) => record,
    };
    let fresh = match attest_guarded(carrier, recipient) {
        Ok(fresh) => fresh,
        Err(reason) => {
            let reason = format!("endpoint attestation failed before invocation: {reason}");
            lock_storage(storage).release_attempt(&reserved.fence, &reason, clock())?;
            return Ok(DispatchReport::Held(reason));
        }
    };
    let invoking = match lock_storage(storage).mark_invoking(&reserved.fence, &fresh, clock())? {
        Invoked::Invoking(record) => record,
        Invoked::Released(reason) => return Ok(DispatchReport::Held(reason)),
    };
    let outcome = catch_unwind(AssertUnwindSafe(|| carrier.send(&invoking))).unwrap_or_else(|_| {
        Outcome::OutcomeUnknown {
            reason: "the carrier panicked during the hand-off".to_string(),
        }
    });
    let recorded = lock_storage(storage).record_outcome(&invoking.fence, outcome, clock())?;
    Ok(DispatchReport::Sent {
        state: recorded.state,
        events: recorded.members.len(),
    })
}

#[cfg(test)]
mod tests {
    //! In-memory checks of the system drain's reserved hook budget.

    use super::*;
    use crate::{Envelope, EventId, Kind, Limits, Metadata, Mode, Payload, Policy, PublisherId};

    /// An attested inject binding for the fixed fixture session at `epoch`.
    fn attestation(epoch: u64) -> Attestation {
        Attestation::verified(
            NativeAddress::new("host", crate::Harness::CLAUDE_CODE, "store", "session").unwrap(),
            "session",
            epoch,
            Lifecycle::Active,
            Capabilities {
                inject: true,
                message: false,
            },
            "proof",
        )
        .unwrap()
    }

    /// Unwraps the frames of a non-superseded drain.
    fn frames(drain: InjectDrain) -> Vec<AttemptRecord> {
        match drain {
            InjectDrain::Frames(records) => records,
            InjectDrain::Superseded => panic!("expected frames"),
        }
    }

    /// The bound is checked before the epoch fence and storage; a valid
    /// reservation keeps Superseded, and at the bound nothing is selected.
    #[test]
    fn system_drain_reservation_is_bounded_and_preserves_superseded() {
        let timing = DispatchTiming::default();
        let mut storage = Storage::open_in_memory(Limits::new(10)).unwrap();
        storage.register_source_tag("source", "source").unwrap();
        storage.observe_binding(&attestation(2), 1_000).unwrap();
        let event = Envelope::new(
            PublisherId::new("source").unwrap(),
            EventId::new("event").unwrap(),
            attestation(2).address.clone(),
            Kind::new("worker.completed").unwrap(),
            Mode::Inject,
            Policy::KeepAll,
            Payload::new("context").unwrap(),
            Metadata::new(),
            None,
        )
        .unwrap();
        storage.publish(&event, 1_000).unwrap();

        let stale = attestation(1);
        for invalid in [MAX_HOOK_RESERVED_WIRE_BYTES + 1, usize::MAX] {
            assert!(matches!(
                storage.drain_system_inject_reserving(&stale, 2_000, &timing, true, 0, invalid),
                Err(CoreError::InvalidEnvelope(_))
            ));
        }
        assert!(matches!(
            storage.drain_system_inject(&stale, 2_000, &timing, true, 0),
            Ok(InjectDrain::Superseded)
        ));
        assert!(matches!(
            storage.drain_system_inject_reserving(
                &stale,
                2_000,
                &timing,
                true,
                0,
                MAX_HOOK_RESERVED_WIRE_BYTES
            ),
            Ok(InjectDrain::Superseded)
        ));

        let current = attestation(2);
        let none = storage
            .drain_system_inject_reserving(
                &current,
                2_000,
                &timing,
                true,
                0,
                MAX_HOOK_RESERVED_WIRE_BYTES,
            )
            .unwrap();
        assert!(frames(none).is_empty());
        assert!(storage.attempt(1).unwrap().is_none());
        let one = frames(
            storage
                .drain_system_inject_reserving(&current, 2_000, &timing, true, 0, 1)
                .unwrap(),
        );
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].state, AttemptState::Invoking);
        assert_eq!(one[0].members[0].event_id, "event");
    }
}
