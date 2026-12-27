//! Protected registry: harness incarnations, endpoint epochs, lifecycle and
//! fail-closed actor correlation.
//!
//! The registry lives in the Bridge daemon and is fed only by connections
//! on the adapter channel ([`crate::server`]) whose peer the kernel
//! identifies. A peer counts as a *hook of a harness* only when its parent
//! chain reaches the harness process through allowlisted intermediates
//! (shells), as the same user, for a harness kind enabled by the configured
//! harness policy. That process must be a marked harness (its resolved
//! executable path carries the product marker), run an executable that is the
//! build it loaded ([`os::loaded_executable`]), and have its own store (derived from its
//! environment) be a canonical directory owned by this user that no group or
//! other user can write. No store path or harness executable is predeclared.
//! That harness process incarnation (PID plus start time) is the protected
//! channel: every record below is scoped to it.
//!
//! - **Bindings.** The first hook of an address from a harness incarnation,
//!   the owner's own non-`compact` `SessionStart` (never a Claude child's,
//!   never a `compact` restart, which keep the binding, its epoch and its
//!   records), or a different live incarnation renews the binding
//!   with a strictly larger endpoint epoch; every older record becomes
//!   stale. A binding held by another live incarnation refuses the
//!   newcomer as conflicting.
//! - **Lifecycle.** Hook events are the owner session's own lifecycle feed:
//!   prompt/tool events are active, the owner's `Stop` is idle, permission
//!   and question prompts are awaiting input, `SessionEnd` and a dead
//!   incarnation are unknown. A new or renewed binding starts unknown and
//!   leaves it only on such a positive owner event (a shared-address child stop
//!   or an unrelated notification never makes it idle).
//!   Unknown is never inactive.
//! - **Component evidence.** Bridge's own privileged components (relays, owner
//!   relays, backend audiences) are qualified by the real SHA-256 of their exact
//!   file identity, hashed outside this registry's lock (at startup and by a
//!   background refresh after an update), never by reading a file while serving.
//!   Native recipient binaries are not predeclared: capabilities come from the
//!   harness-level policy.
//! - **Idle gateway.** A Codex Desktop address whose harness incarnation ended
//!   while positively idle can still receive one MESSAGE through a unique live
//!   Desktop frontend, from a transcript-bound proof and with no caller or inject
//!   authority (the `gateway` module).
//! - **Call records.** Each `PreToolUse` records its per-call id
//!   (`tool_use_id`, the same value the harness later presents as Claude
//!   `claudecode/toolUseId` or Codex `callId`) with the actual actor. A
//!   caller is attested only by joining exactly one fresh, unconsumed
//!   record of the current epoch from the *same* harness incarnation;
//!   a join consumes it, so a replay is a duplicate.
//!
//! What this does not prove: same-user code running inside the harness's
//! own tool sandbox (for example a model shell command) shares the
//! harness's process ancestry and could replay the hook client with forged
//! native JSON. That is the plan's excluded "hostile same-UID code" case;
//! deployments restrict it by denying the channel socket to the harness's
//! tool sandbox. Model arguments, display names, cwd, inherited foreign
//! environment and PIDs alone are never evidence here.

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use bridge_core::dispatch::{Attestation, Capabilities, Lifecycle};
use bridge_core::{Harness, NativeAddress};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::os::{self, PeerIdentity, ProcessFacts};
use crate::server::lock_registry;

mod assertions;
mod attempt;
pub(crate) use attempt::AttemptError;
pub use attempt::{AttemptCapacity, inspect_attempt_capacity};
mod claims;
#[cfg(target_os = "linux")]
mod cold;
mod executables;
mod gateway;
mod observations;
#[cfg(target_os = "linux")]
pub(crate) mod recovery;
#[cfg(target_os = "linux")]
mod roles;
pub(crate) mod supervised;
pub(crate) use claims::EvidenceClaim;
#[cfg(target_os = "linux")]
pub(crate) use cold::episode_digest;
pub use executables::VendorSignature;
#[cfg(test)]
use executables::wait_refresh;
pub(crate) use executables::{refresh_stale, stop_refresh};
pub(crate) use gateway::WakeProof;

/// Largest accepted native identifier (session, agent, call id), in bytes.
pub const MAX_NATIVE_ID_BYTES: usize = 256;

/// Default bound of retained call records; the oldest are evicted first,
/// which can only turn a later join into a refusal.
pub const DEFAULT_MAX_CALL_RECORDS: usize = 8_192;

/// Default bound of retained bindings.
pub const DEFAULT_MAX_BINDINGS: usize = 4_096;

/// Default largest age of a call record a caller may join, in milliseconds.
pub const DEFAULT_MAX_CALL_AGE_MS: u64 = 10 * 60_000;

/// Legacy migration input: one executable build of a retired profile entry.
///
/// It still parses so that a configuration written for the removed executable
/// trust loads, and only its `inject` and `message` flags are read (to derive
/// the harness-level policy when no `[[adapters.harnesses]]` entry exists). The
/// path, digest and signature never authorize, qualify or restrict a harness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualifiedExecutable {
    /// Absolute resolved path of the harness executable.
    pub path: PathBuf,
    /// Lowercase hex SHA-256 recorded for the legacy file; never checked.
    pub sha256: String,
    /// Human version label recorded in legacy configuration.
    pub version: String,
    /// Legacy: root hook context injection declared for this build; read only to
    /// derive the harness policy when no `harnesses` entry exists.
    pub inject: bool,
    /// Legacy: the harness's message carrier declared for this build; read only
    /// to derive the harness policy when no `harnesses` entry exists.
    pub message: bool,
    /// Optional legacy vendor signing identity, ignored (see [`VendorSignature`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<VendorSignature>,
}

/// Legacy migration input: one native store entry of the retired static trust.
///
/// A configuration written for it still loads. It authorizes nothing: no store
/// is allowed or refused because of it. Its only effects are the harness policy
/// derived from it when no `[[adapters.harnesses]]` entry exists, and the
/// namespace label an address of exactly this store keeps, so addresses of
/// existing journals and consumers stay stable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    /// The `native_store_namespace` component of addresses in this store.
    pub namespace: String,
    /// Harness product of the store.
    pub harness: Harness,
    /// Absolute store directory (`CODEX_HOME`, Claude config directory); only a
    /// namespace label, never an allowlist entry.
    pub store: PathBuf,
    /// Legacy executable entries; only their capability flags are read.
    pub executables: Vec<QualifiedExecutable>,
}

/// Harness-level policy (the harness *profile*): which native harness product
/// this daemon serves, the default `native_store_namespace` of its addresses, the
/// capabilities its bindings carry and, for a harness Bridge ships no code for,
/// where its store lives and how its children are addressed. It names no store
/// path and no executable: a fresh session of the harness in any canonical
/// owner-only store registers from its genuine lifecycle hook. A profile only
/// says where to look; every kernel check of the registry still applies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessPolicy {
    /// The harness product: `Codex`, `ClaudeCode`, `OpenCode` (historical
    /// spellings of the built-in harnesses) or any other canonical identifier.
    pub harness: Harness,
    /// Default `native_store_namespace` component of this harness's addresses.
    pub namespace: String,
    /// Root hook context injection is supported for this harness.
    pub inject: bool,
    /// The harness's message carrier is supported.
    pub message: bool,
    /// Case-insensitive substrings of the harness process's resolved executable
    /// path that positively mark it as this product. Empty means the product name
    /// (`codex`, `claude` or `opencode`) of a built-in harness, else the harness
    /// identifier. An unrelated ancestor (a terminal, a build tool, a generic
    /// wrapper) matches none and is never a harness. Best-effort identification,
    /// not authentication.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub executable_markers: Vec<String>,
    /// Environment variable of the harness process that names its store; read
    /// from that process's own environment. Only for a harness that is not
    /// built in (whose store rule is fixed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_env: Option<String>,
    /// Store relative to the harness process's own `$HOME`, used when
    /// `store_env` is unset or absent. Only for a harness that is not built in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_home: Option<PathBuf>,
    /// How a child actor (an event with an `agent_id`) is addressed. Only for a
    /// harness that is not built in; absent means [`ChildAddress::Shared`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_address: Option<ChildAddress>,
    /// Accepted caller proofs ([`CallerProof`]); empty means the harness
    /// default ([`HarnessPolicy::caller_proofs`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub caller_proof: Vec<CallerProof>,
}

/// How an MCP call that reached Bridge is joined to the protected `PreToolUse`
/// record a hook of the same harness incarnation made for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CallerProof {
    /// Claude Code `_meta["claudecode/toolUseId"]`.
    ClaudeMeta,
    /// Codex `_meta.threadId` + `_meta.callId` + `x-codex-turn-metadata`.
    CodexMeta,
    /// OpenCode plugin-stamped `_meta` session and call identifiers.
    OpencodeMeta,
    /// A single-use token the daemon issues at the `PreToolUse` hook of a Bridge
    /// root tool call and the hook writes into the call's input
    /// (`hookSpecificOutput.updatedInput`); independent of host `_meta`.
    HookToken,
}

/// How the child actors of a harness are addressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChildAddress {
    /// A child acts inside its root session's address and never owns it: its
    /// events never make the address idle (Claude Code subagents).
    Shared,
    /// A child has its own address and owns it (Codex child threads).
    Own,
}

impl HarnessPolicy {
    /// The marker used when `executable_markers` is empty: the product name of
    /// a built-in harness, else the harness identifier.
    fn default_marker(&self) -> &str {
        match self.harness {
            Harness::CODEX => "codex",
            Harness::CLAUDE_CODE => "claude",
            Harness::OPENCODE => "opencode",
            _ => self.harness.as_str(),
        }
    }

    /// Effective child addressing: fixed for the built-in harnesses (Claude
    /// children share the root address; Codex threads and OpenCode sessions have
    /// their own), configured or shared for any other harness.
    pub fn child_address(&self) -> ChildAddress {
        match self.harness {
            Harness::CLAUDE_CODE => ChildAddress::Shared,
            Harness::CODEX | Harness::OPENCODE => ChildAddress::Own,
            _ => self.child_address.unwrap_or(ChildAddress::Shared),
        }
    }

    /// Effective accepted caller proofs: the configured list, else the harness
    /// default (the built-in `_meta` contract of a built-in harness, the hook
    /// token for any other harness).
    pub fn caller_proofs(&self) -> Vec<CallerProof> {
        if !self.caller_proof.is_empty() {
            return self.caller_proof.clone();
        }
        vec![self.native_meta_proof().unwrap_or(CallerProof::HookToken)]
    }

    /// The `_meta` contract a built-in harness's host presents, if any.
    fn native_meta_proof(&self) -> Option<CallerProof> {
        match self.harness {
            Harness::CODEX => Some(CallerProof::CodexMeta),
            Harness::CLAUDE_CODE => Some(CallerProof::ClaudeMeta),
            Harness::OPENCODE => Some(CallerProof::OpencodeMeta),
            _ => None,
        }
    }

    /// Whether this profile accepts `proof`.
    pub fn accepts(&self, proof: CallerProof) -> bool {
        self.caller_proofs().contains(&proof)
    }

    /// Checks the profile fields that only a harness without built-in code may
    /// carry: a built-in harness has a fixed store rule and child addressing; any
    /// other harness needs a store rule (`store_env` and/or a relative,
    /// `..`-free `store_home`).
    ///
    /// # Errors
    ///
    /// The violated rule, naming the harness.
    fn validate_profile(&self) -> Result<(), String> {
        let id = self.harness.as_str();
        if let Some(foreign) = self.caller_proof.iter().find(|proof| {
            **proof != CallerProof::HookToken && Some(**proof) != self.native_meta_proof()
        }) {
            return Err(format!(
                "{id}: caller_proof {foreign:?} is another host's _meta contract"
            ));
        }
        if self.harness.is_built_in() {
            if self.store_env.is_some() || self.store_home.is_some() || self.child_address.is_some()
            {
                return Err(format!(
                    "{id}: store_env, store_home and child_address are fixed for a built-in harness"
                ));
            }
            return Ok(());
        }
        if let Some(variable) = &self.store_env {
            let valid = !variable.is_empty()
                && variable.len() <= 128
                && variable
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
                && !variable.as_bytes()[0].is_ascii_digit();
            if !valid {
                return Err(format!(
                    "{id}: store_env is not an environment variable name"
                ));
            }
        }
        if let Some(relative) = &self.store_home {
            let valid = !relative.as_os_str().is_empty()
                && relative
                    .components()
                    .all(|part| matches!(part, std::path::Component::Normal(_)));
            if !valid {
                return Err(format!(
                    "{id}: store_home must be a relative path without `.` or `..`"
                ));
            }
        }
        if self.store_env.is_none() && self.store_home.is_none() {
            return Err(format!("{id}: a profile needs store_env or store_home"));
        }
        Ok(())
    }
}

/// Registry configuration, normally the `[adapters]` table of the daemon
/// configuration (operator-owned).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryConfig {
    /// `host_id` component of every address this daemon attests.
    pub host_id: String,
    /// Experimental probing of replacement processes for ended MESSAGE endpoints.
    #[serde(default, skip_serializing_if = "is_false")]
    pub native_discovery: bool,
    /// Harness-level policies; empty together with empty `profiles` serves no
    /// native harness.
    #[serde(default)]
    pub harnesses: Vec<HarnessPolicy>,
    /// Legacy migration input (see [`Profile`]); authorizes nothing.
    #[serde(default)]
    pub profiles: Vec<Profile>,
    /// Executables allowed between a peer and its harness (shells that
    /// launch hook commands). The peer's own executable is not checked.
    #[serde(default = "default_intermediates")]
    pub intermediates: Vec<PathBuf>,
    /// Largest age of a joinable call record, in milliseconds.
    #[serde(default = "default_call_age")]
    pub max_call_age_ms: u64,
    /// Bridge-owned relay builds (for example the restricted MCP's root
    /// daemon) that may redeem sealed caller proofs. Empty: redemption
    /// always refuses.
    #[serde(default)]
    pub relays: Vec<RelayExecutable>,
    /// Optional generic backend audiences; absent preserves legacy deployments.
    #[serde(default)]
    pub audiences: Vec<BackendAudience>,
    /// Same-UID Run reader identities and exact executable builds for B1 lookups.
    #[serde(default)]
    pub run_readers: Vec<RunReader>,
    /// Explicit producer/server/tool mapping for managed native calls.
    #[serde(default)]
    pub managed_tools: Vec<ManagedTools>,
    /// Explicit authenticated Run receipt and owner v2 routes; empty disables B2.
    #[serde(default)]
    pub owner_v2_routes: Vec<ManagedOwnerRoute>,
    /// Parse-only legacy input: how many `[[adapters.owner_relays]]` entries a
    /// configuration written for the removed owner path and SHA-256 allowlist
    /// carries. The entries themselves are discarded unread: they authorize
    /// nothing, join no digest cache and play no part in owner admission; the
    /// count only lets [`Registry::migration_notes`] report them as
    /// `legacy_owner_relays_ignored`. Never serialized and not a current setting.
    #[doc(hidden)]
    #[serde(
        default,
        rename = "owner_relays",
        deserialize_with = "count_legacy_entries",
        skip_serializing
    )]
    pub legacy_owner_relays: usize,
}

/// Prefix of the migration note that reports an ignored legacy `owner_relays`
/// table: the daemon log event and the `bridge doctor` check
/// `legacy_owner_relays_ignored` are derived from it. Profile notes carry no
/// prefix and keep their established event and check names.
pub const LEGACY_OWNER_RELAYS_PREFIX: &str = "legacy_owner_relays_ignored: ";

/// Deserializes a legacy list setting into its entry count, discarding every
/// entry unread (whatever its shape): the parse-only half of a retired setting.
fn count_legacy_entries<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<usize, D::Error> {
    Vec::<serde::de::IgnoredAny>::deserialize(deserializer).map(|entries| entries.len())
}

impl RegistryConfig {
    /// The effective harness-level policies and the notes of what was migrated
    /// or ignored from legacy `profiles` and `owner_relays`, exactly as
    /// [`Registry::new`] derives them, without building a registry (no file is
    /// read). Used by the operator checks.
    ///
    /// # Errors
    ///
    /// An invalid namespace, two policies for one harness, `harnesses` together
    /// with legacy `profiles`, or legacy profiles of one harness naming more than
    /// one distinct namespace.
    pub fn harness_policies(&self) -> Result<(Vec<HarnessPolicy>, Vec<String>), String> {
        Registry::derive_policies(self)
    }
}

/// One relay build allowed to redeem sealed caller proofs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayExecutable {
    /// Absolute resolved executable path of the relay process.
    pub path: PathBuf,
    /// Lowercase hex SHA-256 of the qualified relay build.
    pub sha256: String,
}

/// One generic detached backend audience, scoped to an authenticated producer.
/// Names have no product meaning. Kernel peer ownership and this exact warmed
/// executable build must match before invocation facts are consumed/disclosed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendAudience {
    /// Opaque configured audience name, nonempty and bounded to native ID limits.
    pub name: String,
    /// Stable authenticated core producer identity, independent of token rotation.
    pub producer: String,
    /// Exact backend executable path and qualified loaded-build digest.
    pub executable: RelayExecutable,
}

/// A configured Run reader, scoped to one original producer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunReader {
    /// Producer whose observations this reader may inspect.
    pub producer: String,
    /// Reader identity authenticated by a distinct producer credential.
    pub reader: String,
    /// Exact trusted reader executable and build.
    pub executable: RelayExecutable,
}

/// An out-of-band pinned Run and Pool route for managed owner v2 custody.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedOwnerRoute {
    /// Authenticated producer allowed to publish under this route.
    pub producer: String,
    /// Existing configured consumer audience for this producer.
    pub audience: String,
    /// Exact producer scopes authorized to occupy effect keys on this route.
    #[serde(default)]
    pub producer_scopes: Vec<String>,
    /// Owned slash-terminated namespaces for dynamic descendant scopes.
    #[serde(default)]
    pub producer_scope_prefixes: Vec<String>,
    /// Canonical Run home containing the separately protected receipt socket.
    pub run_home: PathBuf,
    /// Exact Run store, route and worker UID.
    pub run_route: bridge_protocol::managed_owner::RouteV1,
    /// Exact Pool receipt-reader grant route and worker UID.
    pub pool_route: bridge_protocol::managed_owner::RouteV1,
    /// Exact local Bridge store, route and worker UID.
    pub bridge_route: bridge_protocol::managed_owner::RouteV1,
    /// Exact configured Run server and owner executable build.
    pub run_executable: RelayExecutable,
}

/// All route components are strings or integers with reflexive equality.
impl Eq for ManagedOwnerRoute {}

/// A prefix has complete nonempty slash-separated segments, ends in `/` and
/// leaves space for at least one byte of an authorized descendant scope.
fn valid_owner_scope_prefix(prefix: &str) -> bool {
    prefix.len() < MAX_NATIVE_ID_BYTES
        && checked_id(prefix, "owner scope prefix").is_ok()
        && prefix.strip_suffix('/').is_some_and(|body| {
            !body.is_empty() && body.split('/').all(|segment| !segment.is_empty())
        })
}

/// A prefix authorizes only a nonempty descendant with no empty path segment.
fn owner_scope_prefix_matches(prefix: &str, scope: &str) -> bool {
    scope.strip_prefix(prefix).is_some_and(|suffix| {
        !suffix.is_empty() && suffix.split('/').all(|segment| !segment.is_empty())
    })
}

impl ManagedOwnerRoute {
    /// Checks the exact scope against this route's owned literals and prefixes.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn permits_scope(&self, scope: &str) -> bool {
        self.producer_scopes.iter().any(|entry| entry == scope)
            || self
                .producer_scope_prefixes
                .iter()
                .any(|prefix| owner_scope_prefix_matches(prefix, scope))
    }
}

/// Exact native MCP server and command names for one producer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedTools {
    /// Producer allowed to associate this native call.
    pub producer: String,
    /// Exact native MCP server name: Claude presents it raw, Codex as its
    /// `[A-Za-z0-9_]` segment.
    pub server: String,
    /// Exact command names accepted for this server.
    pub commands: Vec<String>,
    /// Exact trusted stdio frontend executable and loaded build.
    pub frontend: RelayExecutable,
}

/// Longest native tool name Codex presents without a hashed substitute.
const MAX_CODEX_TOOL_NAME_BYTES: usize = 128;

/// Codex's MCP name segment: every character outside `[A-Za-z0-9_]` becomes
/// `_` (codex-mcp `sanitize_responses_api_tool_name`).
fn codex_segment(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// A segment Codex joins without trimming, prefix elision or ambiguity.
fn plain_codex_segment(segment: &str) -> bool {
    !segment.is_empty()
        && !segment.starts_with('_')
        && !segment.ends_with('_')
        && !segment.contains("__")
}

/// A command Codex presents verbatim: already a segment fixed point and not
/// trimmed by the hook join.
fn plain_codex_command(command: &str) -> bool {
    !command.is_empty() && !command.starts_with('_') && codex_segment(command) == command
}

/// The exact native tool name `harness` presents for a configured server and
/// command; `None` when that harness has no unambiguous managed name.
///
/// Claude presents the raw server. Codex presents `mcp__` + seg(server) +
/// `__` + command and substitutes a hash for colliding or overlong names,
/// so only plain segments and fixed-point commands map to a name; anything
/// else is refused rather than guessed.
pub(crate) fn managed_tool_name(harness: Harness, server: &str, command: &str) -> Option<String> {
    if harness == Harness::CLAUDE_CODE {
        return Some(format!("mcp__{server}__{command}"));
    }
    if harness != Harness::CODEX {
        return None;
    }
    let segment = codex_segment(server);
    let name = format!("mcp__{segment}__{command}");
    (plain_codex_segment(&segment)
        && plain_codex_command(command)
        && name.len() <= MAX_CODEX_TOOL_NAME_BYTES)
        .then_some(name)
}

/// Lifetime of a sealed caller proof, in milliseconds.
pub const SEALED_PROOF_TTL_MS: u64 = 30_000;

/// Most sealed proofs outstanding at once; sealing refuses beyond it.
const MAX_SEALED: usize = 1_024;

/// One outstanding sealed proof.
#[derive(Debug, Clone)]
struct Sealed {
    /// The caller facts fixed at issue time.
    caller: VerifiedCaller,
    /// Canonical address of the caller's binding.
    binding: String,
    /// Harness incarnation of the issuing frontend.
    harness: (u32, u64),
    /// Expiry (Unix epoch ms).
    expires_ms: u64,
    /// Original source-use identity, unchanged through sealing.
    source_use_key: String,
    /// Original protected native per-call identifier.
    native_call_id: String,
    /// Positive native host-call classification retained through sealing.
    tool_name: Option<String>,
}

impl Sealed {
    /// Bounds v1 use to both the original protected observation lifetime and
    /// the legacy transfer proof lifetime. Sealing never renews native evidence;
    /// legacy redemption independently retains its established proof expiry.
    fn source_expires_at_ms(&self, max_call_age_ms: u64) -> u64 {
        self.expires_ms
            .min(self.caller.observed_at_ms().saturating_add(max_call_age_ms))
    }
}

/// Shells that may sit between a harness and its hook command.
fn default_intermediates() -> Vec<PathBuf> {
    [
        "/bin/sh",
        "/bin/bash",
        "/bin/zsh",
        "/bin/dash",
        "/usr/bin/env",
    ]
    .iter()
    .map(PathBuf::from)
    .collect()
}

/// Serde default for [`RegistryConfig::max_call_age_ms`].
fn default_call_age() -> u64 {
    DEFAULT_MAX_CALL_AGE_MS
}

/// Why caller or hook correlation refused. Every variant fails closed:
/// nothing is attested, drained, routed or redirected to a parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CorrelationError {
    /// No attestation provider is configured (the root ingress default).
    Unattested,
    /// No trusted record or binding exists for the presented identifier.
    Missing(String),
    /// The identifier was already consumed or matches several identical
    /// records; a replay or an ambiguous join refuses.
    Duplicate(String),
    /// The record predates the current epoch or is too old.
    Stale(String),
    /// Records, binding or presented fields disagree.
    Conflicting(String),
    /// The presented material is not caller evidence (not a hook of a
    /// marked harness process of a served policy, wrong user, model arguments,
    /// foreign fields).
    NotEvidence(String),
    /// The registry could not be reached or answered malformed data.
    Unavailable(String),
}

impl CorrelationError {
    /// Stable machine-readable class name, also used on the wire.
    pub fn class(&self) -> &'static str {
        match self {
            CorrelationError::Unattested => "caller_unattested",
            CorrelationError::Missing(_) => "missing",
            CorrelationError::Duplicate(_) => "duplicate",
            CorrelationError::Stale(_) => "stale",
            CorrelationError::Conflicting(_) => "conflicting",
            CorrelationError::NotEvidence(_) => "not_evidence",
            CorrelationError::Unavailable(_) => "unavailable",
        }
    }

    /// The detail text (empty for [`CorrelationError::Unattested`]).
    pub fn detail(&self) -> &str {
        match self {
            CorrelationError::Unattested => "",
            CorrelationError::Missing(detail)
            | CorrelationError::Duplicate(detail)
            | CorrelationError::Stale(detail)
            | CorrelationError::Conflicting(detail)
            | CorrelationError::NotEvidence(detail)
            | CorrelationError::Unavailable(detail) => detail,
        }
    }

    /// Rebuilds an error from its wire class and detail; an unknown class
    /// becomes [`CorrelationError::Unavailable`].
    pub(crate) fn from_wire(class: &str, detail: String) -> Self {
        match class {
            "caller_unattested" => CorrelationError::Unattested,
            "missing" => CorrelationError::Missing(detail),
            "duplicate" => CorrelationError::Duplicate(detail),
            "stale" => CorrelationError::Stale(detail),
            "conflicting" => CorrelationError::Conflicting(detail),
            "not_evidence" => CorrelationError::NotEvidence(detail),
            _ => CorrelationError::Unavailable(format!("{class}: {detail}")),
        }
    }
}

impl std::fmt::Display for CorrelationError {
    /// Renders `class: detail`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.class(), self.detail())
    }
}

impl std::error::Error for CorrelationError {}

/// Role of an actor within its native session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorRole {
    /// The addressed session's own context (Claude root, Codex thread).
    Root,
    /// A child context: a Claude subagent sharing the root session id, or
    /// a Codex child thread (which has its own address).
    Child,
}

/// Which protected correlation produced a [`VerifiedCaller`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallerChannel {
    /// Claude `claudecode/toolUseId` joined to one `PreToolUse` hook record.
    ClaudeToolUse,
    /// Codex `_meta.threadId` + `_meta.callId` joined to one `PreToolUse`
    /// hook record of the same thread.
    CodexCall,
    /// Trusted OpenCode Bridge plugin context joined to its exact native hook call.
    #[serde(rename = "opencode_call")]
    OpenCodeCall,
    /// A single-use hook token ([`CallerProof::HookToken`]) joined to its exact
    /// `PreToolUse` record.
    HookToken,
}

/// Protected native MCP request metadata presented for caller attestation.
///
/// Only the harness-owned `_meta` fields of the actual MCP `tools/call`
/// request: Claude's `claudecode/toolUseId`, or Codex's `threadId` and
/// `callId` together with its `x-codex-turn-metadata` object. Model
/// arguments, display names, cwd, environment and caller-asserted actors
/// have no field here. Build the native variants only with
/// [`PresentedMeta::from_mcp_meta`] on the `_meta` object the MCP framework
/// separated from arguments.
///
/// Field provenance: Claude `claudecode/toolUseId` and the Codex keys
/// `threadId`, `callId` and `x-codex-turn-metadata` (with `thread_id`
/// inside) are the top-level `_meta` keys captured from real Claude Code
/// 2.1.294 and Codex 0.162.0-alpha.17.2 MCP `tools/call` requests during
/// reconnaissance. That the Codex `callId` equals the same call's
/// `PreToolUse` hook `tool_use_id` was observed only on the build the
/// Root's native Q3 run exercised; it is not a general guarantee, and on a
/// build where it does not hold the join finds no record and refuses.
///
/// [`PresentedMeta::Sealed`] is not native metadata: it is Bridge-owned
/// enrichment, a registry-issued single-use proof forwarded by a
/// harness-launched frontend to a relay process (see
/// [`crate::client::RegistryAttestor::attest_sealed`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "host", rename_all = "snake_case")]
pub enum PresentedMeta {
    /// Claude Code request metadata.
    Claude {
        /// `_meta["claudecode/toolUseId"]`.
        tool_use_id: String,
    },
    /// Codex request metadata.
    Codex {
        /// `_meta.threadId`: the calling thread (root or child).
        thread_id: String,
        /// `_meta.callId`: the per-call identifier.
        call_id: String,
    },
    /// Native context carried by the first-party OpenCode Bridge plugin only.
    /// Ordinary OpenCode MCP session metadata alone is not a complete contract.
    #[serde(rename = "opencode")]
    OpenCode {
        /// Native ToolContext.sessionID, independent of model arguments.
        session_id: String,
        /// Native ToolContext.id joined to the plugin's protected PreToolUse record.
        call_id: String,
    },
    /// A sealed proof issued by the registry for an already attested
    /// caller; redeemable once, only by a configured relay executable.
    Sealed {
        /// The opaque proof text.
        proof: SealedProof,
    },
    /// A single-use hook token the frontend took out of the call's arguments
    /// (see [`CallerProof::HookToken`]); it names one protected `PreToolUse`
    /// record and still needs the presenting process's own kernel ancestry.
    HookToken {
        /// The opaque token text.
        token: CallToken,
    },
}

/// An opaque, unguessable, single-use hook token issued for one protected
/// `PreToolUse` record. It carries no caller facts; `Debug` never prints it and
/// the registry keeps only its SHA-256.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CallToken(String);

impl CallToken {
    /// Wraps token text received from a hook reply or an MCP argument; validity
    /// is decided only by the registry join.
    pub fn from_wire(text: impl Into<String>) -> Self {
        CallToken(text.into())
    }

    /// The token text (treat as a secret; never log).
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for CallToken {
    /// Prints a placeholder instead of the token.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CallToken(<redacted>)")
    }
}

/// The MCP argument a hook token travels in: the `PreToolUse` reply adds it to
/// the call's input and the restricted frontend removes it before anything else
/// reads the arguments.
pub const CALL_TOKEN_ARGUMENT: &str = "bridge_call_token";

/// Whether `tool_name` is a Bridge root tool call in the native MCP grammar
/// (`mcp__<server>__bridge_me|bridge_send|bridge_status`), the only calls a
/// hook token is issued for, so no other MCP server ever receives one.
fn is_bridge_root_tool(tool_name: &str) -> bool {
    tool_name.starts_with("mcp__")
        && ["__bridge_me", "__bridge_send", "__bridge_status"]
            .iter()
            .any(|suffix| tool_name.ends_with(suffix))
}

/// An opaque, unguessable, single-use caller proof issued by the registry.
///
/// It carries no caller facts: redeeming it returns exactly the facts the
/// registry stored at issue time, once, to a configured relay process
/// within a short lifetime. `Debug` never prints the value.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SealedProof(String);

impl SealedProof {
    /// Wraps proof text received from a frontend over a relay's own
    /// transport; validity is decided only by redemption.
    pub fn from_wire(text: impl Into<String>) -> Self {
        SealedProof(text.into())
    }

    /// The proof text to forward (treat as a secret; never log).
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SealedProof {
    /// Prints a placeholder instead of the proof.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SealedProof(<redacted>)")
    }
}

impl PresentedMeta {
    /// Parses exactly one complete supported host contract from an MCP
    /// request `_meta` object.
    ///
    /// Codex needs `threadId`, `callId` and an `x-codex-turn-metadata`
    /// object; Claude needs `claudecode/toolUseId`. Fields of both hosts at
    /// once, a lone partial contract, or an invalid identifier refuse as
    /// [`CorrelationError::NotEvidence`]. Other `_meta` keys are ignored.
    pub fn from_mcp_meta(
        meta: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<Self, CorrelationError> {
        let codex = ["x-codex-turn-metadata", "threadId", "callId"]
            .iter()
            .any(|field| meta.contains_key(*field));
        let claude = meta.contains_key("claudecode/toolUseId");
        let opencode = ["ai.opencode/sessionID", "ai.agent_bridge/toolCallID"]
            .iter()
            .any(|key| meta.contains_key(*key));
        let field = |name: &str| -> Result<String, CorrelationError> {
            let value = meta
                .get(name)
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| CorrelationError::NotEvidence(format!("_meta {name} missing")))?;
            checked_id(value, name).map_err(CorrelationError::NotEvidence)
        };
        match (codex, claude, opencode) {
            (true, false, false) => {
                let Some(turn) = meta
                    .get("x-codex-turn-metadata")
                    .and_then(serde_json::Value::as_object)
                else {
                    return Err(CorrelationError::NotEvidence(
                        "_meta x-codex-turn-metadata object missing".into(),
                    ));
                };
                let thread_id = field("threadId")?;
                // The turn metadata names the same thread when it names one.
                if turn
                    .get("thread_id")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|turn_thread| turn_thread != thread_id)
                {
                    return Err(CorrelationError::Conflicting(
                        "_meta threadId differs from the turn metadata thread".into(),
                    ));
                }
                Ok(PresentedMeta::Codex {
                    thread_id,
                    call_id: field("callId")?,
                })
            }
            (false, true, false) => Ok(PresentedMeta::Claude {
                tool_use_id: field("claudecode/toolUseId")?,
            }),
            (false, false, true) => Ok(PresentedMeta::OpenCode {
                session_id: field("ai.opencode/sessionID")?,
                call_id: field("ai.agent_bridge/toolCallID")?,
            }),
            _ => Err(CorrelationError::NotEvidence(
                "_meta does not carry exactly one supported host contract".into(),
            )),
        }
    }

    /// Presents a sealed proof received from a frontend.
    pub fn sealed(proof: SealedProof) -> Self {
        PresentedMeta::Sealed { proof }
    }

    /// The per-call identifier, harness and caller channel of native metadata;
    /// `None` for a sealed proof.
    fn native(&self) -> Option<(&str, Harness, CallerChannel)> {
        match self {
            PresentedMeta::Claude { tool_use_id } => Some((
                tool_use_id,
                Harness::CLAUDE_CODE,
                CallerChannel::ClaudeToolUse,
            )),
            PresentedMeta::Codex { call_id, .. } => {
                Some((call_id, Harness::CODEX, CallerChannel::CodexCall))
            }
            PresentedMeta::OpenCode { call_id, .. } => {
                Some((call_id, Harness::OPENCODE, CallerChannel::OpenCodeCall))
            }
            PresentedMeta::Sealed { .. } | PresentedMeta::HookToken { .. } => None,
        }
    }
}

/// The verified actual caller of one native MCP request.
///
/// The `bridge-root-caller` provider ABI: `(address, role, native_id)` is
/// the full scope — two Claude subagents sharing a session id have the same
/// address but different `native_id`, and only a `Root` caller whose
/// native id is the address's own session may act on that address's
/// root-context data. Fields are private; production values come only from
/// the registry (through [`crate::client::RegistryAttestor`]). There is no
/// `Deserialize`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCaller {
    /// Exact native address of the session the caller acts in.
    address: NativeAddress,
    /// Root or child.
    role: ActorRole,
    /// Native actor id: Claude session id (root) or agent id (child);
    /// Codex thread id.
    native_id: String,
    /// Endpoint epoch of the binding the join was made under.
    epoch: u64,
    /// When the joined hook record was observed (Unix epoch ms).
    observed_at_ms: u64,
    /// Which correlation produced it.
    channel: CallerChannel,
    /// Whether it was obtained by redeeming a sealed proof in a relay
    /// process rather than directly by the harness-launched frontend.
    relayed: bool,
}

impl VerifiedCaller {
    /// Crate-internal constructor used by the registry and its client.
    pub(crate) fn new(
        address: NativeAddress,
        role: ActorRole,
        native_id: String,
        epoch: u64,
        observed_at_ms: u64,
        channel: CallerChannel,
    ) -> Self {
        VerifiedCaller {
            address,
            role,
            native_id,
            epoch,
            observed_at_ms,
            channel,
            relayed: false,
        }
    }

    /// The same caller marked as obtained through a relay redemption.
    pub(crate) fn into_relayed(mut self) -> Self {
        self.relayed = true;
        self
    }

    /// Whether this caller was obtained by redeeming a sealed proof.
    pub fn relayed(&self) -> bool {
        self.relayed
    }

    /// Explicit fixture constructor for consumer tests only; never
    /// compiled into production builds (feature `test-fixtures`).
    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn fixture(
        address: NativeAddress,
        role: ActorRole,
        native_id: impl Into<String>,
        epoch: u64,
        observed_at_ms: u64,
        channel: CallerChannel,
    ) -> Self {
        VerifiedCaller::new(
            address,
            role,
            native_id.into(),
            epoch,
            observed_at_ms,
            channel,
        )
    }

    /// The exact native address the caller acts in.
    pub fn address(&self) -> &NativeAddress {
        &self.address
    }

    /// Root or child.
    pub fn role(&self) -> ActorRole {
        self.role
    }

    /// The caller's native actor id.
    pub fn native_id(&self) -> &str {
        &self.native_id
    }

    /// Endpoint epoch of the binding at join time.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Observation time of the joined hook record (Unix epoch ms).
    pub fn observed_at_ms(&self) -> u64 {
        self.observed_at_ms
    }

    /// Which correlation produced this caller.
    pub fn channel(&self) -> CallerChannel {
        self.channel
    }

    /// Whether the caller is the addressed actor itself (its native id is
    /// the address's own session id) and may read, drain or acknowledge
    /// that address's data. A Claude subagent sharing the root session id
    /// never may; a Codex child thread may act on its own thread address.
    pub fn may_act_as_address(&self) -> bool {
        self.native_id == self.address.native_session_id
    }
}

/// The root-caller attestation provider consumed by the restricted MCP.
///
/// Implementations must authenticate the actual calling actor from the
/// presented protected metadata *and* the provider's own protected
/// evidence; `now_ms` is the consumer's clock for its own freshness bound.
pub trait CallerAttestor: Send + Sync {
    /// Attests the caller of one MCP request, or refuses.
    fn attest(&self, meta: &PresentedMeta, now_ms: u64)
    -> Result<VerifiedCaller, CorrelationError>;
}

/// The fail-closed default provider: every call refuses as
/// [`CorrelationError::Unattested`]. Root ingress without a configured
/// provider uses this; no configured-address fallback exists.
#[derive(Debug, Clone, Copy, Default)]
pub struct Unattested;

impl CallerAttestor for Unattested {
    /// Always refuses with `caller_unattested`.
    fn attest(
        &self,
        _meta: &PresentedMeta,
        _now_ms: u64,
    ) -> Result<VerifiedCaller, CorrelationError> {
        Err(CorrelationError::Unattested)
    }
}

/// Native hook event names this registry understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookKind {
    /// OpenCode observed activity; never a context drain or caller record.
    OpenCodeActivity,
    /// OpenCode lost its lifecycle feed; readiness is explicitly unknown.
    OpenCodeUnknown,
    /// Session started, resumed, cleared or compacted.
    SessionStart,
    /// A user prompt was submitted (natural context point).
    UserPromptSubmit,
    /// A tool call is about to run.
    PreToolUse,
    /// A tool call finished (natural context point).
    PostToolUse,
    /// A tool call failed.
    PostToolUseFailure,
    /// The harness asks the user for a permission decision.
    PermissionRequest,
    /// A harness notification (permission or idle prompts).
    Notification,
    /// The root turn ended; the session is idle.
    Stop,
    /// A child context ended.
    SubagentStop,
    /// The session ended.
    SessionEnd,
}

impl HookKind {
    /// Parses the native `hook_event_name`.
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "OpenCodeActivity" => HookKind::OpenCodeActivity,
            "OpenCodeUnknown" => HookKind::OpenCodeUnknown,
            "SessionStart" => HookKind::SessionStart,
            "UserPromptSubmit" => HookKind::UserPromptSubmit,
            "PreToolUse" => HookKind::PreToolUse,
            "PostToolUse" => HookKind::PostToolUse,
            "PostToolUseFailure" => HookKind::PostToolUseFailure,
            "PermissionRequest" => HookKind::PermissionRequest,
            "Notification" => HookKind::Notification,
            "Stop" => HookKind::Stop,
            "SubagentStop" => HookKind::SubagentStop,
            "SessionEnd" => HookKind::SessionEnd,
            _ => return None,
        })
    }

    /// The native name, for hook output and proof references.
    pub fn as_str(self) -> &'static str {
        match self {
            HookKind::OpenCodeActivity => "OpenCodeActivity",
            HookKind::OpenCodeUnknown => "OpenCodeUnknown",
            HookKind::SessionStart => "SessionStart",
            HookKind::UserPromptSubmit => "UserPromptSubmit",
            HookKind::PreToolUse => "PreToolUse",
            HookKind::PostToolUse => "PostToolUse",
            HookKind::PostToolUseFailure => "PostToolUseFailure",
            HookKind::PermissionRequest => "PermissionRequest",
            HookKind::Notification => "Notification",
            HookKind::Stop => "Stop",
            HookKind::SubagentStop => "SubagentStop",
            HookKind::SessionEnd => "SessionEnd",
        }
    }

    /// Whether this event is a natural context point where queued inject
    /// events may be handed to the model.
    pub fn is_context_point(self) -> bool {
        matches!(self, HookKind::PostToolUse | HookKind::UserPromptSubmit)
    }
}

/// The parsed, bounded fields of one native hook payload.
///
/// Unknown fields (tool input/output, prompts, cwd) are ignored and never
/// retained; duplicate known keys refuse.
#[derive(Debug, Clone, Deserialize)]
pub struct HookPayload {
    /// Native event name.
    pub hook_event_name: String,
    /// Root session id (Claude) or root thread id (Codex).
    pub session_id: String,
    /// Child actor id when the event comes from a child context.
    #[serde(default)]
    pub agent_id: Option<String>,
    /// Per-call id of tool events.
    #[serde(default)]
    pub tool_use_id: Option<String>,
    /// Tool name of tool events.
    #[serde(default)]
    pub tool_name: Option<String>,
    /// Claude notification type (`permission_prompt`, `idle_prompt`, ...).
    #[serde(default)]
    pub notification_type: Option<String>,
    /// Native transcript file of the session.
    #[serde(default)]
    pub transcript_path: Option<String>,
    /// Claude `SessionStart` source (`startup`, `resume`, `clear`,
    /// `compact`); `compact` can fire in the middle of a turn, so it is not
    /// evidence that the root is idle.
    #[serde(default)]
    pub source: Option<String>,
}

/// What the registry decided about one admitted hook event.
#[derive(Debug, Clone)]
pub struct HookAdmission {
    /// The parsed event kind.
    pub kind: HookKind,
    /// The address whose binding the event belongs to.
    pub address: NativeAddress,
    /// The actor that fired the hook.
    pub role: ActorRole,
    /// Its native id.
    pub native_id: String,
    /// Binding attestation for core when it changed (new epoch, new
    /// capabilities); the server forwards it to `observe_binding`.
    pub renewed: Option<Attestation>,
    /// At a context point of the addressed root actor with qualified
    /// inject: the attestation under which the hook may drain.
    pub drain: Option<Attestation>,
    /// At the `PreToolUse` of a Bridge root tool call of a harness whose profile
    /// accepts [`CallerProof::HookToken`]: the token the hook writes into the
    /// call's input.
    pub token: Option<CallToken>,
}

/// A native socket's verified physical process and the hook requirement inherited
/// from the address it serves. This evidence is only for MESSAGE delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiscoveredPeer {
    /// Frozen Linux socket-owner identity.
    incarnation: os::attempt::KernelIncarnation,
    /// Whether an ordinary hook cannot renew this address without managed ancestry.
    requires_managed_ancestry: bool,
}

/// One binding of an address to a harness incarnation. Only daemon-verified
/// facts are persisted privately; fresh OS/build validation is required on load.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    /// The bound address.
    address: NativeAddress,
    /// Harness incarnation `(pid, start_time)`.
    harness: (u32, u64),
    /// Full Linux identity captured by a new hook; old journal rows have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    managed_incarnation: Option<os::attempt::KernelIncarnation>,
    /// Linux boot UUID and birth tick for ordinary bindings. Legacy journal rows store only seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    birth: Option<(String, u64)>,
    /// Monotonic endpoint epoch.
    epoch: u64,
    /// Current capabilities of this binding (a carrier may withdraw message
    /// on positive runtime disablement, and restore it only up to
    /// `qualified`).
    capabilities: Capabilities,
    /// The capabilities the harness policy grants at renewal (minus host-level
    /// unsupported paths); never exceeded.
    qualified: Capabilities,
    /// Label of the policy the binding was made under, for proof references.
    version: String,
    /// Owner-session lifecycle from the latest hook; a new or renewed
    /// binding starts [`Lifecycle::Unknown`] and leaves it only on a
    /// positive owner-actor observation ([`next_lifecycle`]).
    lifecycle: Lifecycle,
    /// Session transcript inside the harness store, when reported.
    transcript: Option<PathBuf>,
    /// Harness store of the binding (the harness process's own, a process fact).
    store: PathBuf,
    /// Harness executable of the binding, as the verified process runs it (a
    /// process fact, never an allowlist entry).
    executable: PathBuf,
    /// MESSAGE-only native rediscovery. Remains retired to every hook/caller path
    /// until the successor presents its own verified hook.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    discovered: Option<DiscoveredPeer>,
    /// Set by the root's `SessionEnd`, and by an OpenCode child's own
    /// `SessionEnd` (its own address ended); normal recipient and caller
    /// authority stays refused until a renewal.
    retired: bool,
    /// Positive pre-end Desktop owner idleness, granting only native MESSAGE
    /// candidate eligibility. Missing legacy facts keep tombstones held. Old
    /// binaries reject this field when true rather than restore authority;
    /// false is omitted so ineligible rows retain their prior journal shape.
    #[serde(default, skip_serializing_if = "is_false")]
    desktop_idle_message: bool,
    /// Retained transcript device/inode at the positive end observation;
    /// replacement or movement out of sessions revokes message eligibility.
    /// Missing values read as None and are omitted when writing old-shaped rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    desktop_idle_transcript: Option<(u64, u64)>,
    /// Positive-idle proof bound to the exact stable transcript. Desktop routes
    /// use it for the MESSAGE-only gateway; a retired Linux managed-server
    /// binding may retain it only after its own previously idle SessionEnd.
    /// The latter is never a Desktop gateway proof. Missing old facts grant no
    /// new authority; renewal and non-idle observations clear the proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wake: Option<WakeProof>,
    /// Journal compatibility only: a row written by the removed vendor-signature
    /// verification of a route whose build was not yet proven. It is never
    /// written (always false) and a row carrying `true` is dropped on restore,
    /// because it was never proven; the harness's own next hook registers the
    /// address afresh. Absent in journals of other builds; omitted when false.
    #[serde(default, skip_serializing_if = "is_false")]
    pending: bool,
    /// OpenCode only: the actor whose own hooks feed this address (`Root`, or
    /// `Child` for a subagent session, which is never a MESSAGE recipient),
    /// recorded at binding. `None` for every other harness (their rows keep
    /// their shape) and in OpenCode rows written by earlier builds: such a row
    /// is ambiguous, restored without MESSAGE until the address's own next hook
    /// renews it with the actor recorded. An earlier build refuses a journal
    /// carrying this field (rows deny unknown fields), like `wake`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    role: Option<ActorRole>,
    /// Set only on a session its harness's direct parent registered (see
    /// [`supervised`]); such a binding is kept apart and never journaled.
    #[serde(skip)]
    supervised: Option<supervised::Supervision>,
}

/// Hold reason for a fenced route awaiting its own native hook.
pub(crate) const WAIT_FOR_HOOK: &str = "waiting for replacement verified hook";

impl Binding {
    /// The producers a registered session accepts; a hook binding has no limit.
    fn accepted_producers(&self) -> Option<bridge_core::dispatch::AcceptedProducers> {
        self.supervised.as_ref().map(|own| own.producers.clone())
    }

    /// Strongest verified physical identity for recipient liveness and I/O.
    fn physical_peer(&self) -> Option<&os::attempt::KernelIncarnation> {
        self.discovered
            .as_ref()
            .map(|peer| &peer.incarnation)
            .or(self.managed_incarnation.as_ref())
    }

    /// Preserves the admission requirement across any number of physical replacements.
    #[cfg(target_os = "linux")]
    fn requires_managed_ancestry(&self) -> bool {
        self.managed_incarnation.is_some()
            || self
                .discovered
                .as_ref()
                .is_some_and(|peer| peer.requires_managed_ancestry)
    }

    /// Checks the strongest recorded identity, keeping unreadable observations fenced.
    fn incarnation_state(&self) -> os::IncarnationState {
        if let Some(identity) = self.physical_peer() {
            return os::attempt::incarnation_state(identity);
        }
        #[cfg(target_os = "linux")]
        if let Some((boot, tick)) = &self.birth {
            return os::birth_state(self.harness.0, boot, *tick);
        }
        os::incarnation_state(self.harness.0, self.harness.1)
    }

    /// Requires positive termination before transferring an address to another process.
    fn require_ended(&self) -> Result<(), CorrelationError> {
        match self.incarnation_state() {
            os::IncarnationState::Ended => Ok(()),
            os::IncarnationState::Live => Err(CorrelationError::Conflicting(
                "address has another live harness incarnation".into(),
            )),
            os::IncarnationState::Unknown => Err(CorrelationError::Unavailable(
                "prior kernel incarnation unavailable".into(),
            )),
        }
    }
}

/// Decides managed-hook renewal using the complete kernel identity. Historic
/// rows are unqualified and can only be renewed by a fresh observed hook.
fn managed_binding_decision(
    binding: Option<&Binding>,
    identity: &os::attempt::KernelIncarnation,
) -> Result<(bool, Option<u64>), CorrelationError> {
    let Some(binding) = binding else {
        return Ok((true, None));
    };
    if binding.physical_peer() == Some(identity) {
        return Ok((binding.retired || binding.pending, Some(binding.epoch)));
    }
    if binding.managed_incarnation.is_some() || binding.harness.0 != identity.pid {
        binding.require_ended()?;
    }
    Ok((true, Some(binding.epoch)))
}

/// Serde omission predicate for the private idle fact: false carries no new
/// authority and need not change legacy journal rows; true must persist.
fn is_false(value: &bool) -> bool {
    !*value
}

/// A verified native observation tuple: caller, actual harness incarnation,
/// protected native call ID and optional bounded host tool classification.
type NativeInspection = (VerifiedCaller, (u32, u64), String, Option<String>);

/// One `PreToolUse` call record.
#[derive(Debug, Clone)]
struct CallRecord {
    /// Harness incarnation that fired the hook.
    harness: (u32, u64),
    /// The original checked launch capture, never reconstructed later.
    #[cfg(target_os = "linux")]
    launch_observation: Option<os::attempt::LaunchObservation>,
    /// Canonical address of the actor's binding.
    address: String,
    /// Actor role.
    role: ActorRole,
    /// Actor native id.
    native_id: String,
    /// Binding epoch at observation.
    epoch: u64,
    /// Observation time (Unix epoch ms).
    observed_ms: u64,
    /// Whether a caller join already consumed it.
    consumed: bool,
    /// An exclusive registration claim is unresolved.
    claimed: bool,
    /// Bounded protected native tool classification, never producer meaning.
    tool_name: Option<String>,
    /// SHA-256 of the hook token issued for this record, if any.
    token_digest: Option<String>,
}

/// First checked root launch observation, including a failed capture. Later
/// hooks never repair a missing observation for this incarnation.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RootLaunch {
    /// Original full kernel incarnation, independent of PID reuse.
    incarnation: os::attempt::KernelIncarnation,
    /// Original direct environment capture, or permanent refusal for this issuer.
    observation: Option<os::attempt::LaunchObservation>,
    /// Binding epoch that the original root observation currently identifies.
    epoch: u64,
    /// A fresh root hook in this daemon proved the saved actor again.
    #[serde(skip)]
    armed: bool,
}

/// Proves the observed process was born strictly after this daemon issuer,
/// in the same boot, PID namespace and UID. Ambiguous equal ticks refuse.
#[cfg(target_os = "linux")]
fn root_started_after_issuer(
    issuer: Option<&os::attempt::KernelIncarnation>,
    process: &os::attempt::KernelIncarnation,
) -> bool {
    issuer.is_some_and(|issuer| {
        issuer.boot_id == process.boot_id
            && issuer.pid_namespace_inode == process.pid_namespace_inode
            && issuer.uid == process.uid
            && issuer.start_ticks < process.start_ticks
    })
}

/// Retains an original root fence while its exact process may still exist.
#[cfg(target_os = "linux")]
fn root_capture_may_be_live(root: &RootLaunch) -> bool {
    os::attempt::incarnation_state(&root.incarnation) != os::IncarnationState::Ended
}

/// The harness a peer belongs to.
#[derive(Debug, Clone)]
struct HarnessMatch {
    /// Harness incarnation.
    incarnation: (u32, u64),
    /// Full identity sampled with the selected ancestor's process facts.
    #[cfg(target_os = "linux")]
    kernel_incarnation: Option<os::attempt::KernelIncarnation>,
    /// Every managed ancestry edge has complete ordered kernel identity.
    #[cfg(target_os = "linux")]
    managed_ancestry: bool,
    /// The harness's own store, derived from its process environment and proven
    /// canonical, owned by this user and not writable by group or other.
    store: PathBuf,
    /// The resolved executable of the harness process (a process fact recorded
    /// for incarnation consistency, never an allowlist entry).
    executable: PathBuf,
    /// The harness-level policy of the matched harness kind.
    policy: HarnessPolicy,
    /// The connected peer's incarnation (PID, start second) at the proof.
    peer: (u32, u64),
    /// The peer's start tick at the proof, when both reads agreed.
    #[cfg(target_os = "linux")]
    peer_ticks: Option<u64>,
    /// The harness's start tick at the proof, when both reads agreed.
    #[cfg(target_os = "linux")]
    harness_ticks: Option<u64>,
}

impl HarnessMatch {
    /// Whether the peer and the harness proven by this match are still the
    /// same incarnations: the full kernel identity of the harness when it was
    /// sampled, else its start tick, and the peer's start tick (on other
    /// platforms the start seconds). Used to validate a proof taken outside
    /// the registry lock at the moment it is committed.
    fn still_current(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            let harness = match &self.kernel_incarnation {
                Some(identity) => {
                    os::attempt::kernel_incarnation(identity.pid, identity.uid)
                        .ok()
                        .as_ref()
                        == Some(identity)
                }
                None => self
                    .harness_ticks
                    .is_some_and(|ticks| os::proc_start_ticks(self.incarnation.0) == Some(ticks)),
            };
            harness
                && self
                    .peer_ticks
                    .is_some_and(|ticks| os::proc_start_ticks(self.peer.0) == Some(ticks))
        }
        #[cfg(not(target_os = "linux"))]
        {
            os::incarnation_alive(self.incarnation.0, self.incarnation.1)
                && os::incarnation_alive(self.peer.0, self.peer.1)
        }
    }
}

/// The immutable configuration a harness proof reads, copied from the
/// registry so the proof can run without holding the registry lock.
#[derive(Debug, Clone)]
pub(crate) struct HarnessProbe {
    /// The only user id accepted on the channel.
    owner_uid: u32,
    /// Managed tool routes are configured (full kernel identities are read).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    managed: bool,
    /// Allowlisted intermediate executables between a peer and its harness.
    intermediates: Vec<PathBuf>,
    /// The harness-level policy of the requested harness kind, if enabled.
    policy: Option<HarnessPolicy>,
}

/// The process evidence of one hook, read by [`probe_hook`] without the
/// registry lock and committed by [`Registry::admit_proven_hook`] only after
/// it re-checked that the peer and the harness are still the proven
/// incarnations. It carries no registry state, so it grants nothing alone.
#[derive(Debug)]
pub(crate) struct HookEvidence {
    /// The proven harness, or the refusal the proof produced.
    matched: Result<HarnessMatch, CorrelationError>,
    /// The original launch read at a managed `PreToolUse`, equal to the
    /// harness identity sampled by the proof.
    #[cfg(target_os = "linux")]
    launch_observation: Option<os::attempt::LaunchObservation>,
}

/// The event kind, session and optional child agent of a hook payload, or
/// the refusal of a payload that is not a hook of `harness`.
fn hook_shape(
    harness: Harness,
    payload: &HookPayload,
) -> Result<(HookKind, String, Option<String>), CorrelationError> {
    let kind = HookKind::parse(&payload.hook_event_name)
        .ok_or_else(|| CorrelationError::NotEvidence("unsupported hook event".into()))?;
    if harness != Harness::OPENCODE
        && matches!(kind, HookKind::OpenCodeActivity | HookKind::OpenCodeUnknown)
    {
        return Err(CorrelationError::NotEvidence(
            "hook event belongs to another harness".into(),
        ));
    }
    let session =
        checked_id(&payload.session_id, "session_id").map_err(CorrelationError::NotEvidence)?;
    let agent = payload
        .agent_id
        .as_deref()
        .map(|agent| checked_id(agent, "agent_id"))
        .transpose()
        .map_err(CorrelationError::NotEvidence)?;
    Ok((kind, session, agent))
}

/// Reads the process evidence of one hook without any registry state: the
/// harness proof of [`prove_harness`] and, at a managed `PreToolUse` of a
/// Codex or Claude Code harness with complete managed ancestry, the original
/// launch capture bracketed by the identity the proof sampled. A payload that
/// is not a hook skips the process reads; its refusal is reported again by
/// the commit.
pub(crate) fn probe_hook(
    probe: &HarnessProbe,
    peer: PeerIdentity,
    harness: Harness,
    payload: &HookPayload,
) -> HookEvidence {
    let matched =
        hook_shape(harness, payload).and_then(|_| prove_harness(probe, peer, harness, false));
    #[cfg(target_os = "linux")]
    let launch_observation = match (&matched, HookKind::parse(&payload.hook_event_name)) {
        (Ok(matched), Some(HookKind::PreToolUse))
            if probe.managed
                && (harness == Harness::CODEX || harness == Harness::CLAUDE_CODE)
                && matched.managed_ancestry =>
        {
            os::attempt::capture_launch(matched.incarnation.0, probe.owner_uid)
                .ok()
                .filter(|capture| Some(&capture.incarnation) == matched.kernel_incarnation.as_ref())
        }
        _ => None,
    };
    HookEvidence {
        matched,
        #[cfg(target_os = "linux")]
        launch_observation,
    }
}

/// Resolves the harness a channel peer belongs to, from process facts and the
/// copied configuration only (see [`Registry::harness_of`], which documents
/// every check); it reads no registry state, so a hook proves it before taking
/// the registry lock.
fn prove_harness(
    probe: &HarnessProbe,
    peer: PeerIdentity,
    harness: Harness,
    frontend: bool,
) -> Result<HarnessMatch, CorrelationError> {
    if peer.uid != probe.owner_uid {
        return Err(CorrelationError::NotEvidence(
            "peer runs as another user".into(),
        ));
    }
    #[cfg(target_os = "linux")]
    let chain = if probe.managed {
        os::ancestry_managed(peer.pid)
    } else {
        os::ancestry(peer.pid)
    };
    #[cfg(not(target_os = "linux"))]
    let chain = os::ancestry(peer.pid);
    let Some((_, ancestors)) = chain.split_first() else {
        return Err(CorrelationError::NotEvidence("peer process is gone".into()));
    };
    let hop = frontend
        && harness == Harness::CODEX
        && ancestors
            .first()
            .is_some_and(|parent| signed_node_hop(peer.pid, parent, probe.owner_uid));
    let candidate = ancestors[usize::from(hop)..].iter().find(|facts| {
        !facts
            .exe
            .as_ref()
            .is_some_and(|exe| probe.intermediates.contains(exe))
    });
    let Some(facts) = candidate else {
        return Err(CorrelationError::NotEvidence("no harness ancestor".into()));
    };
    if facts.uid != Some(probe.owner_uid) {
        return Err(CorrelationError::NotEvidence(
            "harness runs as another user".into(),
        ));
    }
    let policy = probe.policy.clone().ok_or_else(|| {
        CorrelationError::NotEvidence(format!(
            "{harness}: this harness is not enabled by any harness profile"
        ))
    })?;
    if !product_marked(facts, &policy) {
        return Err(CorrelationError::NotEvidence(format!(
            "{harness}: the ancestor is not a marked harness process (executable_markers)"
        )));
    }
    let exe = facts
        .exe
        .clone()
        .ok_or_else(|| CorrelationError::NotEvidence("harness executable unreadable".into()))?;
    executable_current(&exe, facts, probe.owner_uid).map_err(CorrelationError::NotEvidence)?;
    let store = harness_store(facts, &policy).ok_or_else(|| {
        CorrelationError::NotEvidence(format!(
            "{harness}: harness store unresolvable (store_env / store_home)"
        ))
    })?;
    private_store(&store, probe.owner_uid).map_err(CorrelationError::NotEvidence)?;
    #[cfg(target_os = "linux")]
    let managed_ancestry = chain
        .iter()
        .position(|entry| entry.pid == facts.pid)
        .is_some_and(|index| {
            os::attempt::ordered_managed_ancestry(&chain[..=index], probe.owner_uid)
        });
    Ok(HarnessMatch {
        incarnation: (facts.pid, facts.start_time),
        #[cfg(target_os = "linux")]
        kernel_incarnation: facts.kernel_incarnation.clone(),
        #[cfg(target_os = "linux")]
        managed_ancestry,
        store,
        executable: exe,
        policy,
        peer: (chain[0].pid, chain[0].start_time),
        #[cfg(target_os = "linux")]
        peer_ticks: chain[0].start_ticks,
        #[cfg(target_os = "linux")]
        harness_ticks: facts.start_ticks,
    })
}

/// Identity of one exact executable file, the key of its hashed digest.
///
/// Besides the path it holds the device and inode (a replacement by
/// rename gets another inode), the length, the modification time and the
/// status-change time (ctime), both with nanoseconds. The kernel sets the
/// status-change time on every write, rename-into-place, chmod or link
/// change and a program cannot set it back (unlike mtime, which `cp -p`,
/// `install -p` and `touch` restore), so a same-size or timestamp-preserving
/// replacement still gets another key and can never reuse a digest hashed
/// from the previous file.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FileKey {
    /// Path as configured.
    path: PathBuf,
    /// Device and inode.
    inode: (u64, u64),
    /// Length in bytes.
    len: u64,
    /// Modification time: whole seconds and nanoseconds since the Unix epoch.
    mtime: (i64, i64),
    /// Status-change time: whole seconds and nanoseconds since the Unix epoch.
    ctime: (i64, i64),
}

/// The identity of the file at `path` (following symlinks, as the kernel
/// resolves a started executable), or `None` when it is unreadable.
fn file_key(path: &Path) -> Option<FileKey> {
    Some(key_of(path, &std::fs::metadata(path).ok()?))
}

/// The identity of `path` from already read `metadata`, which may come from an
/// opened descriptor so the identity is that of the exact file being read.
fn key_of(path: &Path, metadata: &std::fs::Metadata) -> FileKey {
    FileKey {
        path: path.to_path_buf(),
        inode: (metadata.dev(), metadata.ino()),
        len: metadata.len(),
        mtime: (metadata.mtime(), metadata.mtime_nsec()),
        ctime: (metadata.ctime(), metadata.ctime_nsec()),
    }
}

/// Recipient view for the message carriers.
#[derive(Debug, Clone)]
pub struct RecipientBinding {
    /// Harness incarnation `(pid, start_time)` owning the session.
    pub harness: (u32, u64),
    /// Physical peer identity frozen for the native handoff, when available.
    pub(crate) peer_incarnation: Option<os::attempt::KernelIncarnation>,
    /// Endpoint epoch.
    pub epoch: u64,
    /// Harness store directory, the harness process's own (a process fact).
    pub store: PathBuf,
    /// Harness executable the verified process runs (a process fact).
    pub executable: PathBuf,
    /// Session transcript inside the store, when reported by hooks.
    pub transcript: Option<PathBuf>,
    /// This MESSAGE snapshot requires the native Desktop route even if its
    /// capability disappears after validation; never fall back to a CLI helper.
    pub(crate) desktop_message_only: bool,
    /// This snapshot is the MESSAGE-only physical gateway of an idle address
    /// whose harness incarnation ended; `harness` is then the gateway, and a
    /// hand-off through it spends the one-shot wake proof.
    pub(crate) gateway: bool,
    /// The owner of a registered session, used instead of the owner settings in
    /// the harness environment.
    pub(crate) supervised: Option<supervised::Supervision>,
}

/// Owned MESSAGE validation snapshot of a Codex or Claude Code recipient;
/// performs OS/file validation after releasing the registry lock. Ordinary
/// bindings retain their capabilities; retired Codex Desktop exceptions supply no
/// inject, caller or call authority. Both the carrier routes and the native owner
/// route start from this snapshot and then separately prove their own route.
#[derive(Clone)]
pub(crate) struct MessageCandidate {
    /// Exact private binding, including its unchanged tombstone epoch.
    binding: Binding,
    /// Current harness-level policy, never journal authority: it can only narrow
    /// the binding's capabilities.
    policy: HarnessPolicy,
    /// Owner required for both process and retained transcript.
    owner_uid: u32,
}

impl MessageCandidate {
    /// Whether only the proven native replacement transport may serve this binding.
    pub(crate) fn discovered(&self) -> bool {
        self.binding.discovered.is_some()
    }

    /// Checks a retired Codex session's same live process, private store and
    /// MESSAGE-only qualification. Present or unreadable higher-priority routes
    /// hold; the caller must prove the selected route.
    #[cfg(target_os = "linux")]
    fn live_server_binding(&self, route: &str) -> Result<(Attestation, RecipientBinding), String> {
        let binding = &self.binding;
        if binding.address.harness != Harness::CODEX
            || !binding.retired
            || binding.desktop_idle_message
            || self.committed_gateway().is_some()
            || !binding.capabilities.message
            || !self.policy.message
            || os::process_env_checked(binding.harness.0, "CODEX_APP_TOOLS_PIPE_PATH")
                .map_err(|_| "native harness environment is unreadable")?
                .is_some()
            || crate::owner::checked_locator(binding.harness, binding.managed_incarnation.as_ref())?
                .is_some()
        {
            return Err("no qualified live-server idle proof".into());
        }
        self.live_check()?;
        let attestation = Attestation::verified(
            binding.address.clone(),
            binding.address.native_session_id.clone(),
            binding.epoch,
            Lifecycle::Inactive,
            Capabilities {
                inject: false,
                message: true,
            },
            proof(format!(
                "{route}:{}@{}:epoch{}",
                binding.harness.0, binding.harness.1, binding.epoch
            )),
        )
        .map_err(|error| error.to_string())?;
        Ok((
            attestation,
            RecipientBinding {
                harness: binding.harness,
                peer_incarnation: binding.physical_peer().cloned(),
                epoch: binding.epoch,
                store: binding.store.clone(),
                executable: binding.executable.clone(),
                transcript: binding.transcript.clone(),
                desktop_message_only: false,
                gateway: false,
                supervised: binding.supervised.clone(),
            },
        ))
    }

    /// Proves the exact prior idle transcript before an unloaded-thread resume.
    /// The caller must additionally check the native state and registry snapshot.
    #[cfg(target_os = "linux")]
    pub(crate) fn validate_live_resume(&self) -> Result<(Attestation, RecipientBinding), String> {
        if self.binding.wake.is_none() {
            return Err("live-server idle proof was already spent".into());
        }
        let facts = self.live_server_binding("codex-live-resume")?;
        self.proves_idle()?;
        Ok(facts)
    }

    /// Checks a possible settings-only extension of an unspent managed proof.
    /// It is not authority until the exact native completed turn is rechecked.
    #[cfg(target_os = "linux")]
    pub(crate) fn validate_live_settings(
        &self,
    ) -> Result<(Attestation, RecipientBinding, gateway::SettingsContinuity), String> {
        let (attestation, binding) = self.live_server_binding("codex-live-resume")?;
        let continuity = self.settings_continuity()?;
        Ok((attestation, binding, continuity))
    }

    /// Validates a retired binding for a fresh, loaded-native-idle observation.
    /// This never grants permission to resume or create a proof.
    #[cfg(target_os = "linux")]
    pub(crate) fn validate_live_idle(&self) -> Result<(Attestation, RecipientBinding), String> {
        let facts = self.live_server_binding("codex-live-idle")?;
        gateway::read_stamp(&self.binding, self.owner_uid)
            .ok_or("the retained transcript is unreadable or no longer the exact thread")?;
        Ok(facts)
    }

    /// Validates the exact live server and retained thread without inventing an
    /// idle proof. A native episode and durable claim are still required to wake.
    #[cfg(target_os = "linux")]
    pub(crate) fn validate_live_cold(&self) -> Result<(Attestation, RecipientBinding), String> {
        let facts = self.live_server_binding("codex-live-resume")?;
        gateway::read_stamp(&self.binding, self.owner_uid)
            .ok_or("the retained transcript is unreadable or no longer the exact thread")?;
        Ok(facts)
    }

    /// Whether an existing proof must be spent before an alternative cold wake.
    #[cfg(target_os = "linux")]
    pub(crate) fn has_live_wake(&self) -> bool {
        self.binding.wake.is_some()
    }

    /// Derives the exact snapshot expected after journaled proof consumption.
    /// This snapshot grants nothing until the registry confirms it is current.
    #[cfg(target_os = "linux")]
    pub(crate) fn after_live_resume_spend(&self) -> Self {
        let mut candidate = self.clone();
        candidate.binding.wake = None;
        candidate
    }

    /// Rechecks the same process after a correlated resume; the transcript may
    /// change during resume, so the caller must check native idle and the complete
    /// original registry snapshot before sending a message.
    #[cfg(target_os = "linux")]
    pub(crate) fn validate_live_resume_after(
        &self,
    ) -> Result<(Attestation, RecipientBinding), String> {
        if self.binding.wake.is_some() {
            return Err("live-server idle proof was not spent".into());
        }
        self.live_server_binding("codex-live-resume")
    }

    /// Revalidates exact PID/start, owner, recorded executable and the harness's
    /// own canonical owner-only store. Retired candidates additionally require the
    /// app capability and the same owned regular transcript under sessions,
    /// with no symlink/path traversal. Returns Inactive only for that private
    /// positive fact; all missing or changed evidence refuses before sending.
    /// Ordinary live bindings retain their owner lifecycle and capabilities.
    /// Current store aliases use the same canonical equivalence as admission;
    /// retired transcript checks still require the literal configured sessions
    /// prefix and a canonical path without symlink components, plus exact inode.
    /// The caller must perform the final locked stamp check after frontend I/O.
    ///
    /// A live, non-retired Codex Desktop binding whose lifecycle is `Unknown` but
    /// that carries an unspent idle proof is
    /// attested `Inactive`, message-only and flagged as a proof route (its send
    /// spends the proof) only while that exact transcript proof reads back
    /// unchanged; otherwise it stays `Unknown`, which core holds.
    pub(crate) fn validate(&self) -> Result<(Attestation, RecipientBinding), String> {
        let binding = &self.binding;
        let facts = self.live_check()?;
        let lifecycle = if binding.retired && binding.discovered.is_none() {
            if !binding.desktop_idle_message
                || binding.address.harness != Harness::CODEX
                || os::process_env(facts.pid, "CODEX_APP_TOOLS_PIPE_PATH").is_none()
                || retained_transcript(binding, self.owner_uid) != binding.desktop_idle_transcript
                || binding.desktop_idle_transcript.is_none()
            {
                return Err("retired Desktop message evidence unavailable".into());
            }
            Lifecycle::Inactive
        } else if self.needs_idle_proof() && self.proves_idle().is_ok() {
            Lifecycle::Inactive
        } else {
            binding.lifecycle
        };
        let proven = !binding.retired && lifecycle != binding.lifecycle;
        let attestation = Attestation::verified(
            binding.address.clone(),
            binding.address.native_session_id.clone(),
            binding.epoch,
            lifecycle,
            Capabilities {
                inject: !binding.retired
                    && !proven
                    && binding.capabilities.inject
                    && self.policy.inject,
                message: binding.capabilities.message && self.policy.message,
            },
            proof(format!(
                "{}-message:{}@{}:epoch{}",
                match &binding.address.harness {
                    &Harness::CODEX => "codex",
                    &Harness::CLAUDE_CODE => "claude",
                    other => other.as_str(),
                },
                binding.harness.0,
                binding.harness.1,
                binding.epoch
            )),
        )
        .map_err(|error| error.to_string())?
        .with_producers(binding.accepted_producers());
        Ok((
            attestation,
            RecipientBinding {
                harness: binding.harness,
                peer_incarnation: binding.physical_peer().cloned(),
                epoch: binding.epoch,
                store: binding.store.clone(),
                executable: binding.executable.clone(),
                transcript: binding.transcript.clone(),
                desktop_message_only: binding.retired && binding.discovered.is_none(),
                gateway: proven,
                supervised: binding.supervised.clone(),
            },
        ))
    }

    /// Re-reads the live harness of the snapshot and proves it still is the
    /// recorded incarnation (exact PID and start time), the same user, executable
    /// and store, an executable that is still owner/root-owned, non-writable and
    /// still the build the process loaded, and a store that is still a canonical
    /// directory owned by this user and not writable by group or other. Returns
    /// its facts.
    ///
    /// # Errors
    ///
    /// The harness is gone or anything above changed.
    fn live_check(&self) -> Result<ProcessFacts, String> {
        live_binding(&self.binding, &self.policy, self.owner_uid)
    }
}

/// Revalidates one existing binding's exact live PID/start, UID, executable and
/// process-selected canonical private store without modifying registry state.
/// Returns current process facts; any absent or changed fact fails closed.
fn live_binding(
    binding: &Binding,
    policy: &HarnessPolicy,
    owner_uid: u32,
) -> Result<ProcessFacts, String> {
    let facts =
        os::process_facts(binding.harness.0).ok_or_else(|| match binding.incarnation_state() {
            os::IncarnationState::Ended => WAIT_FOR_HOOK,
            _ => "recipient harness identity unavailable",
        })?;
    let identity_current = if let Some(identity) = binding.physical_peer() {
        binding.harness.0 == identity.pid
            && os::attempt::kernel_incarnation(identity.pid, identity.uid)
                .ok()
                .as_ref()
                == Some(identity)
    } else {
        facts.start_time == binding.harness.1
            && binding.incarnation_state() == os::IncarnationState::Live
    };
    if facts.uid != Some(owner_uid)
        || !identity_current
        || facts.exe.as_ref() != Some(&binding.executable)
        || harness_store(&facts, policy).is_none_or(|store| store != binding.store)
        || private_store(&binding.store, owner_uid).is_err()
        || executable_current(&binding.executable, &facts, owner_uid).is_err()
    {
        return Err("message harness/store changed".into());
    }
    if let Some(identity) = binding.physical_peer()
        && os::attempt::kernel_incarnation(identity.pid, identity.uid)
            .ok()
            .as_ref()
            != Some(identity)
    {
        return Err("message harness identity changed".into());
    }
    Ok(facts)
}

/// Returns device/inode only for the exact owned regular transcript inside the
/// configured store/sessions. Canonical equality rejects symlink components,
/// traversal and moved/archive/foreign files; absence is never positive evidence.
fn retained_transcript(binding: &Binding, owner_uid: u32) -> Option<(u64, u64)> {
    let path = binding.transcript.as_ref()?;
    if !path.is_absolute()
        || !path.starts_with(binding.store.join("sessions"))
        || path.canonicalize().ok()?.as_path() != path.as_path()
    {
        return None;
    }
    let meta = std::fs::symlink_metadata(path).ok()?;
    (meta.is_file() && meta.uid() == owner_uid && meta.nlink() == 1)
        .then_some((meta.dev(), meta.ino()))
}

/// Records an exact inactive Codex transcript at its own managed-server end.
/// Other actors, lifecycle states, changed paths and disabled MESSAGE refuse.
#[cfg(target_os = "linux")]
fn live_end_idle_proof(
    binding: &Binding,
    kind: HookKind,
    role: ActorRole,
    retained_path: bool,
    owner_uid: u32,
    policy: &HarnessPolicy,
) -> Option<WakeProof> {
    if kind != HookKind::SessionEnd
        || role != ActorRole::Root
        || binding.address.harness != Harness::CODEX
        || binding.lifecycle != Lifecycle::Inactive
        || !retained_path
        || binding.desktop_idle_message
        || !binding.capabilities.message
        || !policy.message
    {
        return None;
    }
    gateway::read_stamp(binding, owner_uid)
}

/// Versioned private route snapshot. Schema 2 embedded the managed journal;
/// schema 3 separates it; schema 4 atomically records first-root captures.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteSnapshot {
    /// Numbered snapshot format: 1/2/3 historical, 4 current.
    schema: u32,
    /// Durable store identity, absent only in schema 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    store_id: Option<String>,
    /// Last verified bindings, including retired tombstones and input-wait states.
    bindings: Vec<Binding>,
    /// Numbered durable managed assertion/consume journal, absent in old snapshots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    attempts: Option<attempt::Ledger>,
    /// Original root captures, including unsuccessful reads, tied to addresses.
    #[cfg(target_os = "linux")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    root_launches: Vec<(String, RootLaunch)>,
}

/// Generates a random version-4 UUID for a new private journal.
fn new_store_id() -> Result<String, String> {
    let mut bytes = os::random_bytes().map_err(|_| "route journal entropy unavailable")?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    ))
}

/// Largest private route snapshot accepted before allocation/JSON parsing.
const MAX_ROUTE_SNAPSHOT_BYTES: u64 = 16 * 1024 * 1024;

/// Reads a bounded, owner-only single-link journal without following replacement.
fn read_private_journal(path: &Path, owner: u32) -> Result<Option<Vec<u8>>, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("private journal unreadable".into()),
        Ok(meta) => meta,
    };
    if !meta.is_file()
        || meta.uid() != owner
        || meta.mode() & 0o077 != 0
        || meta.nlink() != 1
        || meta.len() > MAX_ROUTE_SNAPSHOT_BYTES
    {
        return Err("private journal is not a bounded private regular file".into());
    }
    let file = std::fs::File::open(path).map_err(|_| "private journal unreadable")?;
    let opened = file
        .metadata()
        .map_err(|_| "private journal metadata unreadable")?;
    if (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
        return Err("private journal changed while opening".into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_ROUTE_SNAPSHOT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "private journal unreadable")?;
    if bytes.len() as u64 > MAX_ROUTE_SNAPSHOT_BYTES {
        return Err("private journal oversized".into());
    }
    Ok(Some(bytes))
}

/// Atomically commits private bytes; a post-rename error remains uncertain.
fn write_private_journal(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let random = os::random_bytes().map_err(|_| "journal entropy unavailable")?;
    let temp = path.with_extension(format!(
        "new-{:x}",
        u64::from_le_bytes(random[..8].try_into().expect("eight entropy bytes"))
    ));
    let result = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&temp, path)?;
        std::fs::File::open(path.parent().expect("validated journal parent"))?.sync_all()
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
        return Err("private journal commit uncertain".into());
    }
    Ok(())
}

/// Removes only owned regular stale journal temp files from the private directory.
fn remove_stale_journal_temps(path: &Path, owner: u32) -> Result<(), String> {
    let prefix = path.with_extension("new-");
    let prefix = prefix
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or("invalid journal name")?;
    let parent = path.parent().ok_or("invalid journal parent")?;
    let mut removed = false;
    for entry in std::fs::read_dir(parent).map_err(|_| "journal directory unreadable")? {
        let entry = entry.map_err(|_| "journal directory unreadable")?;
        let name = entry.file_name();
        if !name
            .to_str()
            .and_then(|name| name.strip_prefix(prefix))
            .is_some_and(|suffix| {
                !suffix.is_empty()
                    && suffix.len() <= 16
                    && suffix
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
        {
            continue;
        }
        let meta =
            std::fs::symlink_metadata(entry.path()).map_err(|_| "journal temp unreadable")?;
        if !meta.is_file() || meta.uid() != owner || meta.mode() & 0o077 != 0 || meta.nlink() != 1 {
            return Err("unsafe stale journal temp".into());
        }
        std::fs::remove_file(entry.path()).map_err(|_| "journal temp cleanup failed")?;
        removed = true;
    }
    if removed {
        std::fs::File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| "journal temp cleanup sync failed")?;
    }
    Ok(())
}

/// Protected native registry. Verified recipient routes can be journaled in the
/// private channel directory and recovered only for the same live harness
/// incarnation in its own store (or as a gateway candidate of a gone Codex
/// incarnation). Legacy calls, claims, sealed proofs and assertions remain
/// memory-only. Managed consume records are durable but never regain freshness
/// after the issuer changes; route history alone is never fresh authority.
#[derive(Debug)]
pub struct Registry {
    /// Configuration.
    config: RegistryConfig,
    /// The only user id accepted on the channel.
    owner_uid: u32,
    /// Lower bound observed in every source database before coordinated startup.
    epoch_floor: u64,
    /// Bindings by canonical address.
    bindings: HashMap<String, Binding>,
    /// Sessions registered by the direct parent of their harness, in memory only.
    supervised: HashMap<String, Binding>,
    /// Registrations admitted since start, the source of their ids.
    registrations: u64,
    /// Native probe results and monotonic recheck deadlines, scoped to the endpoint epoch.
    #[cfg(target_os = "linux")]
    recovery_probes: HashMap<String, (u64, std::time::Instant, Result<(), String>)>,
    /// Optional private atomic route snapshot.
    journal: Option<PathBuf>,
    /// The journal path and SHA-256 of the snapshot bytes this registry last
    /// committed there (written, fsynced, renamed and the directory fsynced);
    /// cleared by every failed or uncertain commit.
    routes_committed: Option<(PathBuf, String)>,
    /// Separate private managed assertion/consume snapshot.
    attempt_journal: Option<PathBuf>,
    /// Frozen schema-2 ledger retained only when migration cannot commit.
    legacy_embedded_attempts: Option<attempt::Ledger>,
    /// Random journal identity, durable once the journal attaches.
    store_id: String,
    /// Durable versioned managed invocation state.
    attempt_ledger: attempt::Ledger,
    /// A possibly failed journal commit requires restart before further writes.
    attempt_journal_poisoned: bool,
    /// A managed commit may have crossed its durable rename without an ACK.
    attempt_journal_uncertain: bool,
    /// Call records by call id.
    calls: HashMap<String, Vec<CallRecord>>,
    /// Original root-launch captures for this issuer, keyed by native address.
    #[cfg(target_os = "linux")]
    root_launches: HashMap<String, RootLaunch>,
    /// A failed route commit after missing root capture fences new B2 captures
    /// until a fresh daemon issuer, without affecting legacy or B1 paths.
    #[cfg(target_os = "linux")]
    root_capture_poisoned: bool,
    /// Independent durable managed frontend-role fences and bootstrap point.
    #[cfg(target_os = "linux")]
    frontend_roles: roles::RoleState,
    /// This daemon's full kernel identity; a process older than this issuer
    /// cannot prove that a prior missing launch observation was not repaired.
    #[cfg(target_os = "linux")]
    issuer_process_incarnation: Option<os::attempt::KernelIncarnation>,
    /// Call ids in insertion order, for bounded eviction.
    call_order: VecDeque<String>,
    /// Digests of the configured relay and audience executables
    /// hashed by [`Registry::warm_digests`] or [`refresh_stale`], keyed by the
    /// exact file identity; the newest identity per path only. Serving never
    /// hashes: the cache is filled only outside the registry lock.
    digests: HashMap<FileKey, String>,
    /// Single-flight flag of [`refresh_stale`]: set while a background pass runs.
    refreshing: Arc<AtomicBool>,
    /// Join handle of the running refresh pass, for [`stop_refresh`].
    pass: Arc<Mutex<Option<std::thread::JoinHandle<()>>>>,
    /// Set by [`stop_refresh`] when the daemon stops: no pass starts or commits.
    stopping: Arc<AtomicBool>,
    /// Effective harness-level policies, at most one per harness kind: the
    /// configured `harnesses`, or the single policy migrated from legacy profiles.
    policies: Vec<HarnessPolicy>,
    /// Plain-text notes of what was migrated or ignored from the legacy
    /// configuration, for the operator log; never silently dropped.
    migration_notes: Vec<String>,
    /// Outstanding sealed proofs by SHA-256 of the proof text.
    sealed: HashMap<String, Sealed>,
    /// Ephemeral issuer identity for globally unique native source-use keys.
    issuer_boot: String,
    /// Exclusive unresolved registration reservations by original source key.
    claims: HashMap<String, claims::ClaimRecord>,
    /// Bounded per-boot detached assertions and immutable consumption receipts.
    assertions: HashMap<String, assertions::AssertionRecord>,
    /// Precommit capacity reservations, never credentials or native authority.
    assertion_slots: std::collections::HashSet<(String, String)>,
    /// Bound of retained call records.
    max_calls: usize,
    /// Harnesses whose entire message carrier is explicitly unavailable on this host:
    /// never granted, so publication
    /// refuses before acceptance.
    message_disabled: Vec<Harness>,
}

/// Chooses an endpoint epoch newer than a saved binding and the coordinated floor.
fn next_epoch(floor: u64, previous: Option<u64>, now_ms: u64) -> Result<u64, String> {
    let maximum = bridge_core::MAX_SQLITE_INT;
    if floor >= maximum || previous.is_some_and(|old| old >= maximum) || now_ms > maximum {
        return Err("recipient epoch exhausted".into());
    }
    Ok(now_ms
        .max(1)
        .max(floor + 1)
        .max(previous.map_or(1, |old| old + 1)))
}

/// Checks that `binding` is live and is still the binding `expected` was
/// taken from: same endpoint epoch and same harness incarnation.
///
/// # Errors
///
/// The binding is retired, or was renewed since the snapshot.
fn same_binding(binding: &Binding, expected: &RecipientBinding) -> Result<(), String> {
    if binding.retired {
        return Err("the recipient session ended (unknown, not inactive)".into());
    }
    if binding.epoch != expected.epoch || binding.harness != expected.harness {
        return Err(
            "the recipient binding was renewed since this observation (holding; re-attest)".into(),
        );
    }
    Ok(())
}

/// Validates one native identifier: non-empty, bounded, no controls.
fn checked_id(value: &str, field: &str) -> Result<String, String> {
    if value.is_empty() || value.len() > MAX_NATIVE_ID_BYTES || value.chars().any(char::is_control)
    {
        return Err(format!("{field} is not a valid native identifier"));
    }
    Ok(value.to_string())
}

/// The longest prefix of `text` that is at most `max_bytes` bytes long and
/// ends on a UTF-8 character boundary.
///
/// Never splits a multi-byte character and never panics, whatever the
/// input (configured labels, native error text, stored hashes); a shorter
/// text is returned whole.
pub(crate) fn prefix_within(text: &str, max_bytes: usize) -> &str {
    let mut end = text.len().min(max_bytes);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Bounded single-line proof reference text: control characters removed,
/// then at most 256 bytes cut on a character boundary (the input includes
/// the operator-configured version label, which may be any UTF-8), so the
/// result always satisfies core's proof reference bound and never panics.
fn proof(text: String) -> String {
    let text: String = text.chars().filter(|c| !c.is_control()).collect();
    prefix_within(&text, 256).to_string()
}

impl Registry {
    /// Builds an empty registry for `owner_uid` (the daemon's own user).
    ///
    /// Refuses a configuration with relative paths, an empty namespace or
    /// host id, a malformed digest, more than one policy for a harness, both
    /// `harnesses` and legacy `profiles`, or legacy profiles of one harness that
    /// name more than one distinct namespace.
    ///
    /// Native recipients are not predeclared by store or executable: the harness
    /// policy (or the single policy migrated from legacy profiles, whose paths,
    /// digests and signatures are dropped and reported by
    /// [`Registry::migration_notes`]) is all a fresh session needs.
    ///
    /// Before returning, hashes every configured relay and audience
    /// executable once ([`Registry::warm_digests`]), so a registry that is
    /// shared and served afterwards never reads an executable while
    /// handling a request and no caller has to remember a separate warm-up
    /// step. The call therefore blocks for about one streamed read of those
    /// files (about 1.6 s per 246 MB optimized, tens of seconds
    /// unoptimized); a missing or unreadable file does not fail the
    /// constructor, it just stays unqualified.
    pub fn new(config: RegistryConfig, owner_uid: u32) -> Result<Self, String> {
        Self::build(config, owner_uid)
    }

    /// Derives the effective harness policies and the migration notes from
    /// `config`: `harnesses` as written, or one policy per harness of the legacy
    /// `profiles` (union of their capability flags, their single namespace).
    ///
    /// # Errors
    ///
    /// A namespace is invalid, a harness has two policies, `harnesses` and
    /// `profiles` are both present, or legacy profiles of one harness name more
    /// than one distinct namespace (ambiguous: the operator must choose).
    pub(crate) fn derive_policies(
        config: &RegistryConfig,
    ) -> Result<(Vec<HarnessPolicy>, Vec<String>), String> {
        for policy in &config.harnesses {
            checked_id(&policy.namespace, "namespace")?;
            policy.validate_profile()?;
        }
        if !config.harnesses.is_empty() && !config.profiles.is_empty() {
            return Err(
                "configure either [[adapters.harnesses]] or the legacy [[adapters.profiles]], not both"
                    .into(),
            );
        }
        let mut policies: Vec<HarnessPolicy> = Vec::new();
        let mut notes = Vec::new();
        if config.legacy_owner_relays > 0 {
            notes.push(format!(
                "{LEGACY_OWNER_RELAYS_PREFIX}{} [[adapters.owner_relays]] entr{} ignored; the native owner route no longer uses an owner path or digest and trusts only the same-user direct-parent owner running a trusted, unchanged executable, so nothing here authorizes or restricts anything",
                config.legacy_owner_relays,
                if config.legacy_owner_relays == 1 { "y" } else { "ies" }
            ));
        }
        for policy in &config.harnesses {
            if policies.iter().any(|known| known.harness == policy.harness) {
                return Err("one harness cannot carry two policies".into());
            }
            policies.push(policy.clone());
        }
        for profile in &config.profiles {
            checked_id(&profile.namespace, "namespace")?;
            let capability =
                |select: fn(&QualifiedExecutable) -> bool| profile.executables.iter().any(select);
            match policies
                .iter_mut()
                .find(|known| known.harness == profile.harness)
            {
                Some(known) if known.namespace != profile.namespace => {
                    return Err(format!(
                        "legacy profiles of one harness name more than one namespace ({} and {}); configure [[adapters.harnesses]] explicitly",
                        known.namespace, profile.namespace
                    ));
                }
                Some(known) => {
                    known.inject |= capability(|e| e.inject);
                    known.message |= capability(|e| e.message);
                }
                None => policies.push(HarnessPolicy {
                    harness: profile.harness,
                    namespace: profile.namespace.clone(),
                    inject: capability(|e| e.inject),
                    message: capability(|e| e.message),
                    executable_markers: Vec::new(),
                    store_env: None,
                    store_home: None,
                    child_address: None,
                    caller_proof: Vec::new(),
                }),
            }
            notes.push(format!(
                "legacy profile {} migrated to the {} harness policy: its store path, {} executable path(s), digests and vendor signatures no longer authorize anything",
                profile.namespace,
                profile.harness,
                profile.executables.len()
            ));
        }
        Ok((policies, notes))
    }

    /// Resolves existing configured intermediate aliases to the kernel's executable paths,
    /// validates policy and warms privileged-component digests once. Unresolvable paths retain
    /// their configured spelling; no fallback executable or trust policy is introduced.
    fn build(mut config: RegistryConfig, owner_uid: u32) -> Result<Self, String> {
        // Bridge start for the clock-discontinuity tracking of descriptor freshness.
        #[cfg(target_os = "linux")]
        os::clock::observe();
        // Kernel process facts report resolved executable paths. Preserve each operator-selected
        // executable across aliases such as Debian's /bin/sh -> /usr/bin/dash.
        for path in &mut config.intermediates {
            if let Ok(canonical) = path.canonicalize() {
                *path = canonical;
            }
        }
        checked_id(&config.host_id, "host_id")?;
        let (policies, migration_notes) = Self::derive_policies(&config)?;
        let mut audience_names = Vec::new();
        for audience in &config.audiences {
            checked_id(&audience.name, "audience")?;
            checked_id(&audience.producer, "producer")?;
            if !audience.executable.path.is_absolute()
                || audience.executable.sha256.len() != 64
                || !audience
                    .executable
                    .sha256
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit())
            {
                return Err("audience executable requires absolute path and 64-hex digest".into());
            }
            if audience_names.contains(&(&audience.producer, &audience.name)) {
                return Err("duplicate producer audience".into());
            }
            audience_names.push((&audience.producer, &audience.name));
        }
        if config.run_readers.len() > 64
            || config.managed_tools.len() > 64
            || config.owner_v2_routes.len() > 64
        {
            return Err("managed configuration capacity exceeded".into());
        }
        let mut owner_routes = std::collections::HashSet::new();
        let mut scope_owners = std::collections::HashMap::new();
        let mut prefix_owners = std::collections::HashMap::new();
        for route in &config.owner_v2_routes {
            for value in [
                &route.producer,
                &route.audience,
                &route.run_route.component_store_id,
                &route.run_route.route_id,
                &route.pool_route.component_store_id,
                &route.pool_route.route_id,
                &route.bridge_route.component_store_id,
                &route.bridge_route.route_id,
            ] {
                checked_id(value, "owner route identity")?;
            }
            let mut route_scopes = std::collections::HashSet::new();
            if route.producer_scopes.is_empty() && route.producer_scope_prefixes.is_empty()
                || route
                    .producer_scopes
                    .len()
                    .saturating_add(route.producer_scope_prefixes.len())
                    > 1024
            {
                return Err("invalid managed owner scopes".into());
            }
            for scope in &route.producer_scopes {
                checked_id(scope, "owner producer scope")?;
                if !route_scopes.insert(scope)
                    || scope_owners
                        .insert(scope.as_str(), route.producer.as_str())
                        .is_some_and(|owner| owner != route.producer.as_str())
                {
                    return Err("conflicting managed owner scope".into());
                }
            }
            let mut route_prefixes = std::collections::HashSet::new();
            for prefix in &route.producer_scope_prefixes {
                if !valid_owner_scope_prefix(prefix)
                    || !route_prefixes.insert(prefix)
                    || prefix_owners
                        .insert(prefix.as_str(), route.producer.as_str())
                        .is_some_and(|owner| owner != route.producer.as_str())
                {
                    return Err("invalid or conflicting managed owner prefix".into());
                }
            }
            if !route.run_home.is_absolute()
                || !route.run_executable.path.is_absolute()
                || route.run_executable.sha256.len() != 64
                || !route
                    .run_executable
                    .sha256
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
                || route.run_route.worker_uid != owner_uid
                || route.pool_route.worker_uid != owner_uid
                || route.bridge_route.worker_uid != owner_uid
                || !config
                    .audiences
                    .iter()
                    .any(|entry| entry.producer == route.producer && entry.name == route.audience)
                || !owner_routes.insert((
                    &route.producer,
                    &route.audience,
                    &route.run_route.route_id,
                    &route.run_route.component_store_id,
                    &route.pool_route.component_store_id,
                    &route.bridge_route.component_store_id,
                    &route.bridge_route.route_id,
                ))
            {
                return Err("invalid or ambiguous managed owner route".into());
            }
            if config.audiences.iter().any(|entry| {
                entry.executable.path == route.run_executable.path
                    || entry
                        .executable
                        .sha256
                        .eq_ignore_ascii_case(&route.run_executable.sha256)
            }) || config.managed_tools.iter().any(|entry| {
                entry.frontend.path == route.run_executable.path
                    || entry
                        .frontend
                        .sha256
                        .eq_ignore_ascii_case(&route.run_executable.sha256)
            }) {
                return Err("managed owner and producer executable overlap".into());
            }
        }
        // Compare every rule against all configured owners after collection,
        // so nested-prefix and literal conflicts cannot depend on entry order.
        for (prefix, owner) in &prefix_owners {
            for (index, _) in prefix.match_indices('/') {
                let ancestor = &prefix[..=index];
                if ancestor != *prefix
                    && prefix_owners
                        .get(ancestor)
                        .is_some_and(|other| *other != *owner)
                {
                    return Err("conflicting managed owner prefix".into());
                }
            }
        }
        for (scope, owner) in &scope_owners {
            for (index, _) in scope.match_indices('/') {
                let prefix = &scope[..=index];
                if owner_scope_prefix_matches(prefix, scope)
                    && prefix_owners
                        .get(prefix)
                        .is_some_and(|other| *other != *owner)
                {
                    return Err("conflicting managed owner scope".into());
                }
            }
        }
        let mut reader_pairs = std::collections::HashSet::new();
        for reader in &config.run_readers {
            checked_id(&reader.producer, "producer")?;
            checked_id(&reader.reader, "reader")?;
            if !reader_pairs.insert((&reader.producer, &reader.reader))
                || reader.producer == reader.reader
                || !reader.executable.path.is_absolute()
                || reader.executable.sha256.len() != 64
                || !reader
                    .executable
                    .sha256
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            {
                return Err("invalid or duplicate Run reader".into());
            }
        }
        let mut tools = std::collections::HashSet::new();
        let mut tool_owners = std::collections::HashMap::new();
        // Codex presents seg(server); distinct servers or commands that
        // normalize to one name would make a presented name ambiguous.
        let mut codex_servers = std::collections::HashMap::new();
        let mut codex_names = std::collections::HashMap::new();
        for mapping in &config.managed_tools {
            checked_id(&mapping.producer, "producer")?;
            if !mapping.frontend.path.is_absolute()
                || mapping.frontend.sha256.len() != 64
                || !mapping
                    .frontend
                    .sha256
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
                || mapping.commands.is_empty()
                || mapping.commands.len() > 64
                || mapping.server.is_empty()
                || mapping.server.len() > MAX_NATIVE_ID_BYTES
                || !mapping
                    .server
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
                || mapping.server.contains("__")
            {
                return Err("invalid managed tool mapping".into());
            }
            let segment = codex_segment(&mapping.server);
            if !plain_codex_segment(&segment) {
                return Err("managed tool server has no unambiguous Codex name".into());
            }
            if codex_servers
                .insert(segment, &mapping.server)
                .is_some_and(|other| other != &mapping.server)
            {
                return Err("managed tool servers collide after Codex normalization".into());
            }
            for command in &mapping.commands {
                if !plain_codex_command(command)
                    || command
                        .len()
                        .saturating_add(mapping.server.len())
                        .saturating_add(7)
                        > MAX_CODEX_TOOL_NAME_BYTES
                    || !tools.insert((&mapping.producer, &mapping.server, command))
                {
                    return Err("invalid or duplicate managed command".into());
                }
                let name = managed_tool_name(Harness::CODEX, &mapping.server, command)
                    .ok_or("managed command has no unambiguous Codex name")?;
                if codex_names
                    .insert(name, (&mapping.server, command))
                    .is_some_and(|other| other != (&mapping.server, command))
                {
                    return Err("managed commands collide after Codex normalization".into());
                }
                if tool_owners
                    .insert((&mapping.server, command), &mapping.producer)
                    .is_some_and(|owner| owner != &mapping.producer)
                {
                    return Err("managed command is mapped to multiple producers".into());
                }
            }
        }
        // Run readers remain a separate build; frontend and audience may share
        // a build only because managed operations prove distinct process roles.
        for mapping in &config.managed_tools {
            for reader in &config.run_readers {
                if mapping.frontend.path == reader.executable.path
                    || mapping
                        .frontend
                        .sha256
                        .eq_ignore_ascii_case(&reader.executable.sha256)
                {
                    return Err("managed frontend and reader executable overlap".into());
                }
            }
        }
        for reader in &config.run_readers {
            for audience in &config.audiences {
                if reader.executable.path == audience.executable.path
                    || reader
                        .executable
                        .sha256
                        .eq_ignore_ascii_case(&audience.executable.sha256)
                {
                    return Err("managed reader and audience executable overlap".into());
                }
            }
        }
        let mut registry = Registry {
            config,
            owner_uid,
            epoch_floor: 0,
            bindings: HashMap::new(),
            supervised: HashMap::new(),
            registrations: 0,
            #[cfg(target_os = "linux")]
            recovery_probes: HashMap::new(),
            journal: None,
            routes_committed: None,
            attempt_journal: None,
            legacy_embedded_attempts: None,
            store_id: new_store_id()?,
            attempt_ledger: attempt::Ledger::default(),
            attempt_journal_poisoned: false,
            attempt_journal_uncertain: false,
            calls: HashMap::new(),
            #[cfg(target_os = "linux")]
            root_launches: HashMap::new(),
            #[cfg(target_os = "linux")]
            root_capture_poisoned: false,
            #[cfg(target_os = "linux")]
            frontend_roles: roles::RoleState::default(),
            #[cfg(target_os = "linux")]
            issuer_process_incarnation: os::attempt::kernel_incarnation(
                std::process::id(),
                owner_uid,
            )
            .ok(),
            call_order: VecDeque::new(),
            digests: HashMap::new(),
            refreshing: Arc::new(AtomicBool::new(false)),
            pass: Arc::new(Mutex::new(None)),
            stopping: Arc::new(AtomicBool::new(false)),
            policies,
            migration_notes,
            sealed: HashMap::new(),
            issuer_boot: crate::os::random_bytes()
                .map_err(|error| error.to_string())?
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
            claims: HashMap::new(),
            assertions: HashMap::new(),
            assertion_slots: std::collections::HashSet::new(),
            max_calls: DEFAULT_MAX_CALL_RECORDS,
            message_disabled: Vec::new(),
        };
        registry.warm_digests();
        Ok(registry)
    }

    /// Sets the coordinated source-database floor before restoring any journal.
    #[cfg(target_os = "linux")]
    pub(crate) fn set_epoch_floor(&mut self, floor: u64) -> Result<(), String> {
        if self.journal.is_some() || floor >= bridge_core::MAX_SQLITE_INT {
            return Err("recipient epoch floor cannot be installed".into());
        }
        self.epoch_floor = floor;
        Ok(())
    }

    /// Attaches the private route journal and revalidates every saved route before
    /// publishing a new endpoint epoch. `path` must lie in an existing owner-only
    /// channel directory. Missing snapshots are initial setup; malformed, symlinked,
    /// foreign, shared, oversized or unsupported files refuse startup. A recorded
    /// PID is the same incarnation only with its exact recorded start time (a reused
    /// PID is gone), and a live row whose process store, executable or owner no
    /// longer matches the recorded facts is omitted. A row carrying the removed
    /// `pending` flag is dropped, never restored: it was never proven. An ended Linux
    /// Codex or Claude row can survive as a fenced native recovery candidate.
    /// Only an unspent idle proof permits the Desktop gateway. A seconds-only
    /// Linux row never regains live authority from a journal match. Retired tombstones retain their exact epoch and refusal fences; their
    /// optional Desktop MESSAGE fact is revalidated on every carrier use, never
    /// promoted into normal live authority by recovery. Missing new fields default
    /// false/None and false/None values are omitted, preserving old row shape.
    /// Rollback boundary: `Binding.wake` (written on every Desktop idle owner hook)
    /// and `Binding.pending` are journal fields and the row type denies unknown
    /// fields, so a daemon of an earlier build refuses to start on a journal that
    /// contains them; rolling back
    /// needs a compatible (earlier) journal or a fresh one, and no migration rewrites
    /// rows. A live OpenCode row keeps MESSAGE only when it records its actor as
    /// the root (`Binding.role`): a recorded child, or an earlier build's row
    /// with no actor fact, is restored with MESSAGE withheld, so core refuses a
    /// message to it before acceptance until its own next hook renews it. Current harness policy capabilities bound recovery; unknown/input-wait
    /// lifecycle stays such. No hook is manufactured and no caller/proof record is
    /// restored.
    /// Returns fresh recipient attestations for core to fence before serving.
    pub fn attach_journal(&mut self, path: &Path, now_ms: u64) -> Result<Vec<Attestation>, String> {
        if self.journal.as_deref() == Some(path) {
            return Ok(Vec::new());
        }
        crate::server::private_directory(path.parent().ok_or("route journal lacks parent")?)
            .map_err(|_| "route journal directory refused".to_string())?;
        remove_stale_journal_temps(path, self.owner_uid)?;
        let attempt_path = path.with_extension("attempts.json");
        let attempt_temps_safe = remove_stale_journal_temps(&attempt_path, self.owner_uid).is_ok();
        let snapshot = match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return Err("route journal unreadable".into()),
            Ok(meta) => {
                if !meta.is_file()
                    || meta.uid() != self.owner_uid
                    || meta.mode() & 0o077 != 0
                    || meta.nlink() != 1
                    || meta.len() > MAX_ROUTE_SNAPSHOT_BYTES
                {
                    return Err("route journal is not a bounded private regular file".into());
                }
                let file = std::fs::File::open(path).map_err(|_| "route journal unreadable")?;
                let opened = file
                    .metadata()
                    .map_err(|_| "route journal metadata unreadable")?;
                if (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
                    return Err("route journal changed while opening".into());
                }
                let mut bytes = Vec::new();
                file.take(MAX_ROUTE_SNAPSHOT_BYTES + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|_| "route journal unreadable")?;
                if bytes.len() as u64 > MAX_ROUTE_SNAPSHOT_BYTES {
                    return Err("route journal oversized".into());
                }
                let snapshot: RouteSnapshot =
                    serde_json::from_slice(&bytes).map_err(|_| "route journal malformed")?;
                #[cfg(target_os = "linux")]
                {
                    let mut seen = std::collections::HashSet::new();
                    if snapshot.root_launches.len() > DEFAULT_MAX_BINDINGS
                        || (snapshot.schema < 4 && !snapshot.root_launches.is_empty())
                        || snapshot.root_launches.iter().any(|(address, root)| {
                            !seen.insert(address)
                                || NativeAddress::parse(address).is_err()
                                || root.epoch == 0
                                || root.incarnation.uid != self.owner_uid
                                || root.incarnation.pid <= 1
                                || root.incarnation.pid_namespace_inode == 0
                                || root.incarnation.start_ticks == 0
                                || !os::attempt::canonical_uuid(&root.incarnation.boot_id)
                                || root.observation.as_ref().is_some_and(|observation| {
                                    observation.incarnation != root.incarnation
                                        || !os::attempt::canonical_uuid(&observation.launch_id)
                                })
                        })
                    {
                        return Err("route root capture refused".into());
                    }
                }
                if snapshot.bindings.len() > DEFAULT_MAX_BINDINGS
                    || snapshot.bindings.iter().any(|binding| {
                        binding.discovered.is_some()
                            && (!binding.retired
                                || binding.managed_incarnation.is_some()
                                || binding.wake.is_some())
                            || binding.physical_peer().is_some_and(|identity| {
                                identity.pid != binding.harness.0
                                    || identity.uid != self.owner_uid
                                    || identity.pid_namespace_inode == 0
                                    || identity.start_ticks == 0
                                    || !os::attempt::canonical_uuid(&identity.boot_id)
                            })
                    })
                    || match snapshot.schema {
                        1 => {
                            snapshot.store_id.is_some()
                                || snapshot.attempts.is_some()
                                || snapshot
                                    .bindings
                                    .iter()
                                    .any(|b| b.managed_incarnation.is_some())
                        }
                        2 => !snapshot
                            .store_id
                            .as_deref()
                            .is_some_and(os::attempt::canonical_uuid),
                        3 | 4 => {
                            snapshot.attempts.is_some()
                                || !snapshot
                                    .store_id
                                    .as_deref()
                                    .is_some_and(os::attempt::canonical_uuid)
                        }
                        _ => true,
                    }
                {
                    return Err("route journal version or count refused".into());
                }
                if let Some(ledger) = &snapshot.attempts {
                    ledger.validate()?;
                }
                Some(snapshot)
            }
        };
        let prior_schema = snapshot.as_ref().map_or(0, |snapshot| snapshot.schema);
        let embedded = snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.attempts.clone())
            .unwrap_or_default();
        if let Some(store_id) = snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.store_id.as_ref())
        {
            self.store_id = store_id.clone();
        }
        self.attempt_journal = Some(attempt_path.clone());
        let separate = read_private_journal(&attempt_path, self.owner_uid).and_then(|bytes| {
            bytes
                .map(|bytes| attempt::LedgerFile::decode(&bytes))
                .transpose()
        });
        if matches!(prior_schema, 3 | 4) && !attempt_temps_safe {
            self.attempt_journal_poisoned = true;
        } else if matches!(prior_schema, 3 | 4) {
            match separate {
                Ok(Some(file)) if file.store_id == self.store_id => {
                    self.attempt_ledger = file.ledger
                }
                _ => self.attempt_journal_poisoned = true,
            }
        } else {
            let migrated = if !attempt_temps_safe {
                false
            } else {
                match separate {
                    Ok(Some(file))
                        if prior_schema != 0
                            && (prior_schema == 1 || file.store_id == self.store_id)
                            && serde_json::to_value(&file.ledger).ok()
                                == serde_json::to_value(&embedded).ok() =>
                    {
                        self.store_id = file.store_id;
                        self.attempt_ledger = file.ledger;
                        true
                    }
                    Ok(None) => {
                        self.attempt_ledger = embedded.clone();
                        self.persist_attempt().is_ok()
                    }
                    _ => false,
                }
            };
            if !migrated {
                // Preserve historical receipts and permanent fences until an
                // operator repairs migration, while scrubbing stale keys.
                self.attempt_journal_poisoned = true;
                let mut retained = embedded;
                retained.seal_after_restart(&self.issuer_boot);
                self.legacy_embedded_attempts = Some(retained);
            }
        }
        if let Some(snapshot) = snapshot {
            #[cfg(target_os = "linux")]
            {
                self.root_launches = snapshot.root_launches.into_iter().collect();
            }
            for mut binding in snapshot.bindings {
                if binding.address.host_id != self.config.host_id
                    || binding.epoch == 0
                    || binding.epoch == u64::MAX
                    || NativeAddress::parse(&binding.address.to_canonical_string()).is_err()
                {
                    continue;
                }
                if binding.pending {
                    continue;
                }
                discard_foreign_rollout(&mut binding);
                let state = binding.incarnation_state();
                #[cfg(target_os = "linux")]
                let legacy = binding.birth.is_none() && binding.physical_peer().is_none();
                #[cfg(not(target_os = "linux"))]
                let legacy = false;
                if binding.retired && (!legacy || state == os::IncarnationState::Ended) {
                    self.bindings
                        .entry(binding.address.to_canonical_string())
                        .or_insert(binding);
                    continue;
                }
                // No ordinary authority survives an ambiguous historical PID/second
                // match. Only an ended owner with its exact unspent proof may use
                // the existing Desktop gateway.
                if legacy || state != os::IncarnationState::Live {
                    let configured = self.policy(binding.address.harness).is_some()
                        && private_store(&binding.store, self.owner_uid).is_ok();
                    if state == os::IncarnationState::Ended
                        && configured
                        && binding.address.harness == Harness::CODEX
                        && let Some(wake) = binding.wake.as_mut()
                    {
                        wake.forget_gateway();
                    } else {
                        let recoverable = cfg!(target_os = "linux")
                            && configured
                            && matches!(
                                binding.address.harness,
                                Harness::CODEX | Harness::CLAUDE_CODE
                            );
                        if !binding.retired && state == os::IncarnationState::Ended && !recoverable
                        {
                            continue;
                        }
                        binding.retired = true;
                        binding.lifecycle = Lifecycle::Unknown;
                        binding.capabilities.inject = false;
                        binding.transcript = None;
                        binding.desktop_idle_message = false;
                        binding.desktop_idle_transcript = None;
                        binding.wake = None;
                    }
                }
                if binding.retired || state != os::IncarnationState::Live {
                    self.bindings
                        .entry(binding.address.to_canonical_string())
                        .or_insert(binding);
                    continue;
                }
                #[cfg(target_os = "linux")]
                let facts = os::process_facts_managed(binding.harness.0).filter(|facts| {
                    if let Some(identity) = binding.physical_peer() {
                        facts.kernel_incarnation.as_ref() == Some(identity)
                    } else {
                        binding.birth.as_ref().is_some_and(|(boot, tick)| {
                            os::boot_id() == Some(boot) && facts.start_ticks == Some(*tick)
                        })
                    }
                });
                #[cfg(not(target_os = "linux"))]
                let facts = os::process_facts(binding.harness.0)
                    .filter(|facts| facts.start_time == binding.harness.1);
                let Some(facts) = facts else {
                    continue;
                };
                let Some(policy) = self.policy(binding.address.harness).cloned() else {
                    continue;
                };
                if facts.uid != Some(self.owner_uid)
                    || facts.exe.as_ref() != Some(&binding.executable)
                    || harness_store(&facts, &policy).as_ref() != Some(&binding.store)
                    || private_store(&binding.store, self.owner_uid).is_err()
                    || executable_current(&binding.executable, &facts, self.owner_uid).is_err()
                {
                    continue;
                }
                // Restore starts a new ordinary epoch. Align its compatibility
                // timestamp with this boot's verified process after a clock step.
                #[cfg(target_os = "linux")]
                if binding.birth.is_some() && binding.managed_incarnation.is_none() {
                    binding.harness.1 = facts.start_time;
                }
                // Historic seconds-only routes stay legacy-only; a persisted full
                // managed identity survives only a positive exact kernel recheck.
                #[cfg(target_os = "linux")]
                if binding.managed_incarnation != facts.kernel_incarnation {
                    binding.managed_incarnation = None;
                }
                #[cfg(not(target_os = "linux"))]
                {
                    binding.managed_incarnation = None;
                }
                // A saved exact managed root is the same actor only after a
                // fresh hook. Keep that actor epoch; normal legacy routes still
                // advance their endpoint epoch on daemon restart.
                #[cfg(target_os = "linux")]
                let preserve_root_epoch = self
                    .root_launches
                    .get(&binding.address.to_canonical_string())
                    .is_some_and(|root| {
                        root.observation.is_some()
                            && root.epoch == binding.epoch
                            && binding.managed_incarnation.as_ref() == Some(&root.incarnation)
                    });
                #[cfg(not(target_os = "linux"))]
                let preserve_root_epoch = false;
                if !preserve_root_epoch {
                    binding.epoch = next_epoch(self.epoch_floor, Some(binding.epoch), now_ms)?;
                }
                self.apply_policy(&mut binding, &policy);
                if binding
                    .transcript
                    .as_ref()
                    .is_some_and(|p| !p.starts_with(&binding.store))
                {
                    binding.transcript = None;
                }
                self.bindings
                    .entry(binding.address.to_canonical_string())
                    .or_insert(binding);
            }
        }
        self.journal = Some(path.to_path_buf());
        self.persist_routes()?;
        #[cfg(target_os = "linux")]
        self.attach_frontend_roles(path);
        if !self.attempt_journal_poisoned {
            self.attempt_ledger.seal_after_restart(&self.issuer_boot);
            if self.persist_attempt().is_err() {
                self.attempt_journal_poisoned = true;
            }
        }
        Ok(self
            .bindings
            .values()
            .filter(|b| !b.retired && !b.pending)
            .filter_map(|b| self.attest_recipient(&b.address).ok().map(|(a, _)| a))
            .collect())
    }

    /// The effective harness-level policy of `harness`, or `None` when this
    /// daemon serves no such harness.
    pub(crate) fn policy(&self, harness: Harness) -> Option<&HarnessPolicy> {
        self.policies
            .iter()
            .find(|policy| policy.harness == harness)
    }

    /// What was migrated or ignored from the legacy configuration, for the
    /// operator log and `bridge doctor`: one note per legacy profile, plus one
    /// `legacy_owner_relays_ignored` note (prefixed
    /// [`LEGACY_OWNER_RELAYS_PREFIX`]) when an `owner_relays` table was present;
    /// empty when none was configured.
    pub fn migration_notes(&self) -> &[String] {
        &self.migration_notes
    }

    /// Sets a restored binding's capabilities from the current harness policy:
    /// the saved capabilities are only ever narrowed, message is not granted on a
    /// host that disabled it, and the policy label replaces the saved one.
    /// An OpenCode row recorded as a child is never qualified for MESSAGE, and
    /// one without a recorded actor (an earlier build's row) is restored with
    /// MESSAGE withheld, so core refuses messages to it before acceptance until
    /// its own next hook records the actor (see [`Registry::admit_hook`]).
    fn apply_policy(&self, binding: &mut Binding, policy: &HarnessPolicy) {
        let opencode = binding.address.harness == Harness::OPENCODE;
        binding.qualified = Capabilities {
            inject: policy.inject,
            message: policy.message
                && !self.message_disabled.contains(&binding.address.harness)
                && !(opencode && binding.role == Some(ActorRole::Child)),
        };
        binding.capabilities.inject &= binding.qualified.inject;
        binding.capabilities.message &= binding.qualified.message;
        if opencode && binding.role.is_none() {
            binding.capabilities.message = false;
        }
        binding.version = POLICY_LABEL.to_string();
    }

    /// Atomically fsyncs the bounded verified-route snapshot with mode 0600 and
    /// an owner-only parent directory. Failure is reported without payload/path
    /// diagnostics; a failed write leaves the previous snapshot intact. No-op
    /// when persistence is disabled for an isolated registry, and when the
    /// snapshot is byte-identical to the one this registry last committed with
    /// no failed or uncertain commit since: the durable file already holds
    /// exactly these bytes (only this daemon writes its private journal), so a
    /// hook that changed no route costs no write or fsync.
    fn persist_routes(&mut self) -> Result<(), String> {
        let Some(path) = &self.journal else {
            return Ok(());
        };
        let bytes = serde_json::to_vec(&RouteSnapshot {
            schema: if self.legacy_embedded_attempts.is_some() {
                2
            } else {
                4
            },
            store_id: Some(self.store_id.clone()),
            bindings: self.bindings.values().cloned().collect(),
            attempts: self.legacy_embedded_attempts.clone(),
            #[cfg(target_os = "linux")]
            root_launches: if self.legacy_embedded_attempts.is_some() {
                Vec::new()
            } else {
                self.root_launches
                    .iter()
                    .map(|(key, root)| (key.clone(), root.clone()))
                    .collect()
            },
        })
        .map_err(|_| "route snapshot encoding failed")?;
        if bytes.len() as u64 > MAX_ROUTE_SNAPSHOT_BYTES {
            return Err("route snapshot oversized".into());
        }
        let digest = crate::server::sha256_hex(&bytes);
        if self
            .routes_committed
            .as_ref()
            .is_some_and(|(committed, sha)| committed == path && *sha == digest)
        {
            return Ok(());
        }
        let committed = write_private_journal(path, &bytes);
        self.routes_committed = committed.is_ok().then(|| (path.clone(), digest));
        committed
    }

    /// Re-observes the lifecycle of a known live interactive Claude route stuck at
    /// `Unknown` from fresh native session metadata. No address is ever created
    /// here (registration comes only from the harness's own hook), and every other
    /// known address (ended or held tombstones, input-waiting or already-observed
    /// routes) is left alone.
    ///
    /// Only a fresh owned descriptor in the route's own store that positively
    /// reports `idle` or `busy` for exactly the recorded session, PID and start
    /// time, executable and store, written at or after the process start (proven
    /// without a clock discontinuity, see `os::clock`), sets the
    /// lifecycle (same epoch, no capability or caller change, journaled with
    /// rollback on failure). The store must still be a canonical owner-only
    /// directory, the process a marked harness running a trusted executable that
    /// is the build it loaded. An unreadable, unknown-status, stale,
    /// foreign-store or reused-PID descriptor changes nothing; nothing is inferred
    /// from the earlier saved state.
    pub(crate) fn discover_claude_recipient(
        &mut self,
        address: &NativeAddress,
    ) -> Result<(), String> {
        let key = address.to_canonical_string();
        let Some(known) = self.bindings.get(&key).cloned() else {
            return Ok(());
        };
        if known.retired
            || known.pending
            || known.lifecycle != Lifecycle::Unknown
            || address.host_id != self.config.host_id
            || address.harness != Harness::CLAUDE_CODE
        {
            return Ok(());
        }
        if known.incarnation_state() != os::IncarnationState::Live {
            return Ok(());
        }
        let Some(policy) = self.policy(Harness::CLAUDE_CODE).cloned() else {
            return Ok(());
        };
        let Some(hint) =
            crate::claude::session_hint(&known.store, &address.native_session_id, self.owner_uid)
        else {
            return Ok(());
        };
        let Some(facts) = os::process_facts(hint.pid) else {
            return Ok(());
        };
        let same_incarnation = if let Some(identity) = &known.managed_incarnation {
            hint.pid == identity.pid
                && os::attempt::kernel_incarnation(identity.pid, identity.uid)
                    .ok()
                    .as_ref()
                    == Some(identity)
        } else {
            (facts.pid, facts.start_time) == known.harness
        };
        if facts.uid != Some(self.owner_uid)
            || !same_incarnation
            || !descriptor_written_after_start(&facts, hint.written_at)
            || facts.exe.as_ref() != Some(&known.executable)
            || harness_store(&facts, &policy).as_ref() != Some(&known.store)
            || private_store(&known.store, self.owner_uid).is_err()
            || !product_marked(&facts, &policy)
            || executable_current(&known.executable, &facts, self.owner_uid).is_err()
        {
            return Ok(());
        }
        if let Some(identity) = &known.managed_incarnation
            && os::attempt::kernel_incarnation(identity.pid, identity.uid)
                .ok()
                .as_ref()
                != Some(identity)
        {
            return Ok(());
        }
        let mut observed = known.clone();
        observed.lifecycle = hint.lifecycle;
        self.bindings.insert(key.clone(), observed);
        if let Err(error) = self.persist_routes() {
            self.bindings.insert(key, known);
            return Err(error);
        }
        Ok(())
    }

    /// Never grants the message capability for `harness` (the host cannot
    /// run its carrier safely). Applies to bindings renewed afterwards; the
    /// daemon calls it before serving.
    pub fn disable_message(&mut self, harness: Harness) {
        if !self.message_disabled.contains(&harness) {
            self.message_disabled.push(harness);
        }
    }

    /// Whether the host explicitly disabled this harness's message carrier.
    /// This verdict grants no delivery authority; enabled routes still require
    /// a fully validated message candidate.
    pub(crate) fn message_is_disabled(&self, harness: Harness) -> bool {
        self.message_disabled.contains(&harness)
    }

    /// The only user id this registry accepts (the daemon's own user).
    pub(crate) fn owner_uid(&self) -> u32 {
        self.owner_uid
    }

    /// The configured host id.
    pub fn host_id(&self) -> &str {
        &self.config.host_id
    }

    /// Skews only legacy second-resolution fixture fields without changing the
    /// genuine managed kernel identities, to test that they are not consulted.
    #[cfg(all(target_os = "linux", any(test, feature = "test-fixtures")))]
    #[doc(hidden)]
    pub fn fixture_skew_legacy_seconds(&mut self, address: &NativeAddress, call: &str) {
        self.fixture_skew_binding_seconds(address);
        let records = self.calls.get_mut(call).expect("fixture call");
        let record = records
            .iter_mut()
            .find(|record| record.launch_observation.is_some())
            .expect("fixture managed observation");
        record.harness.1 = record.harness.1.saturating_add(47);
    }

    /// Skews only a managed binding's legacy seconds for a synthetic route test.
    #[cfg(all(target_os = "linux", any(test, feature = "test-fixtures")))]
    #[doc(hidden)]
    pub fn fixture_skew_binding_seconds(&mut self, address: &NativeAddress) {
        let binding = self
            .bindings
            .get_mut(&address.to_canonical_string())
            .expect("fixture binding");
        assert!(binding.managed_incarnation.is_some());
        binding.harness.1 = binding.harness.1.saturating_add(23);
    }

    /// Advances only the synthetic managed-expiry sweep in fixture tests.
    #[cfg(all(target_os = "linux", any(test, feature = "test-fixtures")))]
    #[doc(hidden)]
    pub fn fixture_expire_managed(&mut self, now_ms: u64) -> Result<(), CorrelationError> {
        self.expire_attempt_contexts(now_ms)
    }

    /// Evicts a spent, unclaimed synthetic call to exercise durable source fences.
    #[cfg(all(target_os = "linux", any(test, feature = "test-fixtures")))]
    #[doc(hidden)]
    pub fn fixture_evict_spent_call(&mut self, call: &str) -> bool {
        if !self.calls.get(call).is_some_and(|records| {
            !records.is_empty()
                && records
                    .iter()
                    .all(|record| record.consumed && !record.claimed)
        }) {
            return false;
        }
        self.calls.remove(call);
        self.call_order.retain(|entry| entry != call);
        true
    }

    /// Redirects only the synthetic managed journal to an unavailable parent.
    #[cfg(all(target_os = "linux", any(test, feature = "test-fixtures")))]
    #[doc(hidden)]
    pub fn fixture_fail_managed_commit(&mut self) {
        let parent = self
            .journal
            .as_ref()
            .and_then(|path| path.parent())
            .expect("fixture journal");
        self.attempt_journal = Some(parent.join("missing-fixture-parent/attempts.json"));
    }

    /// Redirects only a synthetic route journal to an unavailable parent and
    /// returns its original path so the fixture may restore legacy operation.
    #[cfg(all(target_os = "linux", any(test, feature = "test-fixtures")))]
    #[doc(hidden)]
    pub fn fixture_fail_route_commit(&mut self) -> PathBuf {
        let original = self.journal.clone().expect("fixture route journal");
        self.journal = Some(
            original
                .parent()
                .expect("fixture parent")
                .join("missing-fixture-parent/bindings.json"),
        );
        original
    }

    /// Restores the exact route-journal path returned by the synthetic fixture.
    #[cfg(all(target_os = "linux", any(test, feature = "test-fixtures")))]
    #[doc(hidden)]
    pub fn fixture_restore_route_commit(&mut self, original: PathBuf) {
        self.journal = Some(original);
    }

    /// Resolves the harness a channel peer belongs to.
    ///
    /// The peer must run as the owner, and `harness` must be enabled by the
    /// harness policy. Its nearest ancestor that is not an allowlisted
    /// intermediate is the harness process: it must run as the owner, carry the
    /// positive product marker ([`product_marked`]: the product name or a
    /// configured marker in its resolved executable path; an inherited
    /// environment variable never counts), have an executable that is a regular file owned by the owner or
    /// root, not writable by group or other and the build that process loaded
    /// ([`executable_current`]), and a store, derived from its own
    /// environment, that is a canonical directory owned by the owner and not
    /// writable by group or other ([`private_store`]). No store path and no
    /// executable is predeclared.
    ///
    /// `frontend` is true only for a Codex MCP caller attestation: then the
    /// peer's direct parent alone may be the signed Node frontend hop (see
    /// [`signed_node_hop`]) and is skipped before the walk; hooks never get it.
    fn harness_of(
        &self,
        peer: PeerIdentity,
        harness: Harness,
        frontend: bool,
    ) -> Result<HarnessMatch, CorrelationError> {
        prove_harness(&self.harness_probe(harness), peer, harness, frontend)
    }

    /// The immutable configuration [`prove_harness`] reads for `harness`,
    /// copied so the proof can run after the registry lock is released.
    pub(crate) fn harness_probe(&self, harness: Harness) -> HarnessProbe {
        HarnessProbe {
            owner_uid: self.owner_uid,
            managed: !self.config.managed_tools.is_empty(),
            intermediates: self.config.intermediates.clone(),
            policy: self.policy(harness).cloned(),
        }
    }

    /// Hashes every configured relay and backend executable into the digest
    /// cache, blocking the caller for the whole read. It is the startup warm-up
    /// ([`Registry::new`] already runs it, so consumers need not): never call it on
    /// a registry that is shared and serving, since that would hash under the
    /// lock. A serving daemon refreshes the cache with `refresh_stale` instead,
    /// which hashes outside the lock. Calling it again is idempotent: a file whose
    /// identity is already cached is not read again (it only reports the counts,
    /// as the daemon does for its log), and only a file that changed since is
    /// re-hashed, replacing the superseded identities of that path. The work is
    /// one streamed read per distinct configured path, bounded by the file sizes
    /// (about 1.6 s for 246 MB in an optimized build, tens of seconds
    /// unoptimized). Each file is hashed for real, never trusted from its
    /// configured digest, and cached only when its file identity (path, device
    /// and inode, length, nanosecond mtime and ctime) is the same before and
    /// after the read.
    ///
    /// Qualified afterwards: exactly the files whose cached digest equals the
    /// configured one for the file's current identity. Not qualified, with a `NotEvidence`
    /// refusal from every route that needs the file: a configured file that was
    /// missing, unreadable or changing at this call, one whose real digest is not
    /// the configured one (a new build is never accepted by hashing it), and any
    /// file installed, replaced or modified later until `refresh_stale` has
    /// hashed its new identity (even a same-size rewrite within the same second);
    /// other cached executables keep attesting. Returns `(cached, skipped)` path
    /// counts.
    pub fn warm_digests(&mut self) -> (usize, usize) {
        self.refresh_blocking();
        let paths = self.configured_paths();
        let cached = paths
            .iter()
            .filter(|path| file_key(path).is_some_and(|key| self.digests.contains_key(&key)))
            .count();
        (cached, paths.len() - cached)
    }

    /// How many configured relay and audience executable entries
    /// cannot attest right now: the file is missing, unreadable, changed since it
    /// was hashed or not hashed, or its real hashed digest differs from the
    /// configured one. One entry counts once, so the number is bounded by the
    /// configuration.
    ///
    /// It only stats files and compares the cached real digests with the
    /// configured ones (never trusting the configured value, never reading
    /// a file), so it is cheap and safe at startup, after
    /// [`Registry::new`], to tell the operator that a route is
    /// unqualified. It does not look at any process.
    pub fn unqualified_executables(&self) -> usize {
        self.config
            .relays
            .iter()
            .filter(|relay| {
                !file_key(&relay.path)
                    .and_then(|key| self.digests.get(&key))
                    .is_some_and(|actual| actual.eq_ignore_ascii_case(&relay.sha256))
            })
            .count()
    }

    /// Proves the loaded build of a configured relay, audience or other Bridge
    /// executable (never a native recipient's binary): the process `facts` runs
    /// exactly the file `exe` ([`os::loaded_executable`]: the descriptor opened on
    /// `/proc/<pid>/exe` has exactly the identity `exe` resolves to, on a mount
    /// where the kernel denies writes to a running executable, with the process
    /// incarnation unchanged around the whole proof) and the digest hashed by
    /// [`Registry::warm_digests`] or [`refresh_stale`] for the *descriptor's* exact
    /// file identity (device, inode, length, nanosecond mtime and ctime, under
    /// the configured path) equals `qualified`.
    ///
    /// What this proves: the inode the process mapped cannot have been written
    /// since it was loaded (the kernel refuses to open a running executable for
    /// writing on the allowed filesystems), a replacement by rename is a
    /// different inode and is refused, so the bytes of that inode, hashed at any
    /// later time under the same identity, are the bytes the process runs. The
    /// digest is looked up by the loaded descriptor's identity, never by
    /// resolving `exe` again, so swapping the file or a parent directory between
    /// two resolutions cannot pair the loaded file with another file's digest. No
    /// wall clock is consulted: a clock step cannot make a later change look
    /// older than the process, and a metadata-only change (chmod, `touch`, link)
    /// moves the nanosecond ctime and so needs a new digest identity
    /// ([`refresh_stale`], automatic and outside this lock) but does not change the
    /// loaded build. A file on any other filesystem (network, FUSE, overlay,
    /// unknown) is refused: the kernel gives no such promise there. It does not
    /// defend against code with the power to write the device itself or to swap
    /// the kernel's view (root).
    ///
    /// Never reads the file: a file without a cached digest for its current
    /// identity (missing, or installed, replaced or changed since the last
    /// refresh) is refused as unqualified until [`refresh_stale`] has hashed
    /// it, so this is safe under the registry lock. A different real digest is
    /// refused as "not the configured build" however it got there.
    fn verify_loaded(
        &self,
        exe: &Path,
        facts: &ProcessFacts,
        qualified: &str,
    ) -> Result<(), CorrelationError> {
        self.verify_loaded_for(os::loaded::Route::Ordinary, exe, facts, qualified)
    }

    /// [`Registry::verify_loaded`] for a digest-pinned managed attempt-binding
    /// peer (the owner-v2 Run server, a Run reader, a managed frontend): the
    /// same proof on Linux, refused on platforms without immutable loaded-build
    /// evidence.
    ///
    /// A pinned digest identifies the code a peer runs only while nothing else
    /// decides that code, so this also requires, to the level Agent Run and
    /// Agent Pool prove their peers ([`bridge_protocol::peer_proof`]): the pin
    /// names no generic interpreter, `/etc/ld.so.preload` is absent or blank,
    /// and the process started without any `LD_*` variable and has no tracer,
    /// checked before the loaded-build proof and again after the digest inside
    /// it (so its closing incarnation check covers them).
    fn verify_managed_loaded(
        &self,
        exe: &Path,
        facts: &ProcessFacts,
        qualified: &str,
    ) -> Result<(), CorrelationError> {
        #[cfg(target_os = "linux")]
        {
            use bridge_protocol::peer_proof;
            let clean =
                || peer_proof::clean_process(facts.pid) && peer_proof::loader_preload_safe();
            if peer_proof::forbidden_interpreter(exe) || !clean() {
                return Err(CorrelationError::NotEvidence(
                    "managed peer runs under a loader override, a tracer or an interpreter; loaded build unproven".into(),
                ));
            }
            os::loaded::prove_loaded(os::loaded::Route::Managed, facts, exe, |loaded| {
                self.digest_matches(&key_of(exe, loaded), qualified)?;
                if clean() {
                    Ok(())
                } else {
                    Err("managed peer gained a loader override or a tracer during the proof")
                }
            })
            .map(|_| ())
            .map_err(|reason| CorrelationError::NotEvidence(reason.into()))
        }
        #[cfg(not(target_os = "linux"))]
        self.verify_loaded_for(os::loaded::Route::Managed, exe, facts, qualified)
    }

    /// The loaded-build and digest proof of `route`.
    fn verify_loaded_for(
        &self,
        route: os::loaded::Route,
        exe: &Path,
        facts: &ProcessFacts,
        qualified: &str,
    ) -> Result<(), CorrelationError> {
        os::loaded::prove_loaded(route, facts, exe, |loaded| {
            self.digest_matches(&key_of(exe, loaded), qualified)
        })
        .map(|_| ())
        .map_err(|reason| CorrelationError::NotEvidence(reason.into()))
    }

    /// The digest half of [`Registry::verify_loaded`], with no process: the
    /// current file identity of `exe` has a hashed digest equal to `qualified`.
    ///
    /// # Errors
    ///
    /// The file is unreadable, has no hashed digest for its current identity, or
    /// its digest is not `qualified`.
    fn verify_digest(&self, exe: &Path, qualified: &str) -> Result<(), CorrelationError> {
        let key = file_key(exe).ok_or_else(|| {
            CorrelationError::NotEvidence("configured executable unreadable".into())
        })?;
        self.digest_matches(&key, qualified)
            .map_err(|reason| CorrelationError::NotEvidence(reason.into()))
    }

    /// Whether the digest hashed for exactly the file identity `key` is
    /// `qualified`.
    ///
    /// # Errors
    ///
    /// No digest was hashed for that identity, or it is another build.
    fn digest_matches(&self, key: &FileKey, qualified: &str) -> Result<(), &'static str> {
        let Some(digest) = self.digests.get(key) else {
            return Err(
                "configured executable has no hashed digest for its current file identity (new, replaced or modified since the last hash); unqualified until it is hashed again",
            );
        };
        if !digest.eq_ignore_ascii_case(qualified) {
            return Err("executable digest is not the configured build");
        }
        Ok(())
    }

    /// Admits one hook event from a channel peer.
    ///
    /// Verifies the peer's harness, parses the payload, renews the binding
    /// when needed (new incarnation, the owner's own non-`compact`
    /// `SessionStart`, first sight), applies
    /// the lifecycle transition, records `PreToolUse` calls and decides
    /// whether this event may drain inject. Refuses (and changes nothing)
    /// on a non-harness peer, a malformed payload, or an address held by
    /// another live incarnation. A route-journal failure restores the previous
    /// binding and records no caller/context evidence for the refused event.
    /// Root Desktop SessionEnd can retain only prior positive owner Inactive
    /// message eligibility and the exact owned regular sessions transcript inode;
    /// retirement and Unknown lifecycle remain, and renewal clears both facts.
    /// OpenCode bindings record their actor (`Binding.role`, from the hook:
    /// root without `agent_id`, child with it). A child (its own address, never
    /// positively idle) is bound without the MESSAGE capability, so core refuses
    /// a message to it before acceptance; its `Stop` never makes it idle; its
    /// own `SessionEnd` retires its binding with Unknown lifecycle. An OpenCode
    /// binding whose recorded actor differs from, or lacks, this hook's actor
    /// (an earlier build's row, restored with MESSAGE withheld) is renewed with
    /// a new epoch, so a root regains MESSAGE and a child keeps it withdrawn.
    /// Caller attestation is unchanged.
    ///
    /// The binding's namespace and capabilities come from the harness-level policy
    /// of the matched harness, its store from the harness process's own
    /// environment (proven canonical and owner-only), and it records the
    /// executable the verified process actually runs. A fresh session in any such
    /// store registers from its genuine hook with no pre-enrollment. After the
    /// lifecycle transition a
    /// Codex Desktop owner's **positive** idle event (the owner's own session
    /// start, `Stop` or idle-prompt notification, never an event that merely
    /// leaves an earlier `Inactive` in place) re-stamps the idle proof: the
    /// retained transcript must be the owned regular file inside the store's
    /// sessions directory whose first line (up to 1 MiB) is the `session_meta`
    /// record of exactly this thread, read with its length, nanosecond times and
    /// last 64 KiB from one stable descriptor; any other lifecycle, a retirement
    /// or an unreadable transcript leaves no proof, and a `SessionEnd` keeps only
    /// the proof stamped before it under the narrow retired-Desktop idle
    /// exception. Every refusal above (another live incarnation, route-journal
    /// failure with rollback, a peer that is not a marked harness) keeps the private endpoint
    /// epoch, lifecycle and permission fences: labels, PIDs and model text never
    /// become evidence.
    pub fn admit_hook(
        &mut self,
        peer: PeerIdentity,
        harness: Harness,
        payload: &HookPayload,
        now_ms: u64,
    ) -> Result<HookAdmission, CorrelationError> {
        let evidence = probe_hook(&self.harness_probe(harness), peer, harness, payload);
        self.admit_proven_hook(harness, payload, now_ms, evidence)
    }

    /// [`Registry::admit_hook`] with the process evidence that [`probe_hook`]
    /// read before the caller took the registry lock, so a burst of hooks does
    /// not serialize behind each other's process reads.
    ///
    /// The payload is checked first and the claim-capacity refusals come before
    /// the proof's own refusal, exactly as in [`Registry::admit_hook`]. Before
    /// anything is decided or changed, the peer and the harness must still be
    /// the incarnations the proof read (the harness's full kernel identity when
    /// it was sampled, else its start tick, and the peer's start tick); a hook
    /// whose peer or harness was replaced in between is refused as not
    /// evidence. Every registry decision is then taken under the caller's
    /// lock, from the registry state of this moment.
    pub(crate) fn admit_proven_hook(
        &mut self,
        harness: Harness,
        payload: &HookPayload,
        now_ms: u64,
        evidence: HookEvidence,
    ) -> Result<HookAdmission, CorrelationError> {
        let (kind, session, agent) = hook_shape(harness, payload)?;
        if kind == HookKind::PreToolUse && payload.tool_use_id.is_some() {
            self.expire_attempt_contexts(now_ms)?;
            self.ensure_call_capacity()?;
        }
        let matched = evidence.matched?;
        if !matched.still_current() {
            return Err(CorrelationError::NotEvidence(
                "hook peer or harness changed during admission".into(),
            ));
        }
        // Captured only at this original hook (see [`probe_hook`]). Missing or
        // changed evidence stays absent; legacy observations remain independent
        // of managed authority.
        #[cfg(target_os = "linux")]
        let launch_observation = evidence.launch_observation;
        // Claude children share the root session's address; Codex children
        // are their own threads with their own addresses; any other harness
        // follows its profile.
        let (role, native_id, address_session) = match (&agent, matched.policy.child_address()) {
            (None, _) => (ActorRole::Root, session.clone(), session.clone()),
            (Some(agent), ChildAddress::Shared) => {
                (ActorRole::Child, agent.clone(), session.clone())
            }
            (Some(agent), ChildAddress::Own) => (ActorRole::Child, agent.clone(), agent.clone()),
        };
        let address = NativeAddress::new(
            self.config.host_id.clone(),
            harness,
            matched.policy.namespace.clone(),
            address_session,
        )
        .map_err(|error| CorrelationError::NotEvidence(error.to_string()))?;
        let key = address.to_canonical_string();
        // An OpenCode child never becomes positively idle (it does not own a
        // wakeable session), so no MESSAGE to it could ever be delivered: its
        // binding never advertises the capability and core refuses such a
        // publication before acceptance instead of holding it forever.
        let opencode_child = harness == Harness::OPENCODE && role == ActorRole::Child;
        let capabilities = Capabilities {
            inject: matched.policy.inject,
            message: matched.policy.message
                && !self.message_disabled.contains(&harness)
                && !opencode_child,
        };
        let transcript = payload
            .transcript_path
            .as_deref()
            .map(PathBuf::from)
            .filter(|path| path.is_absolute() && path.starts_with(&matched.store));

        let previous_binding = self.bindings.get(&key).cloned();
        if previous_binding
            .as_ref()
            .is_some_and(|old| old.store != matched.store)
        {
            return Err(CorrelationError::Conflicting(
                "address belongs to a different native store".into(),
            ));
        }
        self.admit_beside_session(&key, &matched.store, matched.incarnation)?;
        // Capture the first observed root launch directly, independently of a
        // Pool call. A restored row is not an original hook. Once a process
        // has been observed without an original root capture, no later hook
        // from that incarnation may manufacture one, including after restart.
        #[cfg(target_os = "linux")]
        if self.root_launches.len() >= DEFAULT_MAX_BINDINGS {
            self.root_launches
                .retain(|_, root| root_capture_may_be_live(root));
        }
        #[cfg(target_os = "linux")]
        let first_root_launch = matched.kernel_incarnation.as_ref().and_then(|identity| {
            if self.config.managed_tools.is_empty()
                || self.root_capture_poisoned
                || self.legacy_embedded_attempts.is_some()
                || (!self.root_launches.contains_key(&key)
                    && self.root_launches.len() >= DEFAULT_MAX_BINDINGS)
                || role != ActorRole::Root
                || !matched.managed_ancestry
                || (harness != Harness::CODEX && harness != Harness::CLAUDE_CODE)
                || !root_started_after_issuer(self.issuer_process_incarnation.as_ref(), identity)
                || self
                    .root_launches
                    .get(&key)
                    .is_some_and(|old| old.incarnation == *identity)
            {
                return None;
            }
            let captures: Vec<_> = self
                .root_launches
                .values()
                .filter(|old| old.incarnation == *identity)
                .collect();
            let seen_process = self
                .bindings
                .values()
                .filter(|old| old.discovered.is_none())
                .any(|old| {
                    old.managed_incarnation.as_ref() == Some(identity)
                        || (old.managed_incarnation.is_none() && old.harness.0 == identity.pid)
                });
            let fresh = if captures.is_empty() {
                !seen_process
            } else {
                captures
                    .iter()
                    .all(|old| old.armed && old.observation.is_some())
            };
            fresh.then(|| {
                let observation = if kind == HookKind::PreToolUse {
                    launch_observation.clone()
                } else {
                    os::attempt::capture_launch(identity.pid, self.owner_uid)
                        .ok()
                        .filter(|capture| capture.incarnation == *identity)
                };
                (identity.clone(), observation)
            })
        });
        #[cfg(target_os = "linux")]
        if previous_binding
            .as_ref()
            .is_some_and(|binding| binding.requires_managed_ancestry())
            && (matched.kernel_incarnation.is_none() || !matched.managed_ancestry)
        {
            return Err(CorrelationError::NotEvidence(
                "managed ancestry is unavailable".into(),
            ));
        }
        // A duplicate managed-server end cannot start a new session or recreate
        // an idle proof. Keep the exact unspent proof only for the same process
        // and transcript; delivery still revalidates both before native I/O.
        let repeated_live_end = cfg!(target_os = "linux")
            && harness == Harness::CODEX
            && kind == HookKind::SessionEnd
            && role == ActorRole::Root
            && previous_binding.as_ref().is_some_and(|binding| {
                binding.retired
                    && !binding.pending
                    && !binding.desktop_idle_message
                    && {
                        #[cfg(target_os = "linux")]
                        {
                            match (&binding.managed_incarnation, &matched.kernel_incarnation) {
                                (Some(old), Some(new)) => old == new,
                                _ => binding.harness == matched.incarnation,
                            }
                        }
                        #[cfg(not(target_os = "linux"))]
                        {
                            binding.harness == matched.incarnation
                        }
                    }
                    && binding.capabilities.message
                    && matched.policy.message
                    && binding.wake.is_some()
                    && payload
                        .transcript_path
                        .as_deref()
                        .is_none_or(|path| binding.transcript.as_deref() == Some(Path::new(path)))
            });
        // Once a binding and hook both carry full identity, all hooks use it;
        // seconds-only legacy bindings retain their existing behavior.
        #[cfg(target_os = "linux")]
        let managed_identity = matched
            .kernel_incarnation
            .as_ref()
            .filter(|_| {
                previous_binding
                    .as_ref()
                    .is_some_and(|binding| binding.managed_incarnation.is_some())
            })
            .or_else(|| {
                launch_observation
                    .as_ref()
                    .filter(|_| role == ActorRole::Root)
                    .filter(|_| {
                        payload.tool_name.as_deref().is_some_and(|tool| {
                            self.config.managed_tools.iter().any(|mapping| {
                                mapping.commands.iter().any(|command| {
                                    managed_tool_name(harness, &mapping.server, command)
                                        .is_some_and(|name| tool == name)
                                })
                            })
                        })
                    })
                    .map(|launch| &launch.incarnation)
            });
        #[cfg(not(target_os = "linux"))]
        let managed_identity: Option<&os::attempt::KernelIncarnation> = None;
        #[cfg(target_os = "linux")]
        if let Some(old) = previous_binding
            .as_ref()
            .filter(|old| old.discovered.is_some())
        {
            let actual = os::attempt::kernel_incarnation(matched.incarnation.0, self.owner_uid)
                .map_err(|_| {
                    CorrelationError::Unavailable("hook harness identity unavailable".into())
                })?;
            if old.physical_peer() != Some(&actual) {
                old.require_ended()?;
            }
        }
        #[cfg(target_os = "linux")]
        let birth = matched
            .harness_ticks
            .and_then(|ticks| Some((os::boot_id()?.to_owned(), ticks)));
        #[cfg(not(target_os = "linux"))]
        let birth = None;
        let (renewed, previous_epoch) = if let Some(identity) = managed_identity {
            let (changed, epoch) = managed_binding_decision(self.bindings.get(&key), identity)?;
            let start = starts_own_session(kind, role, &matched.policy, payload);
            ((changed && !repeated_live_end) || start, epoch)
        } else {
            match self.bindings.get(&key) {
                Some(binding)
                    if binding.harness != matched.incarnation
                        || binding
                            .birth
                            .as_ref()
                            .is_some_and(|stored| Some(stored) != birth.as_ref()) =>
                {
                    binding.require_ended()?;
                    (true, Some(binding.epoch))
                }
                // An OpenCode binding without this actor recorded (an earlier
                // build's row, restored with MESSAGE withheld) is renewed from the
                // address's own hook, so core records the actor's true capability.
                Some(binding) => (
                    starts_own_session(kind, role, &matched.policy, payload)
                        || (binding.retired && !repeated_live_end)
                        || binding.pending
                        || (harness == Harness::OPENCODE && binding.role != Some(role)),
                    Some(binding.epoch),
                ),
                None => (true, None),
            }
        };
        if renewed {
            let registered = self.supervised.get(&key).map(|session| session.epoch);
            let previous_epoch = previous_epoch.max(registered);
            let epoch = next_epoch(self.epoch_floor, previous_epoch, now_ms)
                .map_err(CorrelationError::Unavailable)?;
            self.evict_bindings();
            if !self.bindings.contains_key(&key) && self.bindings.len() >= DEFAULT_MAX_BINDINGS {
                return Err(CorrelationError::Unavailable(
                    "verified route capacity exhausted".into(),
                ));
            }
            self.bindings.insert(
                key.clone(),
                Binding {
                    address: address.clone(),
                    harness: matched.incarnation,
                    #[cfg(target_os = "linux")]
                    managed_incarnation: (!self.config.managed_tools.is_empty()
                        && (matched.managed_ancestry
                            || previous_binding
                                .as_ref()
                                .is_none_or(|old| old.discovered.is_none()))
                        && (harness == Harness::CODEX || harness == Harness::CLAUDE_CODE))
                        .then(|| matched.kernel_incarnation.clone())
                        .flatten(),
                    #[cfg(not(target_os = "linux"))]
                    managed_incarnation: None,
                    epoch,
                    capabilities,
                    qualified: capabilities,
                    version: POLICY_LABEL.to_string(),
                    lifecycle: Lifecycle::Unknown,
                    transcript: None,
                    store: matched.store.clone(),
                    executable: matched.executable.clone(),
                    birth,
                    discovered: None,
                    retired: false,
                    desktop_idle_message: false,
                    desktop_idle_transcript: None,
                    wake: None,
                    pending: false,
                    role: (harness == Harness::OPENCODE).then_some(role),
                    supervised: None,
                },
            );
        } else if let Some(binding) = self.bindings.get_mut(&key)
            && binding.birth.is_none()
        {
            binding.birth = birth;
        }
        let owner_uid = self.owner_uid;
        let binding = self.bindings.get_mut(&key).expect("binding inserted above");
        let prior_wake = binding.wake.take();
        let retained_path = transcript
            .as_ref()
            .is_none_or(|path| binding.transcript.as_ref() == Some(path));
        if harness == Harness::CODEX && role == ActorRole::Child {
            let suffix = format!("-{}.jsonl", binding.address.native_session_id);
            binding.transcript = transcript
                .or_else(|| binding.transcript.take())
                .filter(|path| path.to_str().is_some_and(|p| p.ends_with(&suffix)));
        } else if transcript.is_some() {
            binding.transcript = transcript;
        }
        if kind == HookKind::SessionEnd && role == ActorRole::Root {
            binding.desktop_idle_transcript = if harness == Harness::CODEX
                && binding.lifecycle == Lifecycle::Inactive
                && retained_path
                && os::process_env(binding.harness.0, "CODEX_APP_TOOLS_PIPE_PATH").is_some()
            {
                retained_transcript(binding, self.owner_uid)
            } else {
                None
            };
            binding.desktop_idle_message = binding.desktop_idle_transcript.is_some();
            binding.retired = true;
        } else if kind == HookKind::SessionEnd && opencode_child {
            // The child's own address ended (its native session was deleted):
            // retire it truthfully; there is no idle exception for a child.
            binding.retired = true;
        }
        #[cfg(target_os = "linux")]
        let live_end_idle = live_end_idle_proof(
            binding,
            kind,
            role,
            retained_path,
            owner_uid,
            &matched.policy,
        );
        binding.lifecycle = next_lifecycle(binding.lifecycle, kind, role, &matched.policy, payload);
        // ponytail: one bounded transcript read per idle hook under the lock (head line up to 1 MiB, last 64 KiB); stamp from a worker if hook rates ever matter.
        // The proof is re-stamped only by a positive owner idle event, never by an
        // event that merely leaves an earlier `Inactive` in place (a shared-address subagent stop,
        // a Claude child's stop, an unrelated notification): those keep the proof
        // stamped at the real idle, and any non-idle lifecycle clears it.
        binding.wake = if harness != Harness::CODEX
            || binding.retired
            || binding.lifecycle != Lifecycle::Inactive
        {
            None
        } else if is_positive_idle_event(kind, role, &matched.policy, payload) {
            os::process_env(binding.harness.0, "CODEX_APP_TOOLS_PIPE_PATH")
                .and_then(|_| gateway::read_stamp(binding, owner_uid))
        } else {
            prior_wake.clone()
        };
        if kind == HookKind::SessionEnd && role == ActorRole::Root && binding.desktop_idle_message {
            // The narrow retired-Desktop idle exception keeps the proof stamped at
            // the positive idle before the end; every other end clears it.
            binding.wake = prior_wake.clone();
        }
        #[cfg(target_os = "linux")]
        if repeated_live_end && retained_path {
            // Preserve only the earlier stamp, never mint a proof for this end.
            binding.wake = prior_wake;
        } else if let Some(live_end_idle) = live_end_idle {
            // The existing gateway explicitly rejects this retired non-Desktop
            // shape. Preserve a separate exact idle stamp for the live server.
            binding.wake = Some(live_end_idle);
        }
        let binding = binding.clone();
        // A root capture and its verified binding are committed in the same
        // snapshot. Restored captures are inert until this fresh root hook has
        // matched the exact saved incarnation, session and actor epoch.
        #[cfg(target_os = "linux")]
        if role == ActorRole::Root {
            if let Some((incarnation, observation)) = first_root_launch {
                self.root_launches.insert(
                    key.clone(),
                    RootLaunch {
                        incarnation,
                        observation,
                        epoch: binding.epoch,
                        armed: true,
                    },
                );
            } else if let (Some(existing), Some(identity)) = (
                self.root_launches.get_mut(&key),
                binding.managed_incarnation.as_ref(),
            ) && existing.incarnation == *identity
            {
                if existing.armed {
                    existing.epoch = binding.epoch;
                } else if !renewed
                    && matched.managed_ancestry
                    && existing.observation.is_some()
                    && existing.epoch == binding.epoch
                {
                    existing.armed = true;
                }
            }
        }
        if let Err(error) = self.persist_routes() {
            #[cfg(target_os = "linux")]
            if role == ActorRole::Root && matched.kernel_incarnation.is_some() {
                // The rename may already have committed. Keep the original
                // capture as an inert fence and require a restart before B2.
                self.root_capture_poisoned = true;
            }
            match previous_binding {
                Some(old) => {
                    self.bindings.insert(key.clone(), old);
                }
                None => {
                    self.bindings.remove(&key);
                }
            }
            return Err(CorrelationError::Unavailable(error));
        }
        // Both name one endpoint with one set of capabilities in custody, and core
        // fences the lower epoch. The hook's own attestations below keep the
        // registration's producer limit.
        let producers = self.supervised.get_mut(&key).and_then(|session| {
            session.epoch = session.epoch.max(binding.epoch);
            session.capabilities.inject = binding.capabilities.inject && !binding.retired;
            session.accepted_producers()
        });

        let mut token = None;
        if kind == HookKind::PreToolUse
            && let Some(call) = payload.tool_use_id.as_deref()
        {
            let call = checked_id(call, "tool_use_id").map_err(CorrelationError::NotEvidence)?;
            let tool_name = payload
                .tool_name
                .as_deref()
                .and_then(|name| checked_id(name, "tool_name").ok());
            // A token is issued only for a Bridge root tool call of a profile that
            // accepts it; an unavailable random source issues none (the call then
            // simply cannot be attested by token).
            token = (matched.policy.accepts(CallerProof::HookToken)
                && tool_name.as_deref().is_some_and(is_bridge_root_tool))
            .then(os::random_bytes)
            .and_then(Result::ok)
            .map(|random| CallToken(random.iter().map(|byte| format!("{byte:02x}")).collect()));
            self.record_call(
                call,
                CallRecord {
                    harness: matched.incarnation,
                    #[cfg(target_os = "linux")]
                    launch_observation,
                    address: key.clone(),
                    role,
                    native_id: native_id.clone(),
                    epoch: binding.epoch,
                    observed_ms: now_ms,
                    consumed: false,
                    claimed: false,
                    tool_name,
                    token_digest: token
                        .as_ref()
                        .map(|token| crate::server::sha256_hex(token.as_str().as_bytes())),
                },
            );
        }

        let proof_ref = |label: &str| {
            proof(format!(
                "{label}:{}@{}:{}:epoch{}",
                binding.harness.0, binding.harness.1, binding.version, binding.epoch
            ))
        };
        let renewed = if renewed {
            Some(
                Attestation::verified(
                    address.clone(),
                    address.native_session_id.clone(),
                    binding.epoch,
                    binding.lifecycle,
                    binding.capabilities,
                    proof_ref("binding"),
                )
                .map_err(|error| CorrelationError::NotEvidence(error.to_string()))?
                .with_producers(producers.clone()),
            )
        } else {
            None
        };
        // Only the addressed actor itself, at a natural context point, with
        // the inject capability of its binding, may drain; a Claude child sharing the root
        // address never may.
        let drain = if kind.is_context_point()
            && native_id == address.native_session_id
            && binding.capabilities.inject
            && !binding.retired
        {
            Some(
                Attestation::verified(
                    address.clone(),
                    native_id.clone(),
                    binding.epoch,
                    Lifecycle::Active,
                    binding.capabilities,
                    proof_ref(kind.as_str()),
                )
                .map_err(|error| CorrelationError::NotEvidence(error.to_string()))?
                .with_multi_event_frames(harness.is_built_in())
                .with_producers(producers),
            )
        } else {
            None
        };
        Ok(HookAdmission {
            kind,
            address,
            role,
            native_id,
            renewed,
            drain,
            token,
        })
    }

    /// The binding epoch of `address` while its binding grants inject and is
    /// observable: the fence under which this address's own actors may pull.
    /// Capture it with successful hook admission and recheck before planning.
    pub(crate) fn inject_epoch(&self, address: &NativeAddress) -> Option<u64> {
        self.bindings
            .get(&address.to_canonical_string())
            .filter(|binding| {
                binding.capabilities.inject
                    && !binding.retired
                    && !binding.pending
                    && matches!(binding.lifecycle, Lifecycle::Active | Lifecycle::Inactive)
            })
            .map(|binding| binding.epoch)
    }

    /// Returns only the inject epoch captured during this hook's admission,
    /// while that exact binding still qualifies.
    pub(crate) fn current_inject_epoch(
        &self,
        address: &NativeAddress,
        admitted_epoch: Option<u64>,
    ) -> Option<u64> {
        admitted_epoch.filter(|epoch| self.inject_epoch(address) == Some(*epoch))
    }

    /// Installs a synthetic active inject binding to exercise epoch fencing.
    #[cfg(test)]
    pub(crate) fn fixture_install_inject_binding(&mut self, address: &NativeAddress, epoch: u64) {
        let binding = Binding {
            managed_incarnation: None,
            address: address.clone(),
            harness: (42, 7),
            epoch,
            capabilities: Capabilities {
                inject: true,
                message: false,
            },
            qualified: Capabilities {
                inject: true,
                message: false,
            },
            version: POLICY_LABEL.into(),
            lifecycle: Lifecycle::Active,
            transcript: None,
            store: PathBuf::new(),
            executable: PathBuf::new(),
            birth: None,
            discovered: None,
            retired: false,
            desktop_idle_message: false,
            desktop_idle_transcript: None,
            wake: None,
            pending: false,
            role: None,
            supervised: None,
        };
        self.bindings.insert(address.to_canonical_string(), binding);
    }

    /// Stores one call record, evicting the oldest beyond the bound.
    fn record_call(&mut self, call: String, record: CallRecord) {
        self.calls.entry(call.clone()).or_default().push(record);
        self.call_order.push_back(call);
        while self.call_order.len() > self.max_calls {
            // ponytail: bounded linear scan (8192 records); index if measured hot.
            let Some(index) = self.call_order.iter().position(|call| {
                self.calls
                    .get(call)
                    .and_then(|records| records.first())
                    .is_some_and(|record| !record.claimed)
            }) else {
                break;
            };
            let oldest = self.call_order.remove(index).expect("known index");
            if let Some(records) = self.calls.get_mut(&oldest) {
                records.remove(0);
                if records.is_empty() {
                    self.calls.remove(&oldest);
                }
            }
        }
    }

    /// Refuses new observations before changing a binding when every available
    /// eviction candidate is reserved. Unresolved claims cannot be evicted.
    fn ensure_call_capacity(&self) -> Result<(), CorrelationError> {
        if self.call_order.len() < self.max_calls
            || self.call_order.iter().any(|call| {
                self.calls
                    .get(call)
                    .and_then(|records| records.first())
                    .is_some_and(|record| !record.claimed)
            })
        {
            return Ok(());
        }
        Err(CorrelationError::Unavailable(
            "native claim capacity exhausted".into(),
        ))
    }

    /// Drops only dead process bindings at capacity; live retired tombstones must
    /// remain refusal fences against automatic native descriptor rediscovery.
    fn evict_bindings(&mut self) {
        if self.bindings.len() < DEFAULT_MAX_BINDINGS {
            return;
        }
        self.bindings
            .retain(|_, binding| binding.incarnation_state() != os::IncarnationState::Ended);
        #[cfg(target_os = "linux")]
        self.recovery_probes
            .retain(|key, _| self.bindings.contains_key(key));
        #[cfg(target_os = "linux")]
        self.root_launches
            .retain(|_, root| root_capture_may_be_live(root));
    }

    /// Attests the actual caller of one MCP request.
    ///
    /// `peer` is the kernel identity of the process presenting the request
    /// (the harness-launched MCP server). It must belong to a marked harness
    /// that the harness policy enables, on the metadata's host; the per-call id must join exactly
    /// one unconsumed record from that same harness incarnation, of the
    /// binding's current epoch, younger than the configured age; Codex's
    /// thread id must be the record's actor. A successful join consumes the
    /// record.
    pub fn attest_caller(
        &mut self,
        peer: PeerIdentity,
        meta: &PresentedMeta,
        now_ms: u64,
    ) -> Result<VerifiedCaller, CorrelationError> {
        if let PresentedMeta::Sealed { proof } = meta {
            return self.redeem(peer, proof, now_ms);
        }
        let (caller, harness, call, _) = self.inspect_native(peer, meta, now_ms, false)?;
        let records = self.calls.get_mut(&call).expect("verified record");
        records
            .iter_mut()
            .find(|record| record.harness == harness)
            .expect("verified incarnation")
            .consumed = true;
        Ok(caller)
    }

    /// Resolves a hook token to the native call it was issued for, the harness
    /// of that call's binding and the hook-token channel. Only the token's
    /// SHA-256 is compared; the refusal never repeats the token.
    ///
    /// # Errors
    ///
    /// No retained record carries this token (never issued, evicted, or the
    /// `PreToolUse` hook that would issue it did not run), or its binding is gone.
    fn token_call(
        &self,
        token: &CallToken,
    ) -> Result<(String, Harness, CallerChannel), CorrelationError> {
        let digest = crate::server::sha256_hex(token.as_str().as_bytes());
        // ponytail: bounded linear scan (at most max_calls records); index if measured hot.
        let found = self.calls.iter().find_map(|(call, records)| {
            records
                .iter()
                .find(|record| record.token_digest.as_deref() == Some(digest.as_str()))
                .map(|record| (call.clone(), record.address.clone()))
        });
        let Some((call, address)) = found else {
            return Err(CorrelationError::Missing(
                "no protected PreToolUse record carries this hook token (is bridge-hook installed for PreToolUse of this harness?)".into(),
            ));
        };
        let harness = self
            .bindings
            .get(&address)
            .map(|binding| binding.address.harness)
            .ok_or_else(|| CorrelationError::Missing("the hook token's binding is gone".into()))?;
        Ok((call, harness, CallerChannel::HookToken))
    }

    /// Validates a native source without spending it. `allow_spent` is only
    /// historical replay origin inspection; it never returns fresh permission.
    /// Result fixes caller, actual incarnation, native call and host tool name.
    fn inspect_native(
        &mut self,
        peer: PeerIdentity,
        meta: &PresentedMeta,
        now_ms: u64,
        allow_spent: bool,
    ) -> Result<NativeInspection, CorrelationError> {
        let (call, harness, channel) = match meta {
            PresentedMeta::Sealed { .. } => {
                return Err(CorrelationError::NotEvidence(
                    "native metadata required".into(),
                ));
            }
            PresentedMeta::HookToken { token } => self.token_call(token)?,
            native => {
                let (call, harness, channel) = native.native().expect("native metadata");
                (call.to_string(), harness, channel)
            }
        };
        checked_id(&call, "call id").map_err(CorrelationError::NotEvidence)?;
        let matched = self.harness_of(peer, harness, true)?;
        let proof = match channel {
            CallerChannel::ClaudeToolUse => CallerProof::ClaudeMeta,
            CallerChannel::CodexCall => CallerProof::CodexMeta,
            CallerChannel::OpenCodeCall => CallerProof::OpencodeMeta,
            CallerChannel::HookToken => CallerProof::HookToken,
        };
        if !matched.policy.accepts(proof) {
            return Err(CorrelationError::NotEvidence(format!(
                "{harness}: the profile does not accept {proof:?} caller proof"
            )));
        }
        let max_age = self.config.max_call_age_ms;
        let records = self
            .calls
            .get(&call)
            .ok_or_else(|| CorrelationError::Missing(call.clone()))?;
        let same: Vec<&CallRecord> = records
            .iter()
            .filter(|record| record.harness == matched.incarnation)
            .collect();
        if same.is_empty() {
            return Err(CorrelationError::Missing(call));
        }
        if !allow_spent && same.iter().any(|record| record.claimed) {
            return Err(CorrelationError::Unavailable(
                "native evidence reserved".into(),
            ));
        }
        if !allow_spent && same.iter().any(|record| record.consumed) {
            return Err(CorrelationError::Duplicate(call));
        }
        if same.len() > 1 {
            let first = (&same[0].address, &same[0].native_id);
            return Err(
                if same.iter().all(|r| (&r.address, &r.native_id) == first) {
                    CorrelationError::Duplicate(call)
                } else {
                    CorrelationError::Conflicting(call)
                },
            );
        }
        let record = same[0];
        let binding = self
            .bindings
            .get(&record.address)
            .ok_or_else(|| CorrelationError::Missing(call.clone()))?;
        if binding.retired
            || binding.harness != matched.incarnation
            || binding.incarnation_state() != os::IncarnationState::Live
            || binding.epoch != record.epoch
        {
            return Err(CorrelationError::Stale(call));
        }
        if now_ms.saturating_sub(record.observed_ms) > max_age || record.observed_ms > now_ms {
            return Err(CorrelationError::Stale(call));
        }
        if let PresentedMeta::Codex { thread_id, .. } = meta
            && *thread_id != record.native_id
        {
            return Err(CorrelationError::Conflicting(call));
        }
        if let PresentedMeta::OpenCode { session_id, .. } = meta
            && *session_id != record.native_id
        {
            return Err(CorrelationError::Conflicting(call));
        }
        Ok((
            VerifiedCaller::new(
                binding.address.clone(),
                record.role,
                record.native_id.clone(),
                binding.epoch,
                record.observed_ms,
                channel,
            ),
            matched.incarnation,
            call,
            record.tool_name.clone(),
        ))
    }

    /// Attests a caller like [`Registry::attest_caller`] (native metadata
    /// only) and issues a sealed single-use proof of exactly that result
    /// for the frontend to forward to a configured relay.
    pub fn attest_and_seal(
        &mut self,
        peer: PeerIdentity,
        meta: &PresentedMeta,
        now_ms: u64,
    ) -> Result<(VerifiedCaller, SealedProof), CorrelationError> {
        if matches!(meta, PresentedMeta::Sealed { .. }) {
            return Err(CorrelationError::NotEvidence(
                "a sealed proof cannot be resealed".into(),
            ));
        }
        let (source_caller, source_harness, native_call_id, tool_name) =
            self.inspect_native(peer, meta, now_ms, false)?;
        let source_use_key = self.source_use_key(
            &native_call_id,
            source_harness,
            source_caller.epoch(),
            source_caller.observed_at_ms(),
        );
        let caller = self.attest_caller(peer, meta, now_ms)?;
        let claims = &self.claims;
        self.sealed.retain(|_, sealed| {
            sealed.expires_ms > now_ms || claims.contains_key(&sealed.source_use_key)
        });
        if self.sealed.len() >= MAX_SEALED {
            return Err(CorrelationError::Unavailable(
                "too many outstanding sealed proofs".into(),
            ));
        }
        let random = crate::os::random_bytes()
            .map_err(|error| CorrelationError::Unavailable(error.to_string()))?;
        let proof: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        let binding = caller.address.to_canonical_string();
        let harness = self
            .bindings
            .get(&binding)
            .map(|binding| binding.harness)
            .ok_or_else(|| CorrelationError::Missing("binding vanished".into()))?;
        self.sealed.insert(
            crate::server::sha256_hex(proof.as_bytes()),
            Sealed {
                caller: caller.clone(),
                binding,
                harness,
                expires_ms: now_ms.saturating_add(SEALED_PROOF_TTL_MS),
                source_use_key,
                native_call_id,
                tool_name,
            },
        );
        Ok((caller, SealedProof(proof)))
    }

    /// Redeems a sealed proof for a configured relay process, once.
    ///
    /// The peer must run as the owner from a configured relay executable,
    /// unmodified since it started and with the configured digest. The
    /// proof is consumed by any redemption attempt that finds it; an
    /// expired proof, or one whose binding was renewed, retired or lost its
    /// harness since issue, is stale.
    fn redeem(
        &mut self,
        peer: PeerIdentity,
        proof: &SealedProof,
        now_ms: u64,
    ) -> Result<VerifiedCaller, CorrelationError> {
        self.verify_relay(peer)?;
        let digest = crate::server::sha256_hex(proof.as_str().as_bytes());
        if self
            .sealed
            .get(&digest)
            .is_some_and(|sealed| self.claims.contains_key(&sealed.source_use_key))
        {
            return Err(CorrelationError::Unavailable(
                "sealed evidence reserved".into(),
            ));
        }
        let sealed = self
            .sealed
            .remove(&digest)
            .ok_or_else(|| CorrelationError::Missing("sealed proof".into()))?;
        if sealed.expires_ms <= now_ms {
            return Err(CorrelationError::Stale("sealed proof expired".into()));
        }
        let current = self.bindings.get(&sealed.binding).is_some_and(|binding| {
            !binding.retired
                && binding.harness == sealed.harness
                && binding.epoch == sealed.caller.epoch
                && binding.incarnation_state() == os::IncarnationState::Live
        });
        if !current {
            return Err(CorrelationError::Stale(
                "binding changed since sealing".into(),
            ));
        }
        Ok(sealed.caller.into_relayed())
    }

    /// Computes the attestation that records a change of the message
    /// capability of `address` to `message`, without applying it.
    ///
    /// A carrier calls this after observing the native inbox under the
    /// snapshot `expected` (from [`Registry::attest_recipient`]): `true`
    /// when the same session and incarnation advertises its inbox (a late
    /// binding), `false` when it positively runs with the inbox disabled.
    /// An absent or not-yet-advertised inbox is transient and must not call
    /// this. The carrier records the returned attestation in core first and
    /// only then applies it with [`Registry::commit_message`], so the
    /// registry never grants message while core still refuses it, and a
    /// failed core write leaves the binding unchanged for the next check.
    /// A withdrawal lasts until the binding is renewed (a new
    /// `SessionStart` or incarnation takes capabilities from the harness
    /// policy again) or the same incarnation later advertises its inbox.
    ///
    /// Returns `Ok(None)` when nothing would change: the capability already
    /// has that value, or `message` is `true` but the harness policy does not
    /// grant it to this binding (a late inbox never promotes beyond `qualified`).
    /// The endpoint epoch, lifecycle and actor are the binding's own.
    ///
    /// # Errors
    ///
    /// The binding is gone, retired, or was renewed since `expected` was
    /// taken (another endpoint epoch or harness incarnation): an
    /// observation of an old incarnation never changes a renewed binding;
    /// the caller holds and re-attests.
    pub fn message_change(
        &self,
        address: &NativeAddress,
        expected: &RecipientBinding,
        message: bool,
    ) -> Result<Option<Attestation>, String> {
        let binding = self
            .bindings
            .get(&address.to_canonical_string())
            .ok_or_else(|| {
                "no attested binding for this recipient (unknown, not inactive)".to_string()
            })?;
        same_binding(binding, expected)?;
        if binding.capabilities.message == message || (message && !binding.qualified.message) {
            return Ok(None);
        }
        let label = if message {
            "message-restored"
        } else {
            "message-disabled"
        };
        Attestation::verified(
            binding.address.clone(),
            binding.address.native_session_id.clone(),
            binding.epoch,
            binding.lifecycle,
            Capabilities {
                message,
                ..binding.capabilities
            },
            proof(format!(
                "{label}:{}@{}:{}:epoch{}",
                binding.harness.0, binding.harness.1, binding.version, binding.epoch
            )),
        )
        .map(Some)
        .map_err(|error| error.to_string())
    }

    /// Applies a message capability change that core has already recorded
    /// (see [`Registry::message_change`]) to the binding `expected` was
    /// taken from. Never grants message beyond `qualified`.
    ///
    /// # Errors
    ///
    /// The same as [`Registry::message_change`]: gone, retired or renewed
    /// since `expected`; nothing is changed then.
    pub fn commit_message(
        &mut self,
        address: &NativeAddress,
        expected: &RecipientBinding,
        message: bool,
    ) -> Result<(), String> {
        let binding = self
            .bindings
            .get_mut(&address.to_canonical_string())
            .ok_or_else(|| {
                "no attested binding for this recipient (unknown, not inactive)".to_string()
            })?;
        same_binding(binding, expected)?;
        binding.capabilities.message = message && binding.qualified.message;
        self.persist_routes()
    }

    /// Addresses of live `harness` bindings whose message capability was
    /// withdrawn at runtime although the harness policy grants it to them.
    ///
    /// A carrier re-checks these periodically, independent of pending
    /// work, so a late inbox restores message even when no event waits
    /// (publications are refused while it is withdrawn, so no work would
    /// otherwise trigger the check). Retired bindings and bindings whose
    /// policy does not grant message are never listed. The list is bounded by the
    /// registry's own binding bound.
    pub fn message_withdrawn(&self, harness: Harness) -> Vec<NativeAddress> {
        self.bindings
            .values()
            .filter(|binding| {
                binding.address.harness == harness
                    && !binding.retired
                    && binding.qualified.message
                    && !binding.capabilities.message
            })
            .map(|binding| binding.address.clone())
            .collect()
    }

    /// Whether to probe for and use a replacement native socket before its own hook.
    pub(crate) fn native_discovery_enabled(&self) -> bool {
        self.config.native_discovery
    }

    /// Copies current MESSAGE qualification and private binding of a Codex or
    /// Claude recipient under the lock, without OS/file/native I/O. The owned
    /// candidate MUST be validated outside the lock on every attest/send, and
    /// app frontends or owner routes separately checked. A harness without a
    /// policy, disabled message capability and legacy tombstones refuse.
    pub(crate) fn message_candidate(
        &self,
        address: &NativeAddress,
    ) -> Result<MessageCandidate, String> {
        let binding = self
            .message_binding(&address.to_canonical_string())
            .ok_or("no message binding")?;
        if binding.discovered.is_some() && !self.native_discovery_enabled() {
            return Err(WAIT_FOR_HOOK.into());
        }
        if binding.pending {
            return Err("session binding inactive".into());
        }
        if self.message_disabled.contains(&address.harness)
            || (binding.retired && !binding.desktop_idle_message && binding.discovered.is_none())
        {
            return Err("message binding unavailable".into());
        }
        let policy = self
            .policy(address.harness)
            .ok_or("message policy changed")?
            .clone();
        Ok(MessageCandidate {
            binding: binding.clone(),
            policy,
            owner_uid: self.owner_uid,
        })
    }

    /// Copies only a retired Codex live-server candidate with an idle stamp.
    /// Validation and native I/O happen outside the lock; ordinary recipient,
    /// caller, inject and Desktop routes remain unavailable for this snapshot.
    #[cfg(target_os = "linux")]
    pub(crate) fn live_resume_candidate(
        &self,
        address: &NativeAddress,
    ) -> Result<MessageCandidate, String> {
        self.live_server_candidate(address, true)
    }

    /// Copies a retired Codex candidate without a proof for a fresh native-idle
    /// observation; this snapshot must never authorize a thread resume.
    #[cfg(target_os = "linux")]
    pub(crate) fn live_idle_candidate(
        &self,
        address: &NativeAddress,
    ) -> Result<MessageCandidate, String> {
        self.live_server_candidate(address, false)
    }

    /// Selects one retired live-server candidate with the requested proof state.
    #[cfg(target_os = "linux")]
    fn live_server_candidate(
        &self,
        address: &NativeAddress,
        has_wake: bool,
    ) -> Result<MessageCandidate, String> {
        let binding = self
            .bindings
            .get(&address.to_canonical_string())
            .ok_or("no message binding")?;
        if self.message_disabled.contains(&address.harness)
            || self.is_supervised(address)
            || binding.pending
            || binding.discovered.is_some()
            || address.harness != Harness::CODEX
            || !binding.retired
            || binding.desktop_idle_message
            || binding.wake.is_some() != has_wake
        {
            return Err("no retired live-server candidate".into());
        }
        let policy = self
            .policy(address.harness)
            .ok_or("message policy changed")?
            .clone();
        Ok(MessageCandidate {
            binding: binding.clone(),
            policy,
            owner_uid: self.owner_uid,
        })
    }

    /// Refuses a MESSAGE snapshot changed during unlocked OS/frontend validation.
    /// Compares the entire binding including same-epoch lifecycle/capabilities,
    /// retirement and private transcript evidence, and current host disablement.
    /// Pure in-memory check; callers run it under the registry lock last, on both
    /// attest and send. It grants no caller or ordinary recipient authority.
    pub(crate) fn message_current(&self, candidate: &MessageCandidate) -> Result<(), String> {
        if candidate.discovered() && !self.native_discovery_enabled() {
            return Err(WAIT_FOR_HOOK.into());
        }
        if self
            .message_disabled
            .contains(&candidate.binding.address.harness)
            || self.message_binding(&candidate.binding.address.to_canonical_string())
                != Some(&candidate.binding)
        {
            return Err("message binding changed during validation".into());
        }
        Ok(())
    }

    /// Attests a recipient endpoint for ordinary recipient authority right now.
    ///
    /// Errors (core holds visibly, never treats as inactive) when no
    /// binding exists, it is retired, or its harness incarnation is gone.
    /// The actor is the addressed session itself; lifecycle is the latest
    /// owner-session observation.
    pub fn attest_recipient(
        &self,
        address: &NativeAddress,
    ) -> Result<(Attestation, RecipientBinding), String> {
        let binding = self
            .message_binding(&address.to_canonical_string())
            .ok_or_else(|| {
                "no attested binding for this recipient (unknown, not inactive)".to_string()
            })?;
        if binding.retired {
            return Err("the recipient session ended (unknown, not inactive)".into());
        }
        match binding.incarnation_state() {
            os::IncarnationState::Live => (),
            os::IncarnationState::Ended => return Err("recipient harness incarnation ended".into()),
            os::IncarnationState::Unknown => {
                return Err("recipient harness identity unavailable".into());
            }
        }
        let attestation = Attestation::verified(
            binding.address.clone(),
            binding.address.native_session_id.clone(),
            binding.epoch,
            binding.lifecycle,
            binding.capabilities,
            proof(format!(
                "carrier:{}@{}:{}:epoch{}",
                binding.harness.0, binding.harness.1, binding.version, binding.epoch
            )),
        )
        .map_err(|error| error.to_string())?
        .with_producers(binding.accepted_producers());
        Ok((
            attestation,
            RecipientBinding {
                harness: binding.harness,
                peer_incarnation: binding.physical_peer().cloned(),
                epoch: binding.epoch,
                store: binding.store.clone(),
                executable: binding.executable.clone(),
                transcript: binding.transcript.clone(),
                desktop_message_only: false,
                gateway: false,
                supervised: binding.supervised.clone(),
            },
        ))
    }
}

/// Whether the actor is the owner of the address its event belongs to: the
/// root, or a child with its own address ([`ChildAddress::Own`], such as a Codex
/// child thread). A Claude child shares the root's address and is not its
/// owner; an OpenCode child session never becomes positively idle, so it is
/// never treated as one either.
fn owns_address(role: ActorRole, policy: &HarnessPolicy) -> bool {
    role == ActorRole::Root
        || (role == ActorRole::Child
            && policy.child_address() == ChildAddress::Own
            && policy.harness != Harness::OPENCODE)
}

/// Whether one hook event is the address owner's own real session start
/// (`startup`, `resume`, `clear` or an unlabeled `SessionStart`): the only
/// event that renews the binding and establishes idleness on its own. A
/// Claude child's `SessionStart` and a `compact` restart (which can fire
/// mid-turn) are not.
fn starts_own_session(
    kind: HookKind,
    role: ActorRole,
    policy: &HarnessPolicy,
    payload: &HookPayload,
) -> bool {
    kind == HookKind::SessionStart
        && owns_address(role, policy)
        && payload.source.as_deref() != Some("compact")
}

/// Old Codex hooks could leave a parent's rollout attached to a child.
/// Discard contradictory evidence on restore without asserting idle or
/// clearing a permission hold. Never guess a replacement file.
fn discard_foreign_rollout(binding: &mut Binding) {
    if binding.address.harness != Harness::CODEX {
        return;
    }
    let Some(name) = binding
        .transcript
        .as_deref()
        .and_then(Path::file_name)
        .and_then(|n| n.to_str())
    else {
        return;
    };
    if !name.starts_with("rollout-")
        || !name.ends_with(".jsonl")
        || name.ends_with(&format!("-{}.jsonl", binding.address.native_session_id))
    {
        return;
    }
    binding.transcript = None;
    binding.desktop_idle_message = false;
    binding.desktop_idle_transcript = None;
    binding.wake = None;
    if matches!(binding.lifecycle, Lifecycle::Active | Lifecycle::Inactive) {
        binding.lifecycle = Lifecycle::Unknown;
    }
}

/// Codex reports a child turn ending on the child address. A root event
/// or a shared-address child cannot establish idle with SubagentStop.
fn codex_child_stop(role: ActorRole, policy: &HarnessPolicy, payload: &HookPayload) -> bool {
    policy.harness == Harness::CODEX
        && role == ActorRole::Child
        && payload
            .agent_id
            .as_deref()
            .is_some_and(|id| !id.is_empty() && id != payload.session_id)
}

/// Whether one hook event is a *positive* owner idle observation: exactly the
/// events [`next_lifecycle`] turns into `Inactive` by themselves (the owner's own
/// session start, the owner's `Stop` and its idle-prompt notification). An event
/// that merely leaves an earlier `Inactive` in place is not one.
fn is_positive_idle_event(
    kind: HookKind,
    role: ActorRole,
    policy: &HarnessPolicy,
    payload: &HookPayload,
) -> bool {
    match kind {
        HookKind::SessionStart => {
            policy.harness != Harness::OPENCODE && starts_own_session(kind, role, policy, payload)
        }
        HookKind::Stop => owns_address(role, policy),
        HookKind::SubagentStop => codex_child_stop(role, policy, payload),
        HookKind::Notification => {
            owns_address(role, policy)
                && payload.notification_type.as_deref() == Some("idle_prompt")
        }
        _ => false,
    }
}

/// The next owner-session lifecycle after one hook event.
///
/// Prompt and tool events are active (a child's tool event means the root
/// awaits its subagent); `AskUserQuestion`, permission requests and
/// permission notifications await input; the owner's own `Stop`, idle-prompt
/// notification and non-`compact` `SessionStart` are idle; the owner's
/// `SessionEnd`, an OpenCode child's own `SessionEnd` and an OpenCode
/// `SessionStart` other than `compact` are unknown. Every other event
/// (unowned `SubagentStop`, a Claude child's `Stop`, `SessionStart`, `SessionEnd` or idle
/// notification, other notification types, a `compact` restart) keeps `current`,
/// which for a new or renewed binding is unknown: only the owner's own events may
/// establish idle.
fn next_lifecycle(
    current: Lifecycle,
    kind: HookKind,
    role: ActorRole,
    policy: &HarnessPolicy,
    payload: &HookPayload,
) -> Lifecycle {
    let harness = policy.harness;
    let owner = owns_address(role, policy);
    match kind {
        HookKind::OpenCodeActivity => Lifecycle::Active,
        HookKind::OpenCodeUnknown => Lifecycle::Unknown,
        HookKind::SessionStart
            if harness == Harness::OPENCODE && payload.source.as_deref() != Some("compact") =>
        {
            Lifecycle::Unknown
        }
        HookKind::SessionStart if starts_own_session(kind, role, policy, payload) => {
            Lifecycle::Inactive
        }
        HookKind::SessionStart => current,
        HookKind::UserPromptSubmit | HookKind::PostToolUse | HookKind::PostToolUseFailure => {
            Lifecycle::Active
        }
        HookKind::PreToolUse => {
            if payload.tool_name.as_deref() == Some("AskUserQuestion") {
                Lifecycle::AwaitingInput
            } else {
                Lifecycle::Active
            }
        }
        HookKind::PermissionRequest => Lifecycle::AwaitingInput,
        HookKind::Notification => match payload.notification_type.as_deref() {
            Some("permission_prompt" | "elicitation_dialog") => Lifecycle::AwaitingInput,
            Some("idle_prompt") if owner => Lifecycle::Inactive,
            _ => current,
        },
        HookKind::Stop if owner => Lifecycle::Inactive,
        HookKind::SubagentStop if codex_child_stop(role, policy, payload) => Lifecycle::Inactive,
        HookKind::Stop | HookKind::SubagentStop => current,
        // An OpenCode child's end is its own address ending (it is retired).
        HookKind::SessionEnd if owner || harness == Harness::OPENCODE => Lifecycle::Unknown,
        HookKind::SessionEnd => current,
    }
}

/// Resolves the harness's store from its OS environment, never hook arguments:
/// the fixed rule of a built-in harness ([`built_in_store`]), else the profile's
/// `store_env` variable of the harness process, then its `$HOME` joined with
/// `store_home`, both also found when a process-title rewrite shifted them
/// ([`os::process_env_shifted`]).
fn harness_store(facts: &ProcessFacts, policy: &HarnessPolicy) -> Option<PathBuf> {
    if policy.harness.is_built_in() {
        return built_in_store(facts, policy.harness);
    }
    if let Some(value) = policy
        .store_env
        .as_deref()
        .and_then(|variable| os::process_env_shifted(facts.pid, variable))
    {
        return Some(PathBuf::from(value));
    }
    let relative = policy.store_home.as_ref()?;
    os::process_env_shifted(facts.pid, "HOME").map(|home| PathBuf::from(home).join(relative))
}

/// The fixed store rule of a built-in harness; `None` for any other harness.
/// Codex/Claude retain their existing home defaults. Supported owned OpenCode
/// launches explicitly name OPENCODE_DB; its absolute parent is the store, with
/// no guessed fallback for arbitrary unowned installations.
fn built_in_store(facts: &ProcessFacts, harness: Harness) -> Option<PathBuf> {
    let (variable, default) = match harness {
        Harness::CODEX => ("CODEX_HOME", ".codex"),
        Harness::CLAUDE_CODE => ("CLAUDE_CONFIG_DIR", ".claude"),
        Harness::OPENCODE => {
            let database = PathBuf::from(os::process_env(facts.pid, "OPENCODE_DB")?);
            return if database.is_absolute() {
                database.parent().map(Path::to_path_buf)
            } else {
                None
            };
        }
        _ => return None,
    };
    if let Some(value) = os::process_env(facts.pid, variable) {
        return Some(PathBuf::from(value));
    }
    os::process_env(facts.pid, "HOME").map(|home| PathBuf::from(home).join(default))
}

/// Whether the native owner process `owner` runs from a trusted executable:
/// the resolved path exists and [`executable_current`] holds for it (a regular
/// file owned by `owner_uid` or root, not writable by group or other, and the
/// build the owner process loaded). No path or digest is predeclared and
/// nothing else is granted; used only by the native owner route.
///
/// # Errors
///
/// The reason the owner executable is refused (a static text, never the path).
pub(crate) fn owner_executable_current(owner: &ProcessFacts, owner_uid: u32) -> Result<(), String> {
    let exe = owner
        .exe
        .as_ref()
        .ok_or("native owner executable is unreadable")?;
    executable_current(exe, owner, owner_uid)
}

/// Version label recorded on every binding made under the harness-level policy.
const POLICY_LABEL: &str = "harness-policy";

/// Whether `facts` is positively a process of the product `policy` serves: its
/// resolved executable path contains, case-insensitively, one of the policy's
/// `executable_markers`, or [`HarnessPolicy::default_marker`] when none is
/// configured. An environment variable never counts: every descendant of a
/// harness inherits the harness's store variables. An unrelated ancestor such as
/// a terminal, a build tool or a generic wrapper that is not an allowlisted
/// intermediate matches none and is never a harness. This is a best-effort
/// marker, not authentication: same-user code can fake it (the documented
/// excluded hostile same-user case).
fn product_marked(facts: &ProcessFacts, policy: &HarnessPolicy) -> bool {
    let default = policy.default_marker();
    let Some(exe) = facts.exe.as_ref() else {
        return false;
    };
    let path = exe.to_string_lossy().to_lowercase();
    if policy.executable_markers.is_empty() {
        path.contains(default)
    } else {
        policy
            .executable_markers
            .iter()
            .any(|marker| !marker.is_empty() && path.contains(&marker.to_lowercase()))
    }
}

/// Proves `store` is a runtime store Bridge may bind: an absolute path that is
/// already canonical (no symlink component, no `.`/`..`), a directory (read with
/// `lstat`, never through a final link) owned by `owner_uid` that no group or
/// other user can write. Re-read on every use, never cached.
///
/// # Errors
///
/// The reason the store is refused (a static text, never the path).
fn private_store(store: &Path, owner_uid: u32) -> Result<(), String> {
    if !store.is_absolute() || store.canonicalize().ok().as_deref() != Some(store) {
        return Err("harness store is not an absolute canonical path".into());
    }
    let meta = std::fs::symlink_metadata(store).map_err(|_| "harness store is unreadable")?;
    if !meta.is_dir() || meta.uid() != owner_uid || meta.mode() & 0o022 != 0 {
        return Err(
            "harness store is not an owner-owned directory closed to group and other writers"
                .into(),
        );
    }
    Ok(())
}

/// Proves the executable `exe` of the process `facts` may be run by Bridge: a
/// regular file owned by `owner_uid` or root that no group or other user can
/// write, and the very build the process loaded ([`os::loaded_executable`]: the
/// descriptor opened on `/proc/<pid>/exe` has exactly the identity of `exe`, on a
/// mount where the kernel denies writes to a running executable). Owner and mode
/// are those of the opened loaded file, checked inside the proof. No wall clock
/// and no timestamp of the file is consulted on Linux, so neither a clock step
/// nor a metadata-only change (`touch`, ownership or link changes that keep mode,
/// owner and inode acceptable) decides the result; a replaced inode or an
/// unsupported filesystem is refused. No digest or path is allowlisted. Off
/// Linux this ordinary-route proof keeps the earlier whole-second comparison
/// (see [`os::loaded_executable`]).
///
/// # Errors
///
/// The reason the executable is refused (a static text, never the path).
fn executable_current(exe: &Path, facts: &ProcessFacts, owner_uid: u32) -> Result<(), String> {
    executable_current_for(os::loaded::Route::Ordinary, exe, facts, owner_uid)
}

/// [`executable_current`] for a managed attempt-binding route: the same proof on
/// Linux, refused on platforms without immutable loaded-build evidence.
///
/// # Errors
///
/// The reason the executable is refused (a static text, never the path).
fn managed_executable_current(
    exe: &Path,
    facts: &ProcessFacts,
    owner_uid: u32,
) -> Result<(), String> {
    executable_current_for(os::loaded::Route::Managed, exe, facts, owner_uid)
}

/// The executable proof of `route` with the owner and mode checks of the loaded
/// file.
fn executable_current_for(
    route: os::loaded::Route,
    exe: &Path,
    facts: &ProcessFacts,
    owner_uid: u32,
) -> Result<(), String> {
    os::loaded::prove_loaded(route, facts, exe, |loaded| {
        if !loaded.is_file()
            || !(loaded.uid() == owner_uid || loaded.uid() == 0)
            || loaded.mode() & 0o022 != 0
        {
            return Err("executable is not a regular, trusted-owner, non-writable file");
        }
        Ok(())
    })
    .map(|_| ())
    .map_err(str::to_owned)
}

/// Whether the descriptor written at `written_at` is positively no older than the
/// process `facts`: on Linux the clock-discontinuity check of
/// `os::clock::written_after_start` (refused for a process that started before
/// Bridge or whenever a wall-clock step cannot be excluded); elsewhere the
/// earlier whole-second start time, a documented non-Linux residual (a wall-clock
/// step can move it) kept for the ordinary Claude recipient route.
pub(crate) fn descriptor_written_after_start(facts: &ProcessFacts, written_at: (i64, i64)) -> bool {
    #[cfg(target_os = "linux")]
    {
        os::clock::written_after_start(facts, written_at)
    }
    #[cfg(not(target_os = "linux"))]
    {
        i128::from(written_at.0) >= i128::from(facts.start_time)
    }
}

/// Whether `parent`, the kernel parent of the MCP peer `peer_pid`, is the
/// signed Node frontend hop of a Codex application MCP server: the launched
/// Bridge MCP process replaced itself (same PID, `exec`) with the
/// host-supplied Node runtime, which runs the Rust MCP child (the peer).
///
/// All of these must hold, so neither an environment value nor a PID alone
/// is authority: the hop runs as `owner_uid`; its kernel-resolved executable
/// is current ([`executable_current`]) and is exactly the runtime that the
/// host named in the hop's own preserved exec-time environment
/// (`CODEX_MCP_NODE_PATH`, both paths canonical); that environment also holds
/// the application pipe capability (`CODEX_APP_TOOLS_PIPE_PATH`); and the
/// peer's environment carries `BRIDGE_DESKTOP_PARENT_PID` naming the hop's
/// kernel PID (the frontend stamps it when it spawns its child, after removing
/// both capability variables from the child). Unreadable facts refuse. The
/// harness above the hop is still proven by every ordinary check.
fn signed_node_hop(peer_pid: u32, parent: &ProcessFacts, owner_uid: u32) -> bool {
    let Some(exe) = parent.exe.as_deref() else {
        return false;
    };
    let declared = os::process_env(parent.pid, "CODEX_MCP_NODE_PATH")
        .and_then(|path| Path::new(&path).canonicalize().ok());
    parent.uid == Some(owner_uid)
        && executable_current(exe, parent, owner_uid).is_ok()
        && declared.is_some()
        && declared == exe.canonicalize().ok()
        && os::process_env(parent.pid, "CODEX_APP_TOOLS_PIPE_PATH").is_some()
        && os::process_env(peer_pid, "BRIDGE_DESKTOP_PARENT_PID")
            .is_some_and(|pid| pid.to_str() == Some(parent.pid.to_string().as_str()))
}

/// Starts a background evidence refresh of a serving registry when a configured
/// executable has a new file identity; never blocks and never hashes on the
/// caller's thread (see `refresh_stale`). The daemon calls it periodically
/// from its main loop, so an application update is covered within about a
/// second plus one hash pass, with no request and no restart involved.
pub fn refresh_executables(registry: &Arc<Mutex<Registry>>) {
    // The periodic pass also keeps the clock history that descriptor freshness needs.
    #[cfg(target_os = "linux")]
    os::clock::observe();
    refresh_stale(registry);
}

/// Ends the background evidence refresh at daemon shutdown: no later call starts a
/// pass, a running pass abandons its hash and commits nothing more, and this
/// returns only after the pass thread has been joined.
/// Call it after the service has stopped and before the process exits.
pub fn stop_executable_refresh(registry: &Arc<Mutex<Registry>>) {
    stop_refresh(registry);
}

/// Lowercase hex SHA-256 of a file's bytes, streamed.
pub fn file_sha256(path: &Path) -> std::io::Result<String> {
    sha256_reader(&mut std::fs::File::open(path)?)
}

/// Lowercase hex SHA-256 of everything `reader` yields, streamed in 64 KiB chunks.
fn sha256_reader(reader: &mut impl Read) -> std::io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 16];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

#[cfg(test)]
mod tests {
    //! The executable digest cache: warmed before serving, never trusted.

    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    /// Controlled permission/renewal during the production frontend picker
    /// refuses before returning a route. Same-epoch changes invalidate the entire
    /// snapshot, including permission/input state, capabilities and idle inode;
    /// default-reading old journal rows cannot mint the private Desktop fact.
    #[test]
    fn codex_message_stamp_rejects_same_epoch_changes_and_legacy_facts() {
        let mut registry = registry_with(&[]);
        let address = NativeAddress::new("h", Harness::CODEX, "ns", "idle").unwrap();
        let binding = Binding {
            managed_incarnation: None,
            address: address.clone(),
            harness: (1, 2),
            epoch: 3,
            capabilities: Capabilities {
                inject: true,
                message: true,
            },
            qualified: Capabilities {
                inject: true,
                message: true,
            },
            version: "qualified".into(),
            lifecycle: Lifecycle::Unknown,
            transcript: Some("/tmp/store/sessions/idle.jsonl".into()),
            store: "/tmp/store".into(),
            executable: "/tmp/executable".into(),
            birth: None,
            discovered: None,
            retired: true,
            desktop_idle_message: true,
            desktop_idle_transcript: Some((4, 5)),
            wake: None,
            pending: false,
            role: None,
            supervised: None,
        };
        let mut legacy = binding.clone();
        legacy.lifecycle = Lifecycle::Active;
        legacy.transcript = Some("/tmp/store/sessions/rollout-other.jsonl".into());
        discard_foreign_rollout(&mut legacy);
        assert_eq!(legacy.lifecycle, Lifecycle::Unknown);
        assert!(legacy.transcript.is_none() && !legacy.desktop_idle_message);
        legacy.transcript = Some("/tmp/store/sessions/rollout-idle.jsonl".into());
        discard_foreign_rollout(&mut legacy);
        assert!(legacy.transcript.is_some());
        let candidate = MessageCandidate {
            binding: binding.clone(),
            owner_uid: 0,
            policy: HarnessPolicy {
                harness: Harness::CODEX,
                namespace: "ns".into(),
                inject: true,
                message: true,
                executable_markers: Vec::new(),
                store_env: None,
                store_home: None,
                child_address: None,
                caller_proof: Vec::new(),
            },
        };
        let key = address.to_canonical_string();
        registry.bindings.insert(key.clone(), binding.clone());
        assert!(registry.message_current(&candidate).is_ok());
        {
            let shared = std::cell::RefCell::new(&mut registry);
            let selected = PathBuf::from("/owned/frontend.sock");
            assert_eq!(
                crate::codex::checked_frontend(
                    || Ok(Some(selected.clone())),
                    || shared.borrow().message_current(&candidate),
                )
                .unwrap(),
                Some(selected.clone())
            );
            for renewed in [false, true] {
                shared
                    .borrow_mut()
                    .bindings
                    .insert(key.clone(), binding.clone());
                let result = crate::codex::checked_frontend(
                    || {
                        let mut registry = shared.borrow_mut();
                        let current = registry.bindings.get_mut(&key).unwrap();
                        if renewed {
                            current.epoch += 1;
                        } else {
                            current.lifecycle = Lifecycle::AwaitingInput;
                        }
                        Ok(Some(selected.clone()))
                    },
                    || shared.borrow().message_current(&candidate),
                );
                assert!(
                    result.is_err(),
                    "frontend chosen during permission/renewal must not escape final fence"
                );
            }
        }
        for change in 0..8 {
            let mut changed = binding.clone();
            match change {
                0 => changed.lifecycle = Lifecycle::AwaitingInput,
                1 => changed.capabilities.message = false,
                2 => changed.retired = false,
                3 => changed.desktop_idle_message = false,
                4 => changed.desktop_idle_transcript = Some((4, 6)),
                5 => changed.harness.0 = 7,
                6 => changed.epoch += 1,
                _ => changed.capabilities.inject = false,
            }
            registry.bindings.insert(key.clone(), changed);
            assert!(registry.message_current(&candidate).is_err());
        }
        registry.bindings.insert(key, binding.clone());
        registry.message_disabled.push(Harness::CODEX);
        assert!(registry.message_current(&candidate).is_err());
        let mut legacy = serde_json::to_value(binding).unwrap();
        legacy
            .as_object_mut()
            .unwrap()
            .remove("desktop_idle_message");
        legacy
            .as_object_mut()
            .unwrap()
            .remove("desktop_idle_transcript");
        let restored: Binding = serde_json::from_value(legacy).unwrap();
        assert!(restored.retired);
        assert!(!restored.desktop_idle_message);
        assert!(restored.desktop_idle_transcript.is_none());
        let old_shape = serde_json::to_value(restored).unwrap();
        assert!(old_shape.get("desktop_idle_message").is_none());
        assert!(old_shape.get("desktop_idle_transcript").is_none());
    }

    /// A registry whose Claude harness policy serves any store and whose relay
    /// entries are `executables` (path, configured digest): the only executables
    /// whose digests the cache covers.
    fn registry_with(executables: &[(&Path, &str)]) -> Registry {
        let config = RegistryConfig {
            host_id: "h".into(),
            harnesses: vec![HarnessPolicy {
                harness: Harness::CLAUDE_CODE,
                namespace: "ns".into(),
                inject: true,
                message: true,
                executable_markers: Vec::new(),
                store_env: None,
                store_home: None,
                child_address: None,
                caller_proof: Vec::new(),
            }],
            profiles: Vec::new(),
            intermediates: Vec::new(),
            max_call_age_ms: 600_000,
            relays: executables
                .iter()
                .map(|(path, sha256)| RelayExecutable {
                    path: path.to_path_buf(),
                    sha256: (*sha256).into(),
                })
                .collect(),
            audiences: Vec::new(),
            run_readers: Vec::new(),
            managed_tools: Vec::new(),
            owner_v2_routes: Vec::new(),
            native_discovery: false,
            legacy_owner_relays: 0,
        };
        Registry::new(config, 0).unwrap()
    }

    /// Frontend and audience may share a build; reader builds remain distinct,
    /// and a native server/command pair cannot name two producers.
    #[test]
    fn managed_configuration_rejects_role_and_tool_overlap() {
        let mut config = registry_with(&[]).config;
        let executable = |path: &str, digit: char| RelayExecutable {
            path: path.into(),
            sha256: digit.to_string().repeat(64),
        };
        config.managed_tools.push(ManagedTools {
            producer: "p".into(),
            server: "pool".into(),
            commands: vec!["vote".into()],
            frontend: executable("/frontend", 'a'),
        });
        config.audiences.push(BackendAudience {
            producer: "p".into(),
            name: "aud".into(),
            executable: executable("/backend", 'b'),
        });
        config.run_readers.push(RunReader {
            producer: "p".into(),
            reader: "run".into(),
            executable: executable("/reader", 'c'),
        });
        assert!(Registry::new(config.clone(), 0).is_ok());
        let mut same_build = config.clone();
        same_build.audiences[0].executable.sha256 = "a".repeat(64);
        assert!(Registry::new(same_build, 0).is_ok());
        let mut same_path_and_build = config.clone();
        same_path_and_build.audiences[0].executable =
            same_path_and_build.managed_tools[0].frontend.clone();
        assert!(Registry::new(same_path_and_build, 0).is_ok());
        let mut same_path = config.clone();
        same_path.run_readers[0].executable.path = "/frontend".into();
        assert!(Registry::new(same_path, 0).is_err());
        let mut reader_same_audience_hash = config.clone();
        reader_same_audience_hash.run_readers[0].executable.sha256 = "b".repeat(64);
        assert!(Registry::new(reader_same_audience_hash, 0).is_err());
        let mut reader_same_frontend_hash = config.clone();
        reader_same_frontend_hash.run_readers[0].executable.sha256 = "a".repeat(64);
        assert!(Registry::new(reader_same_frontend_hash, 0).is_err());
        let mut reader_same_audience_path = config.clone();
        reader_same_audience_path.run_readers[0].executable.path = "/backend".into();
        assert!(Registry::new(reader_same_audience_path, 0).is_err());
        let mut owner_overlap = config.clone();
        let route = |store: &str| bridge_protocol::managed_owner::RouteV1 {
            component_store_id: store.into(),
            route_id: "route".into(),
            worker_uid: 0,
        };
        owner_overlap.owner_v2_routes.push(ManagedOwnerRoute {
            producer: "p".into(),
            audience: "aud".into(),
            producer_scopes: vec!["scope".into()],
            producer_scope_prefixes: Vec::new(),
            run_home: "/run".into(),
            run_route: route("run-store"),
            pool_route: route("pool-store"),
            bridge_route: route("01234567-89ab-4cde-8fab-0123456789ab"),
            run_executable: owner_overlap.managed_tools[0].frontend.clone(),
        });
        assert!(Registry::new(owner_overlap, 0).is_err());
        let mut cross_producer = config.clone();
        let mut second = cross_producer.managed_tools[0].clone();
        second.producer = "other".into();
        cross_producer.managed_tools.push(second);
        assert!(Registry::new(cross_producer, 0).is_err());
    }

    /// A managed configuration must give every command one exact Codex name:
    /// servers whose Codex segments collide, segments Codex would trim or
    /// split, commands Codex would rewrite, and hash-substituted lengths refuse.
    #[test]
    fn managed_tools_refuse_ambiguous_codex_names() {
        let mapping = |producer: &str, server: &str, commands: &[&str], digit: char| ManagedTools {
            producer: producer.into(),
            server: server.into(),
            commands: commands.iter().map(|command| (*command).into()).collect(),
            frontend: RelayExecutable {
                path: format!("/frontend-{digit}").into(),
                sha256: digit.to_string().repeat(64),
            },
        };
        let build = |tools: Vec<ManagedTools>| {
            let mut config = registry_with(&[]).config;
            config.managed_tools = tools;
            Registry::new(config, 0)
        };
        assert!(build(vec![mapping("p", "agent-pool", &["pool_get", "vote"], 'a')]).is_ok());
        // The same raw server may be split across entries and producers.
        assert!(
            build(vec![
                mapping("p", "agent-pool", &["pool_get"], 'a'),
                mapping("q", "agent-pool", &["vote"], 'b'),
            ])
            .is_ok()
        );
        let long = "a".repeat(128 - "mcp__agent-pool__".len());
        assert!(build(vec![mapping("p", "agent-pool", &[long.as_str()], 'a')]).is_ok());
        let too_long = format!("{long}a");
        for (tools, reason) in [
            (
                vec![
                    mapping("p", "agent-pool", &["pool_get"], 'a'),
                    mapping("q", "agent_pool", &["vote"], 'b'),
                ],
                "managed tool servers collide after Codex normalization",
            ),
            (
                vec![
                    mapping("p", "agent-pool", &["pool_get"], 'a'),
                    mapping("p", "agent_pool", &["pool_get"], 'a'),
                ],
                "managed tool servers collide after Codex normalization",
            ),
            (
                vec![mapping("p", "-pool", &["vote"], 'a')],
                "managed tool server has no unambiguous Codex name",
            ),
            (
                vec![mapping("p", "pool-", &["vote"], 'a')],
                "managed tool server has no unambiguous Codex name",
            ),
            (
                vec![mapping("p", "_pool", &["vote"], 'a')],
                "managed tool server has no unambiguous Codex name",
            ),
            (
                vec![mapping("p", "agent-_pool", &["vote"], 'a')],
                "managed tool server has no unambiguous Codex name",
            ),
            (
                vec![mapping("p", "mcp-_pool", &["vote"], 'a')],
                "managed tool server has no unambiguous Codex name",
            ),
            (
                vec![mapping("p", "pool", &["pool-get"], 'a')],
                "invalid or duplicate managed command",
            ),
            (
                vec![mapping("p", "pool", &["_vote"], 'a')],
                "invalid or duplicate managed command",
            ),
            (
                vec![mapping("p", "pool", &[""], 'a')],
                "invalid or duplicate managed command",
            ),
            (
                vec![mapping("p", "agent-pool", &[too_long.as_str()], 'a')],
                "invalid or duplicate managed command",
            ),
            (
                vec![mapping("p", "pool", &["vote", "vote"], 'a')],
                "invalid or duplicate managed command",
            ),
            (
                vec![mapping("p", "agent--pool", &["vote"], 'a')],
                "managed tool server has no unambiguous Codex name",
            ),
            (
                vec![mapping("p", "agent__pool", &["vote"], 'a')],
                "invalid managed tool mapping",
            ),
        ] {
            assert_eq!(build(tools).err().as_deref(), Some(reason));
        }
    }

    /// Slash prefixes authorize only nonempty descendant segments and cannot
    /// overlap another producer's prefix or literal regardless of entry order.
    #[test]
    fn managed_owner_scope_prefixes_are_segmented_and_globally_owned() {
        for prefix in ["", "/", "pool", "/pool/", "pool//", "pool//member/"] {
            assert!(!valid_owner_scope_prefix(prefix), "{prefix:?}");
        }
        assert!(valid_owner_scope_prefix("pool/store/pool/"));
        assert!(owner_scope_prefix_matches("pool/", "pool/store/member"));
        assert!(owner_scope_prefix_matches(
            "pool/",
            "pool/member/final-notice"
        ));
        for scope in [
            "pool",
            "pool/",
            "pool//member",
            "pool/member/",
            "pools/member",
        ] {
            assert!(!owner_scope_prefix_matches("pool/", scope), "{scope:?}");
        }
        let mut config = registry_with(&[]).config;
        for (producer, digit) in [("p", 'a'), ("q", 'b')] {
            config.audiences.push(BackendAudience {
                producer: producer.into(),
                name: "aud".into(),
                executable: RelayExecutable {
                    path: format!("/audience-{producer}").into(),
                    sha256: digit.to_string().repeat(64),
                },
            });
        }
        let route_id = |store: &str| bridge_protocol::managed_owner::RouteV1 {
            component_store_id: store.into(),
            route_id: "route".into(),
            worker_uid: 0,
        };
        let make = |producer: &str| ManagedOwnerRoute {
            producer: producer.into(),
            audience: "aud".into(),
            producer_scopes: Vec::new(),
            producer_scope_prefixes: Vec::new(),
            run_home: "/run".into(),
            run_route: route_id("run"),
            pool_route: route_id("pool"),
            bridge_route: route_id("01234567-89ab-4cde-8fab-0123456789ab"),
            run_executable: RelayExecutable {
                path: "/run-server".into(),
                sha256: "c".repeat(64),
            },
        };
        let mut p = make("p");
        p.producer_scope_prefixes.push("pool/".into());
        let mut q = make("q");
        q.producer_scope_prefixes.push("pool/member/".into());
        for reverse in [false, true] {
            let mut candidate = config.clone();
            candidate.owner_v2_routes = if reverse {
                vec![q.clone(), p.clone()]
            } else {
                vec![p.clone(), q.clone()]
            };
            assert!(Registry::new(candidate, 0).is_err());
        }
        q.producer_scope_prefixes.clear();
        q.producer_scopes.push("pool/member".into());
        for reverse in [false, true] {
            let mut candidate = config.clone();
            candidate.owner_v2_routes = if reverse {
                vec![q.clone(), p.clone()]
            } else {
                vec![p.clone(), q.clone()]
            };
            assert!(Registry::new(candidate, 0).is_err());
        }
        q.producer_scopes = vec!["pool//member".into()];
        config.owner_v2_routes = vec![p.clone(), q];
        assert!(Registry::new(config.clone(), 0).is_ok());
        assert!(p.permits_scope("pool/store/member"));
        assert!(!p.permits_scope("pool/"));
        assert!(!p.permits_scope("pool//member"));
        let mut raw = serde_json::to_value(&p).unwrap();
        raw.as_object_mut().unwrap().remove("producer_scopes");
        let prefix_only: ManagedOwnerRoute = serde_json::from_value(raw).unwrap();
        assert!(prefix_only.producer_scopes.is_empty());
        let mut legacy = serde_json::to_value(&p).unwrap();
        legacy["producer_scopes"] = serde_json::json!(["legacy"]);
        legacy
            .as_object_mut()
            .unwrap()
            .remove("producer_scope_prefixes");
        let legacy: ManagedOwnerRoute = serde_json::from_value(legacy).unwrap();
        assert!(legacy.producer_scope_prefixes.is_empty());
        assert!(legacy.permits_scope("legacy"));
    }

    /// A saved frontend incarnation remains excluded even when considered as a
    /// detached consumer and after the registry is reconstructed.
    #[cfg(target_os = "linux")]
    #[test]
    fn frontend_role_fence_survives_restart_for_the_same_process() {
        let mut config = registry_with(&[]).config;
        let shared = RelayExecutable {
            path: "/shared-build".into(),
            sha256: "a".repeat(64),
        };
        config.managed_tools.push(ManagedTools {
            producer: "p".into(),
            server: "pool".into(),
            commands: vec!["vote".into()],
            frontend: shared.clone(),
        });
        config.audiences.push(BackendAudience {
            producer: "p".into(),
            name: "aud".into(),
            executable: shared,
        });
        config.run_readers.push(RunReader {
            producer: "p".into(),
            reader: "run".into(),
            executable: RelayExecutable {
                path: "/reader".into(),
                sha256: "b".repeat(64),
            },
        });
        let uid = os::process_facts(std::process::id()).unwrap().uid.unwrap();
        let identity = os::attempt::kernel_incarnation(std::process::id(), uid).unwrap();
        let dir = scratch("frontend-fence");
        let path = dir.join("routes.json");
        let mut first = Registry::new(config.clone(), uid).unwrap();
        first.attach_journal(&path, 10).unwrap();
        first
            .remember_frontend(&identity)
            .ok()
            .expect("persist frontend");
        assert!(
            matches!(first.verify_detached_consumer(&identity, "p", "aud"), Err(error) if error.code == "peer_not_authorized")
        );
        drop(first);
        let mut restored = Registry::new(config.clone(), uid).unwrap();
        restored.attach_journal(&path, 11).unwrap();
        assert!(
            matches!(restored.verify_detached_consumer(&identity, "p", "aud"), Err(error) if error.code == "peer_not_authorized")
        );
        let consumer_path = dir.join("consumer.json");
        let mut consumer = Registry::new(config.clone(), uid).unwrap();
        consumer.attach_journal(&consumer_path, 12).unwrap();
        consumer
            .remember_consumer(&identity)
            .ok()
            .expect("persist consumer");
        assert!(
            matches!(consumer.remember_frontend(&identity), Err(error) if error.code == "peer_not_authorized")
        );
        drop(consumer);
        let mut restored_consumer = Registry::new(config, uid).unwrap();
        restored_consumer
            .attach_journal(&consumer_path, 13)
            .unwrap();
        assert!(
            matches!(restored_consumer.remember_frontend(&identity), Err(error) if error.code == "peer_not_authorized")
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The route journal is rewritten only for new bytes: an unchanged snapshot
    /// already committed by this registry is not written again (same inode),
    /// a changed route is, and a failed commit (here to another path) forgets
    /// what was committed, so the next commit writes even unchanged bytes.
    #[cfg(target_os = "linux")]
    #[test]
    fn unchanged_route_snapshot_is_not_rewritten() {
        use std::os::unix::fs::MetadataExt;
        let dir = scratch("routeskip");
        let path = dir.join("routes.json");
        let inode = || std::fs::metadata(&path).unwrap().ino();
        let mut registry = claude_registry();
        registry.attach_journal(&path, 1).unwrap();
        let attached = inode();
        registry.persist_routes().unwrap();
        assert_eq!(inode(), attached, "unchanged bytes are not rewritten");
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let address = NativeAddress::new("h", Harness::CLAUDE_CODE, "ns", "skip").unwrap();
        let binding = unknown_binding(&address, &child, &dir, Path::new("/bin/sleep"));
        registry
            .bindings
            .insert(address.to_canonical_string(), binding);
        registry.persist_routes().unwrap();
        let changed = inode();
        assert_ne!(changed, attached, "a changed route is committed");
        registry.persist_routes().unwrap();
        assert_eq!(inode(), changed);
        let original = registry.fixture_fail_route_commit();
        assert!(registry.persist_routes().is_err());
        registry.fixture_restore_route_commit(original);
        registry.persist_routes().unwrap();
        assert_ne!(inode(), changed, "a failed commit forces the next write");
        let _ = child.kill();
        let _ = child.wait();
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A private temporary directory for one test, including under inherited
    /// default ACLs that would otherwise make a new store group-writable.
    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("m2{tag}{}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&dir)
            .unwrap();
        dir.canonicalize().unwrap()
    }

    /// Schema-1 rows keep no managed identity; conversion and store ID survive
    /// restart, and an unknown future schema refuses without rewriting bytes.
    #[test]
    fn historical_migrations_restart() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("bindingmigration");
        let path = dir.join("routes.json");
        let address = NativeAddress::new("h", Harness::CLAUDE_CODE, "ns", "old").unwrap();
        let old = Binding {
            address: address.clone(),
            harness: (42, 7),
            managed_incarnation: None,
            epoch: 2,
            capabilities: Capabilities {
                inject: false,
                message: false,
            },
            qualified: Capabilities {
                inject: false,
                message: false,
            },
            version: "old".into(),
            lifecycle: Lifecycle::Unknown,
            transcript: None,
            store: dir.clone(),
            executable: dir.clone(),
            birth: None,
            discovered: None,
            retired: true,
            desktop_idle_message: false,
            desktop_idle_transcript: None,
            wake: None,
            pending: false,
            role: None,
            supervised: None,
        };
        let old_bytes = serde_json::to_vec(&RouteSnapshot {
            schema: 1,
            store_id: None,
            bindings: vec![old],
            attempts: None,
            #[cfg(target_os = "linux")]
            root_launches: Vec::new(),
        })
        .unwrap();
        std::fs::write(&path, old_bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let owner = os::process_facts(std::process::id()).unwrap().uid.unwrap();
        let mut first = registry_with(&[]);
        first.owner_uid = owner;
        assert!(first.attach_journal(&path, 100).unwrap().is_empty());
        assert!(
            first.bindings[&address.to_canonical_string()]
                .managed_incarnation
                .is_none()
        );
        let converted = std::fs::read(&path).unwrap();
        let snapshot: RouteSnapshot = serde_json::from_slice(&converted).unwrap();
        assert_eq!(snapshot.schema, 4);
        let id = snapshot.store_id.unwrap();
        assert!(os::attempt::canonical_uuid(&id));
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct OldSnapshot {
            #[allow(dead_code)]
            schema: u32,
            #[allow(dead_code)]
            bindings: Vec<Binding>,
        }
        assert!(serde_json::from_slice::<OldSnapshot>(&converted).is_err());
        let mut second = registry_with(&[]);
        second.owner_uid = owner;
        second.attach_journal(&path, 101).unwrap();
        assert_eq!(second.store_id, id);
        let attempt_path = path.with_extension("attempts.json");
        let original_ledger = std::fs::read(&attempt_path).unwrap();
        let mut unknown_ledger: serde_json::Value =
            serde_json::from_slice(&original_ledger).unwrap();
        unknown_ledger["schema"] = serde_json::json!(99);
        let unknown_ledger = serde_json::to_vec(&unknown_ledger).unwrap();
        std::fs::write(&attempt_path, &unknown_ledger).unwrap();
        let mut refused_ledger = registry_with(&[]);
        refused_ledger.owner_uid = owner;
        assert!(refused_ledger.attach_journal(&path, 102).is_ok());
        assert!(refused_ledger.attempt_journal_poisoned);
        assert_eq!(std::fs::read(&attempt_path).unwrap(), unknown_ledger);
        std::fs::write(&attempt_path, original_ledger).unwrap();
        let mut future: serde_json::Value = serde_json::from_slice(&converted).unwrap();
        future["schema"] = serde_json::json!(5);
        let future = serde_json::to_vec(&future).unwrap();
        std::fs::write(&path, &future).unwrap();
        let mut refused = registry_with(&[]);
        refused.owner_uid = owner;
        assert!(refused.attach_journal(&path, 102).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), future);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Root capture capacity drops only kernel-proven dead incarnations.
    #[cfg(target_os = "linux")]
    #[test]
    fn root_capture_capacity_retains_live_and_drops_definitely_gone() {
        let pid = std::process::id();
        let uid = os::process_facts(pid).unwrap().uid.unwrap();
        let identity = os::attempt::kernel_incarnation(pid, uid).unwrap();
        let mut root = RootLaunch {
            incarnation: identity,
            observation: None,
            epoch: 1,
            armed: false,
        };
        assert!(root_capture_may_be_live(&root));
        root.incarnation.start_ticks += 1;
        assert!(!root_capture_may_be_live(&root));
        root.incarnation.pid = u32::MAX;
        if os::attempt::definitely_gone(u32::MAX) {
            assert!(!root_capture_may_be_live(&root));
        } else {
            assert!(root_capture_may_be_live(&root));
        }
    }

    /// Construction alone (no manual warm) caches the real digest of every
    /// readable configured file; a wrong configured digest is never trusted
    /// over the hashed file, a missing file is skipped without affecting the
    /// others, and warming again reads nothing (proved by a sentinel digest
    /// planted under the unchanged file's identity, which a re-read would
    /// overwrite).
    #[test]
    fn warming_hashes_real_files_and_never_trusts_the_configured_digest() {
        let dir = scratch("warm");
        let good = dir.join("good");
        let wrong = dir.join("wrong");
        let missing = dir.join("missing");
        std::fs::write(&good, vec![7u8; 1 << 20]).unwrap();
        std::fs::write(&wrong, vec![9u8; 1 << 20]).unwrap();
        let good_digest = file_sha256(&good).unwrap();
        let bad_config = "0".repeat(64);
        let mut registry = registry_with(&[
            (&good, &good_digest),
            (&wrong, &bad_config),
            (&missing, &good_digest),
        ]);
        registry
            .verify_digest(&good, &good_digest)
            .expect("the warmed, unchanged file attests");
        let sentinel = "5".repeat(64);
        registry
            .digests
            .insert(file_key(&good).unwrap(), sentinel.clone());
        assert_eq!(registry.warm_digests(), (2, 1));
        registry
            .verify_digest(&good, &sentinel)
            .expect("an unchanged file's cached digest is not re-read");
        assert!(registry.verify_digest(&wrong, &bad_config).is_err());
        assert!(registry.verify_digest(&missing, &good_digest).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Serving never hashes: a file without a startup digest is unqualified even
    /// when its contents match the configured digest, and a file replaced
    /// after startup (by rename or in place, with the same size and within
    /// the same second) or removed is refused too, while an unaffected
    /// warmed path keeps attesting.
    #[test]
    fn changed_new_or_missing_files_fail_closed_without_hashing() {
        let dir = scratch("chg");
        let kept = dir.join("kept");
        let renamed = dir.join("renamed");
        let rewritten = dir.join("rewritten");
        let removed = dir.join("removed");
        let late = dir.join("late");
        for path in [&kept, &renamed, &rewritten, &removed] {
            std::fs::write(path, vec![1u8; 4096]).unwrap();
        }
        let digest = file_sha256(&kept).unwrap();
        let all = [&kept, &renamed, &rewritten, &removed, &late];
        let config: Vec<(&Path, &str)> =
            all.iter().map(|p| (p.as_path(), digest.as_str())).collect();

        // An unwarmed (cleared) cache: the digest would match, so only a
        // refusal proves the request path did not hash.
        let mut cold = registry_with(&config);
        cold.digests.clear();
        assert!(cold.verify_digest(&kept, &digest).is_err());

        let mut registry = registry_with(&config);
        assert_eq!(registry.warm_digests(), (4, 1), "late does not exist yet");
        for path in [&kept, &renamed, &rewritten, &removed] {
            registry.verify_digest(path, &digest).unwrap();
        }
        // Installed after startup, with the configured contents.
        std::fs::write(&late, vec![1u8; 4096]).unwrap();
        // Same size, same second, other content (so a reused digest would
        // be wrong, and only the identity check can refuse it).
        let other = dir.join("other");
        std::fs::write(&other, vec![2u8; 4096]).unwrap();
        std::fs::rename(&other, &renamed).unwrap();
        std::fs::write(&rewritten, vec![2u8; 4096]).unwrap();
        std::fs::remove_file(&removed).unwrap();
        for path in [&renamed, &rewritten, &removed, &late] {
            let error = registry.verify_digest(path, &digest);
            assert!(error.is_err(), "{path:?} must be unqualified");
        }
        registry
            .verify_digest(&kept, &digest)
            .expect("an untouched warmed file still attests");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The startup diagnostic count covers every way a configured entry
    /// cannot attest: a missing file, a real hashed digest that differs
    /// from the configured one (the configured value is never trusted), and
    /// a file changed after it was hashed; matching files are not counted.
    #[test]
    fn unqualified_count_covers_missing_mismatched_and_changed_entries() {
        let dir = scratch("unq");
        let good = dir.join("good");
        let wrong = dir.join("wrong");
        let changed = dir.join("changed");
        let missing = dir.join("missing");
        for path in [&good, &wrong, &changed] {
            std::fs::write(path, vec![3u8; 4096]).unwrap();
        }
        let digest = file_sha256(&good).unwrap();
        let other = "1".repeat(64);
        let mut registry = registry_with(&[
            (&good, &digest),
            (&wrong, &other),
            (&changed, &digest),
            (&missing, &digest),
        ]);
        // wrong: hashed digest differs from the configured one; missing:
        // no file; good and changed qualify so far.
        assert_eq!(registry.warm_digests(), (3, 1));
        assert_eq!(registry.unqualified_executables(), 2);
        update_in_place(&changed, vec![4u8; 4096]);
        assert_eq!(
            registry.unqualified_executables(),
            3,
            "changed since hashed"
        );
        // A second configured entry for the same good path with a wrong
        // digest counts separately.
        let again = registry_with(&[(&good, &digest), (&good, &other)]);
        assert_eq!(again.unqualified_executables(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Sets the modification time of `path` to a fixed time long ago, as an
    /// installer that preserves timestamps (`cp -p`, `install -p`) would.
    fn backdate(path: &Path) {
        let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_577_833_200);
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(old)
            .unwrap();
    }

    /// Whole second of the last status change (ctime) of `path`.
    fn status_change_second(path: &Path) -> i64 {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).unwrap().ctime()
    }

    /// Blocks until the wall clock is in whole second `second`.
    fn wait_until_second(second: u64) {
        while std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            < second
        {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    /// An in-place same-size rewrite whose mtime is restored after startup
    /// cannot reuse the digest hashed before it: the status-change time is
    /// part of the file identity.
    #[test]
    fn restored_mtime_after_an_in_place_rewrite_does_not_reuse_the_warmed_digest() {
        let dir = scratch("inp");
        let exe = dir.join("exe");
        std::fs::write(&exe, vec![1u8; 4096]).unwrap();
        backdate(&exe);
        let digest = file_sha256(&exe).unwrap();
        let registry = registry_with(&[(&exe, &digest)]);
        registry
            .verify_digest(&exe, &digest)
            .expect("warmed and unchanged");
        // Same size, other bytes, original mtime put back.
        wait_until_second(u64::try_from(status_change_second(&exe)).unwrap() + 1);
        std::fs::write(&exe, vec![2u8; 4096]).unwrap();
        backdate(&exe);
        assert!(
            registry.verify_digest(&exe, &digest).is_err(),
            "the stale digest must not vouch for the rewritten file"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
    /// Runs one background refresh pass to completion (the production call only
    /// starts it and returns).
    fn refresh(registry: &Arc<Mutex<Registry>>) {
        if refresh_stale(registry) {
            wait_refresh(registry);
        }
    }

    /// Replaces `exe` by a renamed file holding `bytes` with the original mtime
    /// restored (an installer-style update), after the status-change second moved on.
    fn update_in_place(exe: &Path, bytes: Vec<u8>) {
        wait_until_second(u64::try_from(status_change_second(exe)).unwrap() + 1);
        let staged = exe.with_extension("staged");
        std::fs::write(&staged, bytes).unwrap();
        backdate(&staged);
        std::fs::rename(&staged, exe).unwrap();
    }

    /// An application update that leaves the approved bytes identical (a new
    /// inode and ctime) is refused until the cache is refreshed and then attests
    /// again without a daemon restart; the daemon-held registry is only locked
    /// to stage and commit. Repeated updates keep exactly one cached identity per
    /// path. Whether a process loaded that inode is [`os::loaded_executable`]'s
    /// question, covered with live processes.
    #[test]
    fn refresh_requalifies_identical_bytes() {
        let dir = scratch("rfs");
        let exe = dir.join("exe");
        std::fs::write(&exe, vec![3u8; 4096]).unwrap();
        backdate(&exe);
        let digest = file_sha256(&exe).unwrap();
        let registry = Arc::new(Mutex::new(registry_with(&[(&exe, &digest)])));
        for round in 0..3 {
            update_in_place(&exe, vec![3u8; 4096]);
            assert!(
                registry
                    .lock()
                    .unwrap()
                    .verify_digest(&exe, &digest)
                    .is_err(),
                "round {round}: a new identity has no digest until refreshed"
            );
            refresh(&registry);
            let registry = registry.lock().unwrap();
            registry
                .verify_digest(&exe, &digest)
                .expect("identical approved bytes qualify again");
            assert_eq!(
                registry.digests.len(),
                1,
                "superseded identities are pruned"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A refresh never accepts a new build: other bytes at the approved path are
    /// hashed for real and refused as "not the configured build", while an
    /// unrelated approved path keeps attesting.
    #[test]
    fn refresh_never_accepts_a_changed_digest() {
        let dir = scratch("rfc");
        let exe = dir.join("exe");
        let other = dir.join("other");
        std::fs::write(&exe, vec![3u8; 4096]).unwrap();
        std::fs::write(&other, vec![4u8; 4096]).unwrap();
        backdate(&exe);
        let digest = file_sha256(&exe).unwrap();
        let other_digest = file_sha256(&other).unwrap();
        let registry = Arc::new(Mutex::new(registry_with(&[
            (&exe, &digest),
            (&other, &other_digest),
        ])));
        update_in_place(&exe, vec![5u8; 4096]);
        refresh(&registry);
        let registry = registry.lock().unwrap();
        let refused = registry.verify_digest(&exe, &digest).unwrap_err();
        assert!(
            refused.detail().contains("not the configured build"),
            "{}",
            refused.detail()
        );
        registry
            .verify_digest(&other, &other_digest)
            .expect("an unaffected approved path keeps attesting");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The whole-file read happens with the registry lock released, and a file
    /// whose metadata changes during the read is not cached. A FIFO at the
    /// configured path blocks the hash until a writer connects, which holds the
    /// refresh mid-read deterministically: the registry must stay lockable, and
    /// a `chmod` (ctime) during the read makes the digest unstable, so nothing
    /// is committed and the path stays unqualified.
    #[test]
    fn refresh_hashes_outside_the_registry_lock_and_drops_an_unstable_read() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("rfl");
        let exe = dir.join("exe");
        std::fs::write(&exe, vec![3u8; 4096]).unwrap();
        let digest = file_sha256(&exe).unwrap();
        let registry = Arc::new(Mutex::new(registry_with(&[(&exe, &digest)])));
        std::fs::remove_file(&exe).unwrap();
        assert!(
            std::process::Command::new("/usr/bin/mkfifo")
                .arg(&exe)
                .status()
                .unwrap()
                .success()
        );
        assert!(refresh_stale(&registry), "a stale identity starts a pass");
        assert!(
            !refresh_stale(&registry),
            "a pass already in flight is shared, not duplicated"
        );
        std::thread::sleep(std::time::Duration::from_millis(400));
        assert!(
            registry.lock().unwrap().refreshing.load(Ordering::SeqCst),
            "the hash is blocked on the FIFO"
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let fifo_key = file_key(&exe).unwrap();
        let lockable = loop {
            if let Ok(guard) = registry.try_lock() {
                break guard.digests.contains_key(&fifo_key);
            }
            assert!(
                std::time::Instant::now() < deadline,
                "refresh holds the registry lock while hashing"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert!(!lockable, "the FIFO identity has no digest yet");
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o600)).unwrap();
        drop(std::fs::OpenOptions::new().write(true).open(&exe).unwrap());
        wait_refresh(&registry);
        assert!(
            registry
                .lock()
                .unwrap()
                .verify_digest(&exe, &digest)
                .is_err(),
            "an identity that changed during the read is not cached"
        );
        assert!(
            !registry.lock().unwrap().digests.contains_key(&fifo_key),
            "nothing was cached for the unstable identity"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
    /// A result computed for a file identity that changed before the commit is
    /// dropped under the final lock: nothing is pruned or cached for it, the new
    /// identity stays unqualified and is staged again.
    #[test]
    fn commit_skips_a_result_for_a_file_changed_after_the_check() {
        let dir = scratch("cmt");
        let exe = dir.join("exe");
        std::fs::write(&exe, vec![1u8; 4096]).unwrap();
        backdate(&exe);
        let digest = file_sha256(&exe).unwrap();
        let mut registry = registry_with(&[(&exe, &digest)]);
        update_in_place(&exe, vec![1u8; 4096]);
        let checked: Vec<_> = registry
            .stale_files()
            .into_iter()
            .filter_map(executables::check_file)
            .collect();
        assert_eq!(checked.len(), 1);
        update_in_place(&exe, vec![1u8; 4096]);
        let before = registry.digests.clone();
        for item in checked {
            registry.commit_checked(item);
        }
        assert_eq!(registry.digests, before, "nothing pruned or inserted");
        assert!(registry.verify_digest(&exe, &digest).is_err());
        assert_eq!(
            registry.stale_files().len(),
            1,
            "staged again for its new identity"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Stopping the refresh ends it for good: no pass starts, and a running pass
    /// is abandoned and joined (a blocked hash is interrupted only by its reader
    /// closing here, so this checks the flag path with an idle registry).
    #[test]
    fn stopped_refresh_starts_nothing_and_commits_nothing() {
        let dir = scratch("stp");
        let exe = dir.join("exe");
        std::fs::write(&exe, vec![1u8; 4096]).unwrap();
        backdate(&exe);
        let digest = file_sha256(&exe).unwrap();
        let registry = Arc::new(Mutex::new(registry_with(&[(&exe, &digest)])));
        update_in_place(&exe, vec![1u8; 4096]);
        stop_refresh(&registry);
        assert!(!refresh_stale(&registry));
        assert!(
            registry
                .lock()
                .unwrap()
                .verify_digest(&exe, &digest)
                .is_err()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The child side of [`live_child`]: parks for a minute only when the process
    /// was started by it (the marker variable is set), and returns at once in every
    /// ordinary test run.
    #[test]
    fn park_for_live_child() {
        if std::env::var_os("BRIDGE_TEST_PARK").is_some() {
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
    }

    /// An owned fixture child: killed and reaped when dropped, so an assertion
    /// panic cannot leak a parked process.
    pub(super) struct LiveChild(std::process::Child);

    impl LiveChild {
        /// Takes ownership of an already started child.
        pub(super) fn own(child: std::process::Child) -> Self {
            LiveChild(child)
        }
    }

    impl std::ops::Deref for LiveChild {
        type Target = std::process::Child;

        /// The owned child, for its PID and status.
        fn deref(&self) -> &std::process::Child {
            &self.0
        }
    }

    impl std::ops::DerefMut for LiveChild {
        /// The owned child, mutably (status polling).
        fn deref_mut(&mut self) -> &mut std::process::Child {
            &mut self.0
        }
    }

    impl Drop for LiveChild {
        /// Kills and reaps the child, whatever the test's outcome.
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// A copy of this test binary at `path` (the "harness" executable) and a live
    /// child started from it that parks, born after this thread's clock history
    /// began (so descriptor freshness can be proven). Only the child gets the
    /// marker variable `BRIDGE_TEST_PARK` and `store` as its store through the
    /// environment variable `variable`; it runs exactly the parking test. The
    /// fixture asserts the child is still alive after startup and that the OS
    /// reports exactly this executable path and store for it. (A copy of
    /// `/bin/sleep` did not stay alive in a manual probe, so it cannot serve.)
    pub(super) fn live_child(path: &Path, variable: &str, store: &Path) -> LiveChild {
        use std::os::unix::fs::PermissionsExt;

        std::fs::copy(std::env::current_exe().unwrap(), path).unwrap();
        // Cargo's executable can inherit group-write ACLs; this owned fixture
        // must satisfy the same private executable check as a real harness.
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        // Bridge start of this test thread's clock history: the child starts after it.
        #[cfg(target_os = "linux")]
        {
            os::clock::observe();
            std::thread::sleep(std::time::Duration::from_millis(40));
        }
        // Off Linux the executable is judged by whole-second file times against
        // the process start: wait until the clock is a full second past the
        // copy, since kernel birth seconds and filesystem timestamps are
        // quantized independently.
        #[cfg(not(target_os = "linux"))]
        {
            let metadata = std::fs::metadata(path).unwrap();
            let written = u64::try_from(metadata.mtime().max(metadata.ctime())).unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
            while std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                <= written.saturating_add(1)
            {
                assert!(
                    std::time::Instant::now() < deadline,
                    "fixture executable clock did not become older than process birth"
                );
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        }
        let mut child = LiveChild(
            std::process::Command::new(path)
                .args([
                    "--exact",
                    "registry::tests::park_for_live_child",
                    "--nocapture",
                ])
                .env(variable, store)
                .env("BRIDGE_TEST_PARK", "1")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        );
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(
            child.try_wait().unwrap().is_none(),
            "the fixture harness must stay alive"
        );
        let facts = os::process_facts(child.id()).expect("fixture process facts");
        assert_eq!(facts.exe.as_deref(), Some(path), "fixture executable");
        assert_eq!(
            os::process_env(child.id(), variable).as_deref(),
            Some(store.as_os_str()),
            "fixture store"
        );
        let executable_proof = executable_current(path, &facts, facts.uid.unwrap());
        assert!(
            executable_proof.is_ok(),
            "fixture executable proof: {executable_proof:?}"
        );
        let store_proof = private_store(store, facts.uid.unwrap());
        assert!(store_proof.is_ok(), "fixture store proof: {store_proof:?}");
        child
    }
    /// A Claude registry whose harness policy serves any store (inject and
    /// message supported) and whose configuration names no store or executable.
    fn claude_registry() -> Registry {
        Registry::new(
            RegistryConfig {
                host_id: "h".into(),
                harnesses: vec![HarnessPolicy {
                    harness: Harness::CLAUDE_CODE,
                    namespace: "ns".into(),
                    inject: true,
                    message: true,
                    executable_markers: vec!["harness".into()],
                    store_env: None,
                    store_home: None,
                    child_address: None,
                    caller_proof: Vec::new(),
                }],
                profiles: Vec::new(),
                intermediates: Vec::new(),
                max_call_age_ms: 600_000,
                relays: Vec::new(),
                audiences: Vec::new(),
                run_readers: Vec::new(),
                managed_tools: Vec::new(),
                owner_v2_routes: Vec::new(),
                native_discovery: false,
                legacy_owner_relays: 0,
            },
            os::process_facts(std::process::id()).unwrap().uid.unwrap(),
        )
        .unwrap()
    }

    /// A live Claude binding of `child` under `store`/`exe`, lifecycle `Unknown`.
    fn unknown_binding(
        address: &NativeAddress,
        child: &std::process::Child,
        store: &Path,
        exe: &Path,
    ) -> Binding {
        let facts = os::process_facts(child.id()).unwrap();
        Binding {
            managed_incarnation: None,
            address: address.clone(),
            harness: (facts.pid, facts.start_time),
            epoch: 5,
            capabilities: Capabilities {
                inject: true,
                message: true,
            },
            qualified: Capabilities {
                inject: true,
                message: true,
            },
            version: "vendor".into(),
            lifecycle: Lifecycle::Unknown,
            transcript: None,
            store: store.to_path_buf(),
            executable: exe.to_path_buf(),
            birth: None,
            discovered: None,
            retired: false,
            desktop_idle_message: false,
            desktop_idle_transcript: None,
            wake: None,
            pending: false,
            role: None,
            supervised: None,
        }
    }

    /// An admitted Pull fence rejects a newer epoch and same-epoch holds.
    #[test]
    fn pull_fence_refuses_waiting_and_revoked_routes() {
        let mut registry = claude_registry();
        let address = NativeAddress::new("h", Harness::CLAUDE_CODE, "ns", "pull").unwrap();
        registry.fixture_install_inject_binding(&address, 5);
        let key = address.to_canonical_string();
        let mut binding = registry.bindings[&key].clone();
        let admitted = registry.inject_epoch(&address);
        assert_eq!(admitted, Some(5));
        assert_eq!(registry.current_inject_epoch(&address, admitted), admitted);
        assert_eq!(registry.current_inject_epoch(&address, None), None);
        for lifecycle in [Lifecycle::AwaitingInput, Lifecycle::Unknown] {
            binding.lifecycle = lifecycle;
            registry.bindings.insert(key.clone(), binding.clone());
            assert_eq!(registry.current_inject_epoch(&address, admitted), None);
        }
        binding.lifecycle = Lifecycle::Inactive;
        binding.capabilities.inject = false;
        registry.bindings.insert(key.clone(), binding.clone());
        assert_eq!(registry.current_inject_epoch(&address, admitted), None);
        binding.capabilities.inject = true;
        binding.retired = true;
        registry.bindings.insert(key.clone(), binding.clone());
        assert_eq!(registry.current_inject_epoch(&address, admitted), None);
        binding.retired = false;
        binding.epoch += 1;
        registry.bindings.insert(key, binding);
        assert_eq!(registry.inject_epoch(&address), Some(6));
        assert_eq!(registry.current_inject_epoch(&address, admitted), None);
    }

    /// Observation reads preserve the whole registry and journal, and a final
    /// snapshot fence rejects epoch, lifecycle, retirement, store or policy races.
    /// Live process checks reject a mismatching expected tuple and a dead process.
    #[test]
    fn observation_snapshot_is_read_only_and_fenced() {
        use bridge_protocol::{Host, ResolveRecipientParams};
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("obs");
        let store = dir.join("store");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&store)
            .unwrap();
        let exe = dir.join("harness");
        let child = live_child(&exe, "CLAUDE_CONFIG_DIR", &store);
        let mut registry = claude_registry();
        let address = registry
            .observation_address(Host::ClaudeCode, "session")
            .unwrap();
        assert_eq!(address.to_canonical_string(), "h/claude-code/ns/session");
        assert!(
            registry
                .observation_address(Host::Codex, "session")
                .is_none()
        );
        let key = address.to_canonical_string();
        let binding = unknown_binding(&address, &child, &store, &exe);
        registry.bindings.insert(key.clone(), binding.clone());
        let journal = dir.join("untouched.json");
        registry.journal = Some(journal.clone());
        let expected = ResolveRecipientParams {
            host: Host::ClaudeCode,
            native_session_id: "session".into(),
            expected_store: store.to_str().unwrap().into(),
            expected_harness_pid: binding.harness.0,
            expected_harness_start_time_secs: binding.harness.1,
        };
        let candidate = registry.observation_candidate(&address).unwrap();
        assert!(candidate.live(Some(&expected)));
        assert!(registry.observation_current(&candidate));
        assert!(candidate.live(None));
        assert_eq!(registry.bindings[&key], binding);
        assert!(
            registry.calls.is_empty()
                && registry.sealed.is_empty()
                && registry.claims.is_empty()
                && registry.assertions.is_empty()
        );
        assert!(!journal.exists(), "read must not persist a journal");
        for case in 0..6 {
            let changed = registry.bindings.get_mut(&key).unwrap();
            match case {
                0 => changed.epoch += 1,
                1 => changed.lifecycle = Lifecycle::AwaitingInput,
                2 => changed.retired = true,
                3 => changed.store = dir.clone(),
                4 => changed.capabilities.message = false,
                _ => changed.pending = true,
            }
            assert!(
                !registry.observation_current(&candidate),
                "changed snapshot {case}"
            );
            if case == 2 || case == 5 {
                assert!(registry.observation_candidate(&address).is_none());
            }
            registry.bindings.insert(key.clone(), binding.clone());
        }
        registry.policies[0].message = false;
        assert!(!registry.observation_current(&candidate));
        registry.policies[0].message = true;
        registry.message_disabled.push(Harness::CLAUDE_CODE);
        assert!(!registry.observation_current(&candidate));
        registry.message_disabled.clear();
        let mut wrong = expected.clone();
        wrong.expected_harness_start_time_secs += 1;
        assert!(!candidate.live(Some(&wrong)));
        wrong = expected.clone();
        wrong.expected_store.push_str("-other");
        assert!(!candidate.live(Some(&wrong)));
        // A private store changing permissions is not a valid current binding.
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(!candidate.live(Some(&expected)));
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(candidate.live(Some(&expected)));
        drop(child);
        assert!(!candidate.live(Some(&expected)));
        assert!(!journal.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Writes a Claude session descriptor `<store>/sessions/<pid>.json` for
    /// `session` claiming `pid` with `status`, modified `age_secs` before now.
    fn descriptor(store: &Path, session: &str, pid: u32, status: &str, age_secs: u64) {
        std::fs::create_dir_all(store.join("sessions")).unwrap();
        let path = store.join("sessions").join(format!("{pid}.json"));
        std::fs::write(
            &path,
            format!(
                "{{\"sessionId\":\"{session}\",\"kind\":\"interactive\",\"pid\":{pid},\"status\":\"{status}\"}}"
            ),
        )
        .unwrap();
        let when = std::time::SystemTime::now() - std::time::Duration::from_secs(age_secs);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(when)
            .unwrap();
    }

    /// A known live Claude route stuck at `Unknown` (a promoted pending route) is
    /// re-observed from a fresh owned native descriptor, and only from one: idle
    /// and busy statuses set the lifecycle for exactly the recorded session, PID
    /// and start, executable and store with no capability change; an unknown
    /// status, a descriptor claiming another PID, one older than the process, one
    /// in another store, a reused PID, a retired tombstone, a pending route and an
    /// already observed lifecycle all change nothing. The address and its history
    /// survive throughout.
    #[test]
    fn unknown_claude_route_is_reobserved_only_from_an_exact_fresh_descriptor() {
        let dir = scratch("rob");
        let store = dir.join("store");
        let elsewhere = dir.join("elsewhere");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&store)
            .unwrap();
        let exe = dir.join("harness");
        let child = live_child(&exe, "CLAUDE_CONFIG_DIR", &store);
        let mut registry = claude_registry();
        let address = NativeAddress::new("h", Harness::CLAUDE_CODE, "ns", "sess").unwrap();
        let key = address.to_canonical_string();
        let pid = child.id();
        let lifecycle = |registry: &Registry| registry.bindings[&key].lifecycle;
        let reset = |registry: &mut Registry, edit: &dyn Fn(&mut Binding)| {
            let mut binding = unknown_binding(&address, &child, &store, &exe);
            edit(&mut binding);
            registry.bindings.insert(key.clone(), binding);
        };
        let observe = |registry: &mut Registry| {
            registry.discover_claude_recipient(&address).unwrap();
        };

        descriptor(&store, "sess", pid, "idle", 0);
        reset(&mut registry, &|_| {});
        observe(&mut registry);
        assert_eq!(lifecycle(&registry), Lifecycle::Inactive, "fresh idle");
        assert_eq!(registry.bindings[&key].epoch, 5, "same epoch");
        let (attestation, _) = registry.attest_recipient(&address).unwrap();
        assert_eq!(attestation.lifecycle(), Lifecycle::Inactive);
        descriptor(&store, "sess", pid, "busy", 0);
        reset(&mut registry, &|_| {});
        observe(&mut registry);
        assert_eq!(lifecycle(&registry), Lifecycle::Active, "fresh busy");

        for (status, claimed, age, why) in [
            ("starting", pid, 0, "unknown status"),
            (
                "idle",
                std::process::id(),
                0,
                "descriptor claims another PID",
            ),
            ("idle", pid, 3_600, "descriptor older than the process"),
        ] {
            let _ = std::fs::remove_file(store.join("sessions").join(format!("{pid}.json")));
            descriptor(&store, "sess", claimed, status, age);
            reset(&mut registry, &|_| {});
            observe(&mut registry);
            assert_eq!(lifecycle(&registry), Lifecycle::Unknown, "{why}");
            let _ = std::fs::remove_file(store.join("sessions").join(format!("{claimed}.json")));
        }
        descriptor(&store, "other-session", pid, "idle", 0);
        reset(&mut registry, &|_| {});
        observe(&mut registry);
        assert_eq!(lifecycle(&registry), Lifecycle::Unknown, "another session");
        let _ = std::fs::remove_file(store.join("sessions").join(format!("{pid}.json")));

        descriptor(&store, "sess", pid, "idle", 0);
        reset(&mut registry, &|b| b.retired = true);
        observe(&mut registry);
        assert_eq!(lifecycle(&registry), Lifecycle::Unknown, "tombstone");
        reset(&mut registry, &|b| b.pending = true);
        observe(&mut registry);
        assert_eq!(lifecycle(&registry), Lifecycle::Unknown, "pending");
        reset(&mut registry, &|b| b.harness.1 += 7);
        observe(&mut registry);
        assert_eq!(lifecycle(&registry), Lifecycle::Unknown, "reused PID");
        reset(&mut registry, &|b| b.lifecycle = Lifecycle::AwaitingInput);
        observe(&mut registry);
        assert_eq!(
            lifecycle(&registry),
            Lifecycle::AwaitingInput,
            "input wait is never overwritten"
        );
        std::fs::remove_file(store.join("sessions").join(format!("{pid}.json"))).unwrap();
        descriptor(&elsewhere, "sess", pid, "idle", 0);
        reset(&mut registry, &|_| {});
        observe(&mut registry);
        assert_eq!(lifecycle(&registry), Lifecycle::Unknown, "other store");

        // The discontinuity tracker exists only on Linux; other platforms keep
        // the whole-second comparison of file times and have nothing to step.
        #[cfg(target_os = "linux")]
        {
            // Fail closed when a clock discontinuity cannot be excluded: a forward
            // step of the wall clock after the process started makes even a fresh
            // descriptor unprovable; so does a process that predates the history.
            descriptor(&store, "sess", pid, "idle", 0);
            reset(&mut registry, &|_| {});
            observe(&mut registry);
            assert_eq!(lifecycle(&registry), Lifecycle::Inactive, "before the step");
            os::clock::inject_step(60_000_000_000);
            descriptor(&store, "sess", pid, "idle", 0);
            reset(&mut registry, &|_| {});
            observe(&mut registry);
            assert_eq!(lifecycle(&registry), Lifecycle::Unknown, "forward step");
            os::clock::reset();
            descriptor(&store, "sess", pid, "idle", 0);
            reset(&mut registry, &|_| {});
            observe(&mut registry);
            assert_eq!(
                lifecycle(&registry),
                Lifecycle::Unknown,
                "the process started before this history began"
            );
            os::clock::reset();
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Facts of this very test process for the marker and executable checks.
    fn own_facts() -> ProcessFacts {
        os::process_facts(std::process::id()).unwrap()
    }

    /// A store is bindable only when it is an absolute, already canonical
    /// directory owned by this user that no group or other user can write: a
    /// private store (mode 0700) and an ordinary 0755 home store pass, while a
    /// group-writable or world-writable one, a symlink to a good store, a
    /// non-canonical spelling, a relative path, a file and a missing path are
    /// each refused with a static reason that names no path.
    #[test]
    fn a_store_must_be_canonical_owner_owned_and_closed_to_writers() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("pst");
        let uid = own_facts().uid.unwrap();
        let mode = |path: &Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let store = dir.join("store");
        std::fs::create_dir_all(&store).unwrap();
        for good in [0o700, 0o755, 0o750] {
            mode(&store, good);
            assert!(private_store(&store, uid).is_ok(), "{good:o}");
        }
        for bad in [0o775, 0o777, 0o757, 0o770 | 0o020] {
            mode(&store, bad);
            let reason = private_store(&store, uid).unwrap_err();
            assert!(!reason.contains(store.to_str().unwrap()), "{reason}");
        }
        mode(&store, 0o700);
        let link = dir.join("link");
        std::os::unix::fs::symlink(&store, &link).unwrap();
        assert!(private_store(&link, uid).is_err(), "symlink");
        assert!(
            private_store(&dir.join("store").join("..").join("store"), uid).is_err(),
            "non-canonical"
        );
        assert!(private_store(Path::new("relative/store"), uid).is_err());
        assert!(private_store(&dir.join("missing"), uid).is_err());
        let file = dir.join("file");
        std::fs::write(&file, b"x").unwrap();
        assert!(private_store(&file, uid).is_err(), "not a directory");
        assert!(
            private_store(&store, uid.wrapping_add(1)).is_err(),
            "foreign owner"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Metadata of `path` as `(device, inode)`.
    #[cfg(target_os = "linux")]
    fn file_identity(path: &Path) -> (u64, u64) {
        let meta = std::fs::metadata(path).unwrap();
        (meta.dev(), meta.ino())
    }

    /// A process executable must be the build the process loaded, a regular file
    /// of this user or root that no group or other user can write, on a filesystem
    /// where the kernel denies writes to a running executable: the live copy is
    /// accepted; a post-start change of only its metadata times (touch, a mode
    /// change that keeps it non-writable) is accepted; group- or other-writable
    /// modes, a replaced inode, a directory, a foreign owner, an unreadable start
    /// tick or another incarnation, and an unsupported filesystem are refused.
    /// A stepped wall clock changes no result.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_process_executable_must_be_the_trusted_loaded_build() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("exc");
        let store = dir.join("store");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&store)
            .unwrap();
        let exe = dir.join("exe");
        let child = live_child(&exe, "CLAUDE_CONFIG_DIR", &store);
        let facts = os::process_facts(child.id()).unwrap();
        let uid = facts.uid.unwrap();
        let mode = |bits: u32| {
            std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(bits)).unwrap();
        };
        let steps = [0, 3_600_000_000_000, -7_200_000_000_000, 0];
        let judged = |facts: &ProcessFacts| {
            steps
                .iter()
                .map(|step| {
                    os::clock::inject_step(*step);
                    executable_current(&exe, facts, uid)
                })
                .collect::<Vec<_>>()
        };
        let stable = |facts: &ProcessFacts, accepted: bool| {
            let results = judged(facts);
            assert!(
                results.iter().all(|result| result.is_ok() == accepted),
                "clock steps must not change the result: {results:?}"
            );
        };
        stable(&facts, true);

        // A metadata-only change after the process started: touch and a mode
        // change that stays non-writable keep the loaded inode, owner and fs.
        let inode = file_identity(&exe);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&exe)
            .expect_err("the kernel denies writing a running executable");
        std::fs::File::open(&exe)
            .unwrap()
            .set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(5))
            .unwrap();
        mode(0o750);
        assert_eq!(file_identity(&exe), inode);
        stable(&facts, true);

        // Group- and other-writable files are refused, and accepted again once
        // closed.
        for bits in [0o770, 0o702, 0o722, 0o777] {
            mode(bits);
            stable(&facts, false);
        }
        mode(0o700);
        stable(&facts, true);
        assert!(executable_current(&dir, &facts, uid).is_err(), "directory");
        if uid != 0 {
            assert!(executable_current(&exe, &facts, uid.wrapping_add(1)).is_err());
        }

        // Another incarnation or an unreadable start tick never proves the build.
        let mut reused = facts.clone();
        reused.start_ticks = reused.start_ticks.map(|ticks| ticks + 1);
        stable(&reused, false);
        reused.start_ticks = None;
        stable(&reused, false);

        // A filesystem without the kernel's text-busy denial is refused; the
        // allowlisted types are accepted.
        for (fstype, accepted) in [
            ("ext4", true),
            ("xfs", true),
            ("btrfs", true),
            ("tmpfs", true),
            ("overlay", false),
            ("nfs4", false),
            ("fuse.sshfs", false),
            ("vfat", false),
            ("", false),
        ] {
            os::loaded::injected::set(Some(fstype));
            stable(&facts, accepted);
        }
        os::loaded::injected::set(None);
        stable(&facts, true);

        // A replaced inode (installer-style rename over the path) is a different
        // file than the one the process runs, whatever its bytes, owner or mode.
        let staged = dir.join("staged");
        std::fs::copy(&exe, &staged).unwrap();
        mode(0o700);
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::rename(&staged, &exe).unwrap();
        assert_ne!(file_identity(&exe), inode);
        stable(&facts, false);
        std::fs::remove_dir_all(&dir).unwrap();
        os::clock::reset();
    }

    /// A digest-pinned managed peer must also have started without loader
    /// variables, be untraced and not be pinned under an interpreter name; the
    /// same build started cleanly is accepted. Children run a private copy of a
    /// system executable with an explicit environment, so the test runner's own
    /// `LD_LIBRARY_PATH` never reaches them.
    #[cfg(target_os = "linux")]
    #[test]
    fn managed_digest_proof_refuses_loader_tracer_and_interpreter() {
        use std::os::unix::fs::PermissionsExt;
        /// Reaps a synthetic peer even if an assertion fails.
        struct Peer(std::process::Child);
        impl Drop for Peer {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let dir = scratch("mpp");
        let copy = |name: &str| {
            let path = dir.join(name);
            std::fs::copy("/usr/bin/sleep", &path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            path
        };
        let spawn = |program: &Path, args: &[&str], env: &[(&str, &str)]| {
            Peer(
                std::process::Command::new(program)
                    .args(args)
                    .env_clear()
                    .envs(env.iter().copied())
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .unwrap(),
            )
        };
        // Facts of the first descendant of `pid` (itself included) running `exe`.
        let facts_of = |pid: u32, exe: &Path| {
            let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                let children = format!("/proc/{pid}/task/{pid}/children");
                let candidates = std::iter::once(pid).chain(
                    std::fs::read_to_string(children)
                        .unwrap_or_default()
                        .split_ascii_whitespace()
                        .filter_map(|value| value.parse().ok())
                        .collect::<Vec<u32>>(),
                );
                for candidate in candidates {
                    if let Some(facts) = os::process_facts(candidate)
                        .filter(|facts| facts.exe.as_deref() == Some(exe))
                    {
                        return facts;
                    }
                }
                assert!(std::time::Instant::now() < until, "peer did not start");
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        };
        let exe = copy("peer");
        let digest = file_sha256(&exe).unwrap();
        let interpreter = copy("python3");
        let registry = registry_with(&[(&exe, &digest), (&interpreter, &digest)]);

        let clean = spawn(&exe, &["20"], &[("PATH", "/usr/bin:/bin")]);
        let facts = facts_of(clean.0.id(), &exe);
        registry
            .verify_managed_loaded(&exe, &facts, &digest)
            .expect("clean pinned peer");
        assert!(
            registry
                .verify_managed_loaded(&exe, &facts, &"0".repeat(64))
                .is_err(),
            "wrong digest"
        );
        for variable in [
            ("LD_PRELOAD", "/nonexistent/synthetic-preload.so"),
            ("LD_LIBRARY_PATH", "/nonexistent"),
            ("LD_AUDIT", "/nonexistent/synthetic-audit.so"),
        ] {
            let loaded = spawn(&exe, &["20"], &[variable]);
            let facts = facts_of(loaded.0.id(), &exe);
            assert!(
                registry
                    .verify_managed_loaded(&exe, &facts, &digest)
                    .is_err(),
                "{}",
                variable.0
            );
            assert!(
                registry.verify_loaded(&exe, &facts, &digest).is_ok(),
                "ordinary routes are unchanged"
            );
        }
        let named = spawn(&interpreter, &["20"], &[]);
        let facts = facts_of(named.0.id(), &interpreter);
        assert!(
            registry
                .verify_managed_loaded(&interpreter, &facts, &digest)
                .is_err(),
            "interpreter name"
        );
        let strace = Path::new("/usr/bin/strace");
        if strace.is_file() {
            let program = exe.to_str().unwrap();
            let tracer = spawn(
                strace,
                &["-qq", "-o", "/dev/null", "--", program, "20"],
                &[],
            );
            let facts = facts_of(tracer.0.id(), &exe);
            let status = std::fs::read_to_string(format!("/proc/{}/status", facts.pid)).unwrap();
            assert!(!status.contains("TracerPid:\t0\n"), "fixture is traced");
            assert!(
                registry
                    .verify_managed_loaded(&exe, &facts, &digest)
                    .is_err(),
                "traced"
            );
        } else {
            eprintln!("traced-peer case not run: /usr/bin/strace is absent");
        }
        drop(clean);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The digest gate proves the loaded build the same way: the live process and
    /// the configured file must be one inode on a supported filesystem and the
    /// digest of that identity must match. A post-start metadata-only change needs
    /// a re-hash (new ctime) and then attests; a replaced inode never attests; an
    /// unsupported filesystem and a wrong configured digest are refused; clock
    /// steps change nothing.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_digest_gate_requires_the_loaded_inode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("ldd");
        let store = dir.join("store");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&store)
            .unwrap();
        let exe = dir.join("exe");
        let child = live_child(&exe, "CLAUDE_CONFIG_DIR", &store);
        let facts = os::process_facts(child.id()).unwrap();
        let digest = file_sha256(&exe).unwrap();
        let mut registry = registry_with(&[(&exe, &digest)]);
        for step in [0, 86_400_000_000_000, -86_400_000_000_000, 0] {
            os::clock::inject_step(step);
            registry
                .verify_loaded(&exe, &facts, &digest)
                .expect("loaded, warmed and matching");
        }
        let wrong = "0".repeat(64);
        assert!(registry.verify_loaded(&exe, &facts, &wrong).is_err());
        os::loaded::injected::set(Some("overlay"));
        assert!(registry.verify_loaded(&exe, &facts, &digest).is_err());
        os::loaded::injected::set(None);
        let mut reused = facts.clone();
        reused.start_ticks = None;
        assert!(registry.verify_loaded(&exe, &reused, &digest).is_err());

        // Touch and chmod after the process started: the identity moved, so the
        // old digest no longer vouches until the file is hashed again, and then
        // the same loaded inode attests.
        std::fs::File::open(&exe)
            .unwrap()
            .set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(9))
            .unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(
            registry.verify_loaded(&exe, &facts, &digest).is_err(),
            "unqualified until re-hashed"
        );
        registry.warm_digests();
        registry
            .verify_loaded(&exe, &facts, &digest)
            .expect("metadata-only change of the loaded inode");

        // A replacement inode with identical bytes is not what the process runs.
        let staged = dir.join("staged");
        std::fs::copy(&exe, &staged).unwrap();
        std::fs::rename(&staged, &exe).unwrap();
        registry.warm_digests();
        registry
            .verify_digest(&exe, &digest)
            .expect("the file itself is the approved build");
        assert!(
            registry.verify_loaded(&exe, &facts, &digest).is_err(),
            "the process still runs the replaced inode"
        );
        std::fs::remove_dir_all(&dir).unwrap();
        os::clock::reset();
    }

    /// A parent-directory swap at the boundary between the loaded-file check and
    /// the digest lookup cannot pair the loaded build A with the cached digest of
    /// the approved build B: the digest is looked up by the loaded descriptor's
    /// identity, not by resolving the configured path again. Before the swap
    /// the path names A (the running file); during the proof it is swapped to
    /// name B, whose digest is the pin and is cached for that path.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_path_swap_at_the_proof_boundary_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("swp");
        let store = dir.join("store");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&store)
            .unwrap();
        let (loaded_dir, approved_dir, current) =
            (dir.join("a"), dir.join("b"), dir.join("current"));
        for side in [&loaded_dir, &approved_dir] {
            std::fs::DirBuilder::new().mode(0o700).create(side).unwrap();
        }
        let child = live_child(&loaded_dir.join("exe"), "CLAUDE_CONFIG_DIR", &store);
        let facts = os::process_facts(child.id()).unwrap();
        // B: another build (A's bytes plus one) that is the configured pin.
        let mut bytes = std::fs::read(loaded_dir.join("exe")).unwrap();
        bytes.push(0);
        std::fs::write(approved_dir.join("exe"), bytes).unwrap();
        std::fs::set_permissions(
            approved_dir.join("exe"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let approved = file_sha256(&approved_dir.join("exe")).unwrap();
        let exe = current.join("exe");
        // Cache B's digest under the configured path (directory renames keep the
        // files' own identities), then let the path name the running A.
        std::fs::rename(&approved_dir, &current).unwrap();
        let registry = registry_with(&[(&exe, &approved)]);
        registry
            .verify_digest(&exe, &approved)
            .expect("B is cached");
        std::fs::rename(&current, &approved_dir).unwrap();
        std::fs::rename(&loaded_dir, &current).unwrap();
        assert!(
            registry.verify_loaded(&exe, &facts, &approved).is_err(),
            "A"
        );

        let swap = {
            let (current, loaded_dir, approved_dir) =
                (current.clone(), loaded_dir.clone(), approved_dir.clone());
            move || {
                std::fs::rename(&current, &loaded_dir).unwrap();
                std::fs::rename(&approved_dir, &current).unwrap();
            }
        };
        os::loaded::injected::at_boundary(swap);
        let refused = registry.verify_loaded(&exe, &facts, &approved).unwrap_err();
        assert!(
            format!("{refused:?}").contains("no hashed digest"),
            "{refused:?}"
        );
        // The swap really happened: a second resolution of the path now finds
        // B and its cached digest, which is what the proof must not consult.
        registry
            .verify_digest(&exe, &approved)
            .expect("the path names B after the swap");
        assert!(
            registry.verify_loaded(&exe, &facts, &approved).is_err(),
            "B is not the loaded file"
        );
        drop(child);
        std::fs::remove_dir_all(&dir).unwrap();
        os::clock::reset();
    }

    /// Message delivery rechecks the executable after admission: changing the
    /// running harness file's permissions after the snapshot was created makes
    /// the candidate unusable before any native send.
    #[test]
    fn message_candidate_refuses_an_executable_changed_after_admission() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("mex");
        let store = dir.join("store");
        std::fs::create_dir_all(&store).unwrap();
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o700)).unwrap();
        let executable = dir.join("claude-harness");
        let mut child = live_child(&executable, "CLAUDE_CONFIG_DIR", &store);
        let facts = os::process_facts(child.id()).unwrap();
        let address = NativeAddress::new("h", Harness::CLAUDE_CODE, "ns", "session").unwrap();
        let candidate = MessageCandidate {
            binding: Binding {
                managed_incarnation: None,
                address,
                harness: (facts.pid, facts.start_time),
                epoch: 1,
                capabilities: Capabilities {
                    inject: true,
                    message: true,
                },
                qualified: Capabilities {
                    inject: true,
                    message: true,
                },
                version: POLICY_LABEL.into(),
                lifecycle: Lifecycle::Inactive,
                transcript: None,
                store: store.clone(),
                executable: executable.clone(),
                birth: None,
                discovered: None,
                retired: false,
                desktop_idle_message: false,
                desktop_idle_transcript: None,
                wake: None,
                pending: false,
                role: None,
                supervised: None,
            },
            policy: HarnessPolicy {
                harness: Harness::CLAUDE_CODE,
                namespace: "ns".into(),
                inject: true,
                message: true,
                executable_markers: Vec::new(),
                store_env: None,
                store_home: None,
                child_address: None,
                caller_proof: Vec::new(),
            },
            owner_uid: facts.uid.unwrap(),
        };
        candidate.live_check().expect("unchanged executable");
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(
            candidate.live_check().is_err(),
            "changed executable must refuse"
        );
        let _ = child.kill();
        let _ = child.wait();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A process is positively a harness only by its resolved executable path:
    /// the product name by default or a configured marker. An inherited store
    /// variable never marks it (every descendant of a harness carries it), so an
    /// unrelated process, even one whose environment names the product store, is
    /// never a Codex or Claude harness.
    #[test]
    fn an_unmarked_ancestor_is_never_a_harness() {
        let policy = |harness, markers: &[&str]| HarnessPolicy {
            harness,
            namespace: "ns".into(),
            inject: true,
            message: true,
            executable_markers: markers.iter().map(|m| (*m).to_string()).collect(),
            store_env: None,
            store_home: None,
            child_address: None,
            caller_proof: Vec::new(),
        };
        let codex = policy(Harness::CODEX, &[]);
        let claude = policy(Harness::CLAUDE_CODE, &[]);
        // An unrelated executable that inherited the product store variable.
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .env("CLAUDE_CONFIG_DIR", "/tmp/anything")
            .env("CODEX_HOME", "/tmp/anything")
            .spawn()
            .unwrap();
        let facts = os::process_facts(child.id()).unwrap();
        assert!(!product_marked(&facts, &codex));
        assert!(!product_marked(&facts, &claude));
        let _ = child.kill();
        let _ = child.wait();
        let mut named = facts.clone();
        named.exe = Some(PathBuf::from("/opt/Claude/bin/Claude Code"));
        assert!(product_marked(&named, &claude));
        assert!(!product_marked(&named, &codex));
        named.exe = Some(PathBuf::from("/Applications/ChatGPT.app/codex-cli/codex"));
        assert!(product_marked(&named, &codex));
        // A configured marker replaces the product name; an empty marker matches nothing.
        let custom = policy(Harness::CODEX, &["wrapper-x", ""]);
        named.exe = Some(PathBuf::from("/opt/Wrapper-X/run"));
        assert!(product_marked(&named, &custom));
        named.exe = Some(PathBuf::from("/opt/codex/run"));
        assert!(!product_marked(&named, &custom));
        named.exe = None;
        assert!(!product_marked(&named, &codex));
    }

    /// A matching legacy hook fills a missing birth without changing epochs.
    #[cfg(target_os = "linux")]
    #[test]
    fn verified_legacy_hook_backfills_birth() {
        let mut registry = claude_registry();
        let me = own_facts();
        let matched = HarnessMatch {
            incarnation: (me.pid, me.start_time),
            kernel_incarnation: None,
            managed_ancestry: false,
            store: std::env::temp_dir(),
            executable: me.exe.unwrap(),
            policy: registry.policies[0].clone(),
            peer: (me.pid, me.start_time),
            peer_ticks: me.start_ticks,
            harness_ticks: me.start_ticks,
        };
        registry.config.managed_tools.push(ManagedTools {
            producer: "p".into(),
            server: "s".into(),
            commands: vec!["c".into()],
            frontend: RelayExecutable {
                path: matched.executable.clone(),
                sha256: "0".repeat(64),
            },
        });
        let payload: HookPayload = serde_json::from_value(
            serde_json::json!({"hook_event_name":"Stop","session_id":"session"}),
        )
        .unwrap();
        let admit = |registry: &mut Registry, matched: &HarnessMatch| {
            registry
                .admit_proven_hook(
                    Harness::CLAUDE_CODE,
                    &payload,
                    1000,
                    HookEvidence {
                        matched: Ok(matched.clone()),
                        launch_observation: None,
                    },
                )
                .unwrap()
        };
        let key = admit(&mut registry, &matched).address.to_canonical_string();
        let row = registry.bindings.get_mut(&key).unwrap();
        let original = row.birth.take().unwrap();
        let epoch = row.epoch;
        assert!(admit(&mut registry, &matched).renewed.is_none());
        let row = registry.bindings.get_mut(&key).unwrap();
        assert_eq!(row.birth.as_ref(), Some(&original));
        assert_eq!(row.epoch, epoch);
    }

    /// A hook proof read outside the registry lock commits only while its peer
    /// and harness are still the proven incarnations: a changed harness
    /// identity (full kernel identity or start tick) or a peer that exited (its
    /// client gave up) is refused at the commit as not evidence, before any
    /// route or call record exists.
    #[cfg(target_os = "linux")]
    #[test]
    fn lock_free_hook_proof_is_revalidated_at_commit() {
        let mut registry = claude_registry();
        let me = own_facts();
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let peer = os::process_facts(child.id()).unwrap();
        let identity = os::attempt::kernel_incarnation(me.pid, me.uid.unwrap()).unwrap();
        let matched = HarnessMatch {
            incarnation: (me.pid, me.start_time),
            kernel_incarnation: None,
            managed_ancestry: false,
            store: std::env::temp_dir(),
            executable: me.exe.clone().unwrap(),
            policy: registry.policies[0].clone(),
            peer: (peer.pid, peer.start_time),
            peer_ticks: peer.start_ticks,
            harness_ticks: me.start_ticks,
        };
        let managed = HarnessMatch {
            kernel_incarnation: Some(identity.clone()),
            ..matched.clone()
        };
        assert!(matched.still_current() && managed.still_current());
        let reborn_harness = HarnessMatch {
            harness_ticks: me.start_ticks.map(|ticks| ticks + 1),
            ..matched.clone()
        };
        let reborn_identity = HarnessMatch {
            kernel_incarnation: Some(os::attempt::KernelIncarnation {
                start_ticks: identity.start_ticks + 1,
                ..identity
            }),
            ..matched.clone()
        };
        assert!(!reborn_harness.still_current());
        assert!(!reborn_identity.still_current());
        let _ = child.kill();
        let _ = child.wait();
        assert!(!matched.still_current(), "the peer is gone");
        let payload = HookPayload {
            hook_event_name: "SessionStart".into(),
            session_id: "s".into(),
            agent_id: None,
            tool_use_id: None,
            tool_name: None,
            notification_type: None,
            transcript_path: None,
            source: None,
        };
        for stale in [matched, reborn_identity] {
            let error = registry
                .admit_proven_hook(
                    Harness::CLAUDE_CODE,
                    &payload,
                    1_000,
                    HookEvidence {
                        matched: Ok(stale),
                        launch_observation: None,
                    },
                )
                .unwrap_err();
            assert_eq!(error.class(), "not_evidence", "{error}");
            assert!(
                error.detail().contains("changed during admission"),
                "{error}"
            );
        }
        assert!(registry.bindings.is_empty() && registry.calls.is_empty());
    }

    /// A channel peer of another user, a harness the policy does not serve, and a
    /// hook of an unmarked ancestor are all refused as not evidence before any
    /// state changes; no store path or executable is consulted.
    #[test]
    fn foreign_user_unserved_harness_and_unmarked_ancestor_are_refused() {
        let mut registry = registry_with(&[]);
        let uid = own_facts().uid.unwrap();
        registry.owner_uid = uid;
        let payload = HookPayload {
            hook_event_name: "SessionStart".into(),
            session_id: "s".into(),
            agent_id: None,
            tool_use_id: None,
            tool_name: None,
            notification_type: None,
            transcript_path: None,
            source: None,
        };
        let me = |uid| PeerIdentity {
            pid: std::process::id(),
            uid,
        };
        for (peer, harness, why, reason) in [
            (
                me(uid.wrapping_add(1)),
                Harness::CLAUDE_CODE,
                "foreign user",
                "another user",
            ),
            (
                me(uid),
                Harness::CODEX,
                "harness not served by the policy",
                "not enabled",
            ),
            (
                me(uid),
                Harness::CLAUDE_CODE,
                "no marked harness ancestor",
                "no harness ancestor",
            ),
        ] {
            let error = registry
                .admit_hook(peer, harness, &payload, 1_000)
                .unwrap_err();
            assert_eq!(error.class(), "not_evidence", "{why}: {error}");
            // The exact refusal, so a skipped earlier fence cannot hide behind a later one.
            assert!(
                error.detail().contains(reason)
                    || (reason == "no harness ancestor" && error.detail().contains("marked")),
                "{why}: {error}"
            );
        }
        assert!(registry.bindings.is_empty(), "nothing was bound");
    }

    /// Legacy `profiles` are migration input only: one policy per harness (their
    /// single namespace, union of the capability flags) with an explicit note per
    /// profile and no path, digest or signature authorizing anything; both
    /// `harnesses` and `profiles`, two namespaces for one harness, two policies
    /// for one harness and a bad namespace fail loudly, and a configuration with
    /// neither serves no harness.
    #[test]
    fn legacy_profiles_migrate_explicitly_and_ambiguity_fails_loudly() {
        let entry = |inject, message| QualifiedExecutable {
            path: "/nowhere/harness".into(),
            sha256: "0".repeat(64),
            version: "legacy".into(),
            inject,
            message,
            signature: Some(VendorSignature {
                identifier: "vendor-tool".into(),
                team_id: "ABCDE12345".into(),
            }),
        };
        let profile = |namespace: &str, harness, store: &str, inject, message| Profile {
            namespace: namespace.into(),
            harness,
            store: store.into(),
            executables: vec![entry(inject, message)],
        };
        let base = || RegistryConfig {
            host_id: "h".into(),
            harnesses: Vec::new(),
            profiles: Vec::new(),
            intermediates: Vec::new(),
            max_call_age_ms: 1,
            relays: Vec::new(),
            audiences: Vec::new(),
            run_readers: Vec::new(),
            managed_tools: Vec::new(),
            owner_v2_routes: Vec::new(),
            native_discovery: false,
            legacy_owner_relays: 0,
        };
        let none = base().harness_policies().unwrap();
        assert!(none.0.is_empty() && none.1.is_empty());

        let mut legacy = base();
        legacy.profiles = vec![
            profile("claude-main", Harness::CLAUDE_CODE, "/s/one", true, false),
            profile("claude-main", Harness::CLAUDE_CODE, "/s/two", false, true),
            profile("codex-main", Harness::CODEX, "/s/x", false, true),
        ];
        let (policies, notes) = legacy.harness_policies().unwrap();
        assert_eq!(policies.len(), 2);
        assert_eq!(
            policies[0],
            HarnessPolicy {
                harness: Harness::CLAUDE_CODE,
                namespace: "claude-main".into(),
                inject: true,
                message: true,
                executable_markers: Vec::new(),
                store_env: None,
                store_home: None,
                child_address: None,
                caller_proof: Vec::new(),
            }
        );
        assert!(!policies[1].inject && policies[1].message);
        assert_eq!(notes.len(), 3, "one explicit note per legacy profile");
        assert!(notes.iter().all(|n| n.contains("no longer authorize")));
        let registry = Registry::new(legacy.clone(), 0).unwrap();
        assert_eq!(registry.migration_notes().len(), 3);
        assert!(registry.policy(Harness::CODEX).is_some());

        let mut ambiguous = legacy.clone();
        ambiguous.profiles.push(profile(
            "claude-other",
            Harness::CLAUDE_CODE,
            "/s/three",
            true,
            true,
        ));
        assert!(
            ambiguous
                .harness_policies()
                .unwrap_err()
                .contains("more than one namespace")
        );
        assert!(Registry::new(ambiguous, 0).is_err());

        let policy = HarnessPolicy {
            harness: Harness::CODEX,
            namespace: "codex-main".into(),
            inject: false,
            message: true,
            executable_markers: Vec::new(),
            store_env: None,
            store_home: None,
            child_address: None,
            caller_proof: Vec::new(),
        };
        let mut both = legacy.clone();
        both.harnesses = vec![policy.clone()];
        assert!(both.harness_policies().unwrap_err().contains("not both"));
        let mut twice = base();
        twice.harnesses = vec![policy.clone(), policy.clone()];
        assert!(
            twice
                .harness_policies()
                .unwrap_err()
                .contains("two policies")
        );
        let mut bad = base();
        bad.harnesses = vec![HarnessPolicy {
            namespace: String::new(),
            ..policy.clone()
        }];
        assert!(bad.harness_policies().is_err());

        // Profile fields: a built-in harness has a fixed store rule and child
        // addressing; a profile-only harness needs a safe store rule.
        let zcode = HarnessPolicy {
            harness: Harness::from_static("zcode"),
            namespace: "zcode-main".into(),
            store_home: Some(".zcode".into()),
            ..policy.clone()
        };
        let accepted = |policy: HarnessPolicy| {
            let mut config = base();
            config.harnesses = vec![policy];
            config.harness_policies().map(|_| ())
        };
        assert!(accepted(zcode.clone()).is_ok());
        assert!(
            accepted(HarnessPolicy {
                store_env: Some("ZCODE_HOME".into()),
                store_home: None,
                child_address: Some(ChildAddress::Own),
                caller_proof: Vec::new(),
                ..zcode.clone()
            })
            .is_ok()
        );
        for (refused, why) in [
            (
                HarnessPolicy {
                    store_home: Some(".claude".into()),
                    ..policy.clone()
                },
                "fixed for a built-in",
            ),
            (
                HarnessPolicy {
                    child_address: Some(ChildAddress::Shared),
                    caller_proof: Vec::new(),
                    ..policy.clone()
                },
                "fixed for a built-in",
            ),
            (
                HarnessPolicy {
                    store_home: None,
                    ..zcode.clone()
                },
                "needs store_env or store_home",
            ),
            (
                HarnessPolicy {
                    store_home: Some("../elsewhere".into()),
                    ..zcode.clone()
                },
                "relative path",
            ),
            (
                HarnessPolicy {
                    store_home: Some("/abs/store".into()),
                    ..zcode.clone()
                },
                "relative path",
            ),
            (
                HarnessPolicy {
                    store_env: Some("zcode-home".into()),
                    ..zcode.clone()
                },
                "environment variable name",
            ),
        ] {
            let error = accepted(refused).unwrap_err();
            assert!(error.contains(why), "{error}");
        }
    }

    /// Child addressing and address ownership follow the profile: fixed for the
    /// built-in harnesses, configured (default shared) for any other.
    #[test]
    fn child_addressing_follows_the_profile() {
        let policy = |harness: Harness, child_address| HarnessPolicy {
            harness,
            namespace: "ns".into(),
            inject: true,
            message: true,
            executable_markers: Vec::new(),
            store_env: None,
            store_home: (!harness.is_built_in()).then(|| ".store".into()),
            child_address,
            caller_proof: Vec::new(),
        };
        let zcode = Harness::from_static("zcode");
        for (policy, child, owns) in [
            (
                policy(Harness::CLAUDE_CODE, None),
                ChildAddress::Shared,
                false,
            ),
            (policy(Harness::CODEX, None), ChildAddress::Own, true),
            (policy(Harness::OPENCODE, None), ChildAddress::Own, false),
            (policy(zcode, None), ChildAddress::Shared, false),
            (
                policy(zcode, Some(ChildAddress::Own)),
                ChildAddress::Own,
                true,
            ),
        ] {
            assert_eq!(policy.child_address(), child, "{:?}", policy.harness);
            let payload: HookPayload = serde_json::from_value(serde_json::json!({
                "session_id": "root", "agent_id":"child", "hook_event_name":"SubagentStop"
            }))
            .unwrap();
            for role in [ActorRole::Child, ActorRole::Root] {
                let idle = role == ActorRole::Child && policy.harness == Harness::CODEX;
                let kind = HookKind::SubagentStop;
                assert_eq!(is_positive_idle_event(kind, role, &policy, &payload), idle);
                assert_eq!(
                    next_lifecycle(Lifecycle::Active, kind, role, &policy, &payload),
                    if idle {
                        Lifecycle::Inactive
                    } else {
                        Lifecycle::Active
                    }
                );
            }
            assert_eq!(
                owns_address(ActorRole::Child, &policy),
                owns,
                "{:?}",
                policy.harness
            );
            assert!(owns_address(ActorRole::Root, &policy));
        }
        assert_eq!(policy(zcode, None).default_marker(), "zcode");
        assert_eq!(
            policy(Harness::CLAUDE_CODE, None).default_marker(),
            "claude"
        );
    }

    /// A configuration written for the removed store and build trust still parses
    /// from TOML, vendor signature included, and only migrates: the policy keeps
    /// its namespace and capability flags and nothing else survives.
    #[test]
    fn a_legacy_toml_profile_with_signature_parses_and_migrates() {
        let legacy = r#"
host_id = "h"
[[profiles]]
namespace = "codex-main"
harness = "Codex"
store = "/ABS/home/.codex"
[[profiles.executables]]
path = "/Applications/Codex.app/codex"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
version = "1"
inject = false
message = true
signature = { identifier = "codex", team_id = "ABCDE12345" }
"#;
        let config: RegistryConfig = toml::from_str(legacy).unwrap();
        assert!(config.harnesses.is_empty());
        let (policies, notes) = config.harness_policies().unwrap();
        assert_eq!(
            policies,
            vec![HarnessPolicy {
                harness: Harness::CODEX,
                namespace: "codex-main".into(),
                inject: false,
                message: true,
                executable_markers: Vec::new(),
                store_env: None,
                store_home: None,
                child_address: None,
                caller_proof: Vec::new(),
            }]
        );
        assert!(notes[0].contains("vendor signatures no longer authorize"));
        let current: RegistryConfig = toml::from_str(
            "host_id = \"h\"\n[[harnesses]]\nharness = \"Codex\"\nnamespace = \"codex-main\"\ninject = false\nmessage = true\nexecutable_markers = [\"codex\"]\n",
        )
        .unwrap();
        assert_eq!(
            current.harness_policies().unwrap().0[0].executable_markers,
            ["codex"]
        );
        assert!(
            toml::from_str::<RegistryConfig>(
                "host_id = \"h\"\n[[harnesses]]\nharness = \"Codex\"\nnamespace = \"c\"\ninject = false\nmessage = true\nstore = \"/x\"\n"
            )
            .is_err(),
            "a harness policy accepts no store or executable path"
        );
    }

    /// A configuration written for the removed owner-build allowlist still
    /// parses: its `owner_relays` input is an ignored unknown key that
    /// authorizes nothing and changes no policy, and an invalid entry in it is
    /// not even validated.
    #[test]
    fn legacy_owner_relays_input_is_ignored() {
        let with_legacy: RegistryConfig = toml::from_str(
            "host_id = \"h\"\n[[harnesses]]\nharness = \"Codex\"\nnamespace = \"codex-main\"\ninject = false\nmessage = true\n[[owner_relays]]\npath = \"relative/not-even-absolute\"\nsha256 = \"nothex\"\n",
        )
        .unwrap();
        let without: RegistryConfig = toml::from_str(
            "host_id = \"h\"\n[[harnesses]]\nharness = \"Codex\"\nnamespace = \"codex-main\"\ninject = false\nmessage = true\n",
        )
        .unwrap();
        assert_eq!(with_legacy.legacy_owner_relays, 1);
        assert_eq!(without.legacy_owner_relays, 0);
        assert_eq!(
            with_legacy.harness_policies().unwrap().0,
            without.harness_policies().unwrap().0,
            "the legacy input changes no policy"
        );
        assert!(
            without.harness_policies().unwrap().1.is_empty(),
            "a current configuration reports nothing"
        );
        let registry = Registry::new(with_legacy.clone(), 0).unwrap();
        assert_eq!(registry.unqualified_executables(), 0);
        assert!(
            registry.configured_paths().is_empty(),
            "no owner path joins the digest cache"
        );
        assert!(registry.policy(Harness::CODEX).is_some());
        // The one explicit migration note, with its log/check code.
        assert_eq!(registry.migration_notes().len(), 1);
        assert!(
            registry.migration_notes()[0].starts_with(
                "legacy_owner_relays_ignored: 1 [[adapters.owner_relays]] entry ignored"
            ),
            "{:?}",
            registry.migration_notes()
        );
        // Never serialized back: the retired key does not reappear.
        assert!(
            !serde_json::to_string(&with_legacy)
                .unwrap()
                .contains("owner_relays")
        );
    }

    /// The registry advertises no native host/build fact: there is no configured
    /// build to disclose, and nothing fake is listed.
    #[test]
    fn no_native_build_contract_is_advertised() {
        let mut registry = registry_with(&[]);
        assert!(registry.native_contracts().is_empty());
    }
}
