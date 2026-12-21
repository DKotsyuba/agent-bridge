//! Agent Bridge native adapters: protected caller registry, quiet root
//! hooks and Codex/Claude message carriers.
//!
//! This crate owns the `bridge-native-host` and `bridge-root-caller`
//! boundaries. It consumes core's one authoritative custody and attempt
//! state — [`bridge_core::dispatch::DispatchCarrier`], `observe_binding`,
//! `drain_inject` and `record_outcome`. A separate private journal retains
//! managed invocation observations, consumption receipts and abort fences;
//! Run owns admission and native delivery ownership.
//!
//! Module layout:
//! - [`os`]: kernel-observed peer credentials and process facts.
//! - [`registry`]: harness incarnations, fenced endpoint epochs, owner
//!   lifecycle from the session's own hooks, single-use call records, and
//!   the root-caller ABI ([`registry::CallerAttestor`],
//!   [`registry::PresentedMeta`], [`registry::VerifiedCaller`]).
//! - [`server`]: the daemon-side private channel (hook events, manifest-
//!   first inject drain, caller attestation).
//! - [`client`]: the hook command's client and the cross-process
//!   [`client::RegistryAttestor`].
//! - [`codex`]: source-labelled application delivery or confined CLI queue.
//! - [`desktop`]: bounded native application message-tool framing.
//! - [`claude`]: the Claude `later` message carrier with a callback socket
//!   unique to each attempt.
//! - [`owner`]: the generic native-owner wake route for supervisor-owned live
//!   Codex and Claude Code processes.
//! - [`ingress`]: the opt-in, off-by-default producer ingress that serves
//!   one other local account an exact publish, own-event status and narrowed
//!   capabilities after a kernel peer UID and publisher check.
//!
//! Binaries: `bridge-hook` (installed as the harness hook command) and
//! `bridge-native-daemon` (core service + carriers + channel).
//!
//! Boundary: capabilities are what the configured harness-level policy supports
//! for a verified harness process, not liveness. Same-user code running inside a harness's own tool
//! sandbox shares its process ancestry and is outside the claimed
//! isolation (see [`registry`]). Library tests use owned fixture processes
//! and do not establish delivery to, or context in, a real model; native
//! qualification is the Root's separate, recorded run of owned frontends and
//! covers only the builds it names.

pub mod claude;
pub mod client;
pub mod codex;
/// Linux MESSAGE transport over the attested live Codex App Server.
#[cfg(target_os = "linux")]
pub(crate) mod codex_live;
pub mod desktop;
pub mod ingress;
/// Shared native daemon configuration.
pub mod native_config;
pub mod native_mcp;
pub mod os;
pub mod owner;
pub mod owner_only;
pub mod registry;
pub mod server;
mod timing;

/// Private coordinator protocol for the Linux system service.
#[cfg(target_os = "linux")]
pub(crate) mod system_ipc;

/// Linux system service and its per-user workers.
#[cfg(target_os = "linux")]
pub mod system;

/// Private full-duplex coordinator transport.
#[cfg(target_os = "linux")]
pub(crate) mod system_link;

/// Per-user worker for the Linux system service.
#[cfg(target_os = "linux")]
pub(crate) mod system_worker;

pub use client::{ChannelClient, HookRun, RegistryAttestor};
pub use registry::{
    ActorRole, CallerAttestor, CallerChannel, CorrelationError, HarnessPolicy, PresentedMeta,
    Registry, RegistryConfig, Unattested, VendorSignature, VerifiedCaller, refresh_executables,
    stop_executable_refresh,
};
pub use server::{ChannelServer, Custody, LateCustody};
