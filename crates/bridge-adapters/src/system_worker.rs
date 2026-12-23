//! One account-owned worker with local custody and coordinator-routed delivery.
//!
//! The inherited socket is the only authority for remote binding facts; native
//! caller identity and target attestations still come from the local registry.

use std::fs::{self, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use bridge_core::dispatch::{
    AttemptFence, AttemptRecord, AttemptState, Attestation, DispatchCarrier, DispatchTiming,
    EffectiveMode, InjectDrain, Invoked, MAX_HOOK_RESERVED_WIRE_BYTES, Outcome, Selection,
};
use bridge_core::recovery::EvidenceTier;
use bridge_core::service::{self, DaemonInfo, current_unix_millis};
use bridge_core::{CoreError, Harness, NativeAddress};
use serde::Deserialize;

use crate::claude::{ClaudeLaterCarrier, ClaudeTiming};
use crate::codex::{CodexQueueCarrier, DEFAULT_HELPER_TIMEOUT};
use crate::native_config::NativeConfig;
use crate::owner_only::OwnerOnlyCarrier;
use crate::registry::{Registry, refresh_executables, stop_executable_refresh};
use crate::server::pull::{PullConfig, PullState, SYSTEM_DRAIN_RPC};
use crate::server::{
    ChannelServer, Custody, DeliveryRef, DeliverySink, HookSelection, private_directory,
};
use crate::system_ipc::{BindingFacts, Event, HookFrame, Request, Response, WireOutcome};
use crate::system_link::{Incoming, Link};
use bridge_core::framing::RecipientNote;

/// Bounded simultaneous incoming operations, including startup and delivery.
///
/// Equals the coordinator's job limit, so that a slow worker is not lost only
/// because other accounts are busy.
const MAX_HANDLERS: usize = 64;
/// Initial state, before the coordinator installs its epoch floor.
const PREPARED: u8 = 0;
/// Starting the native channel and relay.
const STARTING: u8 = 1;
/// Native endpoints started, with custody ingress fenced.
const READY: u8 = 2;
/// Coordinator has admitted new custody ingress.
const ACTIVE: u8 = 3;
/// No further operations may start.
const STOPPING: u8 = 4;
/// Only a live coordinator link and activated custody admit new Pull plans.
fn pull_active(phase: &AtomicU8, link: &Link) -> bool {
    phase.load(Ordering::SeqCst) == ACTIVE && !link.is_closed()
}

/// Maps only known static attestation failures to safe, coarse diagnostics.
fn attestation_hold_reason(reason: &str) -> &'static str {
    match reason {
        "no message binding" | "no attested binding for this recipient (unknown, not inactive)" => {
            "session not bound"
        }
        "message binding unavailable"
        | "retired Desktop message evidence unavailable"
        | "the recipient session ended (unknown, not inactive)"
        | "a retired recipient cannot use a native owner route" => {
            "session binding unavailable or retired"
        }
        "message binding changed during validation" => "session binding changed",
        "registered Codex application frontend not available yet (transient hold)"
        | "Codex queue helper unavailable: no confinement launcher or live App Server"
        | "the recipient has no supported native owner"
        | "no application frontend directory for the gateway route"
        | "no unique qualified live Desktop gateway for the idle recipient (hold)" => {
            "no qualified message route"
        }
        "native owner socket locator is not a canonical absolute path"
        | "native owner socket locator has no directory"
        | "native owner socket directory is not private"
        | "native owner socket is not a private socket"
        | "native owner socket is not connectable" => "native owner socket unavailable",
        "native owner locator is not valid UTF-8"
        | "native harness environment is unreadable, owner route not excluded"
        | "native owner features are unreadable"
        | "managed owner harness identity unavailable"
        | "managed owner harness identity changed"
        | "native owner peer is unidentified"
        | "native owner identity unavailable"
        | "native owner executable is unreadable"
        | "native harness identity unavailable"
        | "native owner process is gone"
        | "native harness process is gone"
        | "native owner is not the exact direct parent of the attested harness"
        | "native owner is not the exact direct parent of the managed harness" => {
            "native owner attestation failed"
        }
        "native thread state unavailable" => "native thread state unavailable",
        "the thread transcript changed since its positive idle (not idle)" => {
            "idle transcript changed"
        }
        "the retained transcript is unreadable or no longer the exact thread" => {
            "idle transcript unavailable"
        }
        "native thread unloaded without an idle-end proof" => "unloaded thread lacks idle proof",
        "retired live-server thread is not idle or unloaded" => "retired thread is not idle",
        "native control directory unavailable"
        | "native control directory unresolved"
        | "native control directory is not private and owned"
        | "native control directory is not canonical"
        | "native control socket unavailable"
        | "native control socket unresolved"
        | "native control socket has no parent"
        | "native control socket has invalid ownership or type"
        | "native control socket is not owned mode 0600"
        | "native control socket connection failed"
        | "native connect failed" => "native control socket unavailable",
        "native control peer unavailable" | "native control peer incarnation changed" => {
            "native control peer ownership unavailable"
        }
        other => bridge_core::recovery::public_native_hold_reason(other)
            .unwrap_or("target attestation failed"),
    }
}

/// Accepts only fixed diagnostic categories from an untrusted worker.
pub(crate) fn safe_hold_reason(reason: &str) -> &'static str {
    bridge_core::recovery::public_native_hold_reason(reason).unwrap_or("target unavailable")
}

/// Converts locally verified observations to non-authoritative wire data.
fn facts(attestation: &Attestation, note: Option<&RecipientNote>) -> BindingFacts {
    BindingFacts {
        address: attestation.address().clone(),
        actor: attestation.actor_id().to_owned(),
        endpoint_epoch: attestation.endpoint_epoch(),
        lifecycle: attestation.lifecycle(),
        capabilities: attestation.capabilities(),
        proof_ref: attestation.proof_ref().to_owned(),
        multi_event_frames: attestation.multi_event_frames(),
        active_input: attestation.active_input(),
        recipient_note_bytes: note.map_or(0, RecipientNote::framed_bytes),
        producers: attestation.producers().cloned(),
    }
}

/// Restores facts only from the fixed parent socket after coordinator validation.
fn verified(binding: &BindingFacts) -> Result<Attestation, &'static str> {
    Attestation::verified(
        binding.address.clone(),
        binding.actor.clone(),
        binding.endpoint_epoch,
        binding.lifecycle,
        binding.capabilities,
        binding.proof_ref.clone(),
    )
    .map(|attestation| {
        attestation
            .with_multi_event_frames(binding.multi_event_frames)
            .with_active_input(binding.active_input)
            .with_producers(binding.producers.clone())
    })
    .map_err(|_| "invalid binding")
}

/// Applies the source's inject decision to binding facts from the fixed parent.
///
/// A reservation above the hook reply bound fails before any selection; a
/// frame that does not fit beside a valid one stays queued.
pub(super) fn drain_inject(
    storage: &mut bridge_core::Storage,
    binding: &BindingFacts,
    now_ms: u64,
    timing: &DispatchTiming,
    tool_boundary: bool,
    reserved_wire_bytes: usize,
) -> Response {
    if reserved_wire_bytes > MAX_HOOK_RESERVED_WIRE_BYTES {
        return Response::Failed {};
    }
    let Ok(attestation) = verified(binding) else {
        return Response::Failed {};
    };
    match storage.drain_system_inject_reserving(
        &attestation,
        now_ms,
        timing,
        tool_boundary,
        binding.recipient_note_bytes,
        reserved_wire_bytes,
    ) {
        Ok(InjectDrain::Frames(records)) => Response::InjectFrames { records },
        Ok(InjectDrain::Superseded) => Response::InjectSuperseded {},
        Err(_) => Response::Failed {},
    }
}

/// Checks the frozen bytes and that the bounded member list contains distinct identities.
fn valid_manifest(attempt: &AttemptRecord) -> bool {
    let count = attempt.members.len();
    // Every compact block contains more than 32 bytes of tags and attributes.
    count != 0
        && (count == 1 || count <= attempt.manifest.len() / 32)
        && attempt.manifest.len() <= bridge_core::framing::MAX_FRAMED_BYTES
        && crate::server::sha256_hex(attempt.manifest.as_bytes()) == attempt.fence.manifest_hash
        && attempt
            .members
            .iter()
            .map(|m| (&m.publisher, &m.event_id))
            .collect::<std::collections::HashSet<_>>()
            .len()
            == count
}

/// Only the relay socket is needed from the account-private interfaces file.
#[derive(Deserialize)]
struct RelaySocketFile {
    /// The relay's configuration section.
    root: RelaySocketPath,
}

/// Minimal relay configuration used to establish readiness.
#[derive(Deserialize)]
struct RelaySocketPath {
    /// The configured Unix listener path.
    socket: PathBuf,
}

/// Waits briefly for the owned relay process to listen with its exact kernel identity.
fn wait_for_relay(
    socket: &Path,
    uid: u32,
    relay: &mut Child,
    link: &Link,
    phase: &AtomicU8,
) -> Result<(), &'static str> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|_| "relay probe unavailable")?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if link.is_closed()
            || phase.load(Ordering::SeqCst) != STARTING
            || !matches!(relay.try_wait(), Ok(None))
        {
            return Err("relay stopped before readiness");
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err("relay readiness timed out");
        };
        let connected = runtime.block_on(async {
            tokio::time::timeout(
                remaining.min(Duration::from_millis(200)),
                tokio::net::UnixStream::connect(socket),
            )
            .await
        });
        if let Ok(Ok(stream)) = connected {
            let stream = stream.into_std().map_err(|_| "relay probe failed")?;
            let peer =
                crate::os::peer_identity(&stream).map_err(|_| "relay identity unavailable")?;
            if peer.uid != uid || peer.pid != relay.id() || !matches!(relay.try_wait(), Ok(None)) {
                return Err("relay identity mismatch");
            }
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(20).min(remaining));
    }
}

/// Bound of one hook drain call. The hook itself is answered after
/// [`SYSTEM_DRAIN_RPC`]; this longer bound only finds a hung coordinator.
const LATE_DRAIN_RPC: Duration = Duration::from_secs(20);

/// Returns frames that came after their hook was answered: no hook saw them.
fn return_late_frames(link: &Link, source_uid: u32, frames: Vec<HookFrame>) {
    for frame in frames {
        let event = Event::LateOutcome {
            source_uid,
            ticket: frame.ticket,
            fence: frame.record.fence,
            outcome: WireOutcome::DeferredKnownUnsent {
                evidence: "hook was answered before its frames arrived".into(),
            },
        };
        if link.event(event).is_err() {
            return;
        }
    }
}

/// Routes native hooks and Claude callbacks back to their source via the parent.
struct RemoteDelivery {
    /// Owner line used only when this worker delivers to its native account.
    recipient_note: Option<RecipientNote>,
    /// Fixed parent connection for synchronized delivery.
    link: Link,
}

impl RemoteDelivery {
    /// Asks the coordinator for invoking frames of this exact verified target,
    /// leaving `reserved_wire_bytes` of the hook reply outside custody.
    fn drain(
        &self,
        attestation: &Attestation,
        tool_boundary: bool,
        reserved_wire_bytes: usize,
    ) -> Result<HookSelection, String> {
        let request = Request::HookDrain {
            binding: facts(attestation, self.recipient_note.as_ref()),
            tool_boundary,
            reserved_wire_bytes,
        };
        let link = self.link.clone();
        // A rendezvous: the reply is either taken here or returned to the sender.
        let (sender, receiver) = mpsc::sync_channel(0);
        std::thread::Builder::new()
            .name("bridge-system-drain".into())
            .spawn(move || {
                let reply = link.call(request, LATE_DRAIN_RPC);
                if let Err(mpsc::SendError(Ok(Response::HookFrames { source_uid, frames }))) =
                    sender.send(reply)
                {
                    return_late_frames(&link, source_uid, frames);
                }
            })
            .map_err(|_| "hook selection unavailable")?;
        let reply = match receiver.recv_timeout(SYSTEM_DRAIN_RPC) {
            // The hook is answered in time; only the coordinator is late.
            Err(mpsc::RecvTimeoutError::Timeout) => return Ok(HookSelection::Idle),
            // The call was never sent: too many others wait on this healthy link.
            Ok(Err(_)) if !self.link.is_closed() => return Ok(HookSelection::Idle),
            Ok(reply) => reply,
            Err(mpsc::RecvTimeoutError::Disconnected) => Err("hook selection failed"),
        };
        match reply {
            Ok(Response::HookFrames { source_uid, frames })
                if frames.iter().all(|frame| {
                    let record = &frame.record;
                    frame.ticket != 0
                        && record.state == AttemptState::Invoking
                        && record.effective_mode == EffectiveMode::Inject
                        && valid_manifest(record)
                        && record.fence.recipient == attestation.address().to_canonical_string()
                        && record.fence.endpoint_epoch == attestation.endpoint_epoch()
                        && record.actor == attestation.actor_id()
                        && record.proof_ref == attestation.proof_ref()
                }) =>
            {
                Ok(HookSelection::Frames(
                    frames
                        .into_iter()
                        .map(|mut frame| {
                            frame.record.recipient_note = self.recipient_note.clone();
                            let delivery = DeliveryRef {
                                source_uid: Some(source_uid),
                                ticket: frame.ticket,
                                fence: frame.record.fence.clone(),
                            };
                            (delivery, frame.record)
                        })
                        .collect(),
                ))
            }
            _ => {
                self.link.close();
                Err("hook selection failed".into())
            }
        }
    }
}

impl DeliverySink for RemoteDelivery {
    /// The coordinator routes events of every configured account.
    fn other_accounts(&self) -> bool {
        true
    }

    /// Waits until the parent has installed the binding in the source stores.
    fn observe_binding(&self, attestation: &Attestation, now_ms: u64) -> Result<(), String> {
        let deadline = Instant::now() + crate::system::BINDING_TIMEOUT;
        loop {
            let request = Request::ApplyBinding {
                binding: facts(attestation, self.recipient_note.as_ref()),
                now_ms,
            };
            match self.link.call(request, crate::system::BINDING_TIMEOUT) {
                Ok(Response::Ok {}) => return Ok(()),
                // Not sent: many sessions start at once and fill the link's call
                // table. Every slot in it becomes free again.
                Err(_) if !self.link.is_closed() && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => {
                    self.link.close();
                    return Err("binding synchronization failed".into());
                }
            }
        }
    }

    /// Requests invoking frames for this exact verified hook target.
    fn drain_hook(
        &self,
        attestation: &Attestation,
        _now_ms: u64,
        _timing: &DispatchTiming,
        tool_boundary: bool,
    ) -> Result<HookSelection, String> {
        self.drain(attestation, tool_boundary, 0)
    }

    /// Requests only frames that fit beside the reserved pull bytes.
    ///
    /// A reservation above the hook reply bound leaves no room for any frame,
    /// so nothing is requested and all custody stays queued.
    fn drain_hook_reserving(
        &self,
        attestation: &Attestation,
        _now_ms: u64,
        _timing: &DispatchTiming,
        tool_boundary: bool,
        reserved_wire_bytes: usize,
    ) -> Result<HookSelection, String> {
        if reserved_wire_bytes > MAX_HOOK_RESERVED_WIRE_BYTES {
            return Ok(HookSelection::Idle);
        }
        self.drain(attestation, tool_boundary, reserved_wire_bytes)
    }

    /// Emits the original source, ticket and complete fence; failure is fatal.
    fn record_outcome(
        &self,
        delivery: &DeliveryRef,
        outcome: Outcome,
        _now_ms: u64,
    ) -> Result<(), String> {
        let Some(source_uid) = delivery.source_uid else {
            self.link.close();
            return Err("missing source".into());
        };
        self.link
            .event(Event::LateOutcome {
                source_uid,
                ticket: delivery.ticket,
                fence: delivery.fence.clone(),
                outcome: outcome.into(),
            })
            .map_err(|_| {
                self.link.close();
                "outcome synchronization failed".into()
            })
    }

    /// Emits evidence with the same original source, ticket and complete fence.
    fn record_evidence(
        &self,
        delivery: &DeliveryRef,
        member: &(String, String),
        tier: EvidenceTier,
        detail: &str,
        _now_ms: u64,
    ) -> Result<(), String> {
        let Some(source_uid) = delivery.source_uid else {
            self.link.close();
            return Err("missing source".into());
        };
        self.link
            .event(Event::LateEvidence {
                source_uid,
                ticket: delivery.ticket,
                publisher: member.0.clone(),
                event_id: member.1.clone(),
                fence: delivery.fence.clone(),
                tier,
                detail: detail.to_owned(),
            })
            .map_err(|_| {
                self.link.close();
                "evidence synchronization failed".into()
            })
    }

    /// Releases only this original callback's coordinator correlation.
    fn callback_closed(&self, delivery: &DeliveryRef) -> Result<(), String> {
        let Some(source_uid) = delivery.source_uid else {
            self.link.close();
            return Err("missing source".into());
        };
        self.link
            .event(Event::CallbackClosed {
                source_uid,
                ticket: delivery.ticket,
                fence: delivery.fence.clone(),
            })
            .map_err(|_| {
                self.link.close();
                "callback synchronization failed".into()
            })
    }
}

/// Native resources whose creation and shutdown must not race each other.
struct Lifecycle {
    /// This process's bound native adapter channel.
    channel: Option<ChannelServer>,
    /// Exact relay child started and reaped by this worker.
    relay: Option<Child>,
}

/// Shared account state, never holding registry or custody locks over IPC.
struct Worker {
    /// Owner line applied at the destination after validating the frozen attempt.
    recipient_note: Option<RecipientNote>,
    /// Kernel-reported account identity.
    uid: u32,
    /// Coordinator generation for this worker.
    generation: u64,
    /// Validated native namespaces configured for this account.
    scopes: Vec<(String, String, String)>,
    /// Highest epoch read before enabling native ingress.
    max_epoch: u64,
    /// Account-private native process and binding registry.
    registry: Arc<Mutex<Registry>>,
    /// Account-private custody and core socket.
    running: Arc<bridge_core::Running>,
    /// Fixed parent-owned IPC connection.
    link: Link,
    /// Remote hook and callback delivery boundary.
    delivery: Arc<dyn DeliverySink>,
    /// Configured account-private native channel socket.
    channel_path: PathBuf,
    /// Exact canonical, configured relay executable.
    relay_path: PathBuf,
    /// Relay socket to check for readiness and peer identity.
    relay_socket: PathBuf,
    /// Account-private relay configuration file.
    interfaces_path: PathBuf,
    /// Serializes creation and destruction of native endpoints.
    lifecycle: Mutex<Lifecycle>,
    /// Current admission and startup phase.
    phase: Arc<AtomicU8>,
    /// This account's validated Pull configuration, when configured.
    pull: Option<PullConfig>,
    /// Whether the parent completed preparation.
    prepared: AtomicBool,
    /// Bounded number of request handlers currently running.
    active_handlers: AtomicUsize,
    /// Serializes native hand-offs across all carriers for this account.
    native_job: Mutex<()>,
    /// Codex carrier and its per-carrier mutable state.
    codex: Mutex<CodexQueueCarrier>,
    /// Claude carrier and its callback owner.
    claude: Mutex<ClaudeLaterCarrier>,
    /// Owner-only carrier for remaining supported harnesses.
    owner: Mutex<OwnerOnlyCarrier>,
}

impl Worker {
    /// Starts this account's existing channel and exact configured relay once.
    fn start_endpoints(&self, epoch: u64) -> Result<u32, &'static str> {
        let mut lifecycle = self.lifecycle.lock().map_err(|_| "lifecycle unavailable")?;
        if !self.prepared.load(Ordering::SeqCst)
            || self
                .phase
                .compare_exchange(PREPARED, STARTING, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
        {
            return Err("invalid worker phase");
        }
        self.registry
            .lock()
            .map_err(|_| "registry unavailable")?
            .set_epoch_floor(epoch)
            .map_err(|_| "epoch floor refused")?;
        let custody = Arc::clone(&self.running) as Arc<dyn Custody>;
        let pull = self.pull.clone().map(|config| {
            let phase = Arc::clone(&self.phase);
            let link = self.link.clone();
            PullState::system(config, Arc::clone(&custody), SYSTEM_DRAIN_RPC, move || {
                pull_active(&phase, &link)
            })
        });
        let channel = ChannelServer::start_with_delivery(
            &self.channel_path,
            Arc::clone(&self.registry),
            custody,
            DispatchTiming::default(),
            Arc::clone(&self.delivery),
            pull,
        )
        .map_err(|_| "native channel unavailable")?;
        self.running.set_daemon_info(DaemonInfo {
            system: Some(true),
            ..channel.daemon_info()
        });
        if self.link.is_closed() || self.phase.load(Ordering::SeqCst) == STOPPING {
            return Err("IPC link closed");
        }
        let relay = Command::new(&self.relay_path)
            .arg(&self.interfaces_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .map_err(|_| "relay unavailable")?;
        let pid = relay.id();
        lifecycle.channel = Some(channel);
        lifecycle.relay = Some(relay);
        wait_for_relay(
            &self.relay_socket,
            self.uid,
            lifecycle.relay.as_mut().ok_or("relay unavailable")?,
            &self.link,
            &self.phase,
        )?;
        if self
            .phase
            .compare_exchange(STARTING, READY, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err("worker stopping");
        }
        Ok(pid)
    }

    /// Uses the applicable local carrier to attest the target's current route.
    fn attest(&self, target: &NativeAddress) -> Result<Attestation, &'static str> {
        if target.harness == Harness::CODEX {
            self.codex
                .lock()
                .map_err(|_| "target attestation failed")?
                .attest(target)
                .map_err(|reason| attestation_hold_reason(&reason))
        } else if target.harness == Harness::CLAUDE_CODE {
            self.claude
                .lock()
                .map_err(|_| "target attestation failed")?
                .attest(target)
                .map_err(|reason| attestation_hold_reason(&reason))
        } else {
            self.owner
                .lock()
                .map_err(|_| "target attestation failed")?
                .attest(target)
                .map_err(|reason| attestation_hold_reason(&reason))
        }
    }

    /// Performs at most one native hand-off after fresh exact target validation.
    fn send(
        &self,
        source_uid: u32,
        ticket: u64,
        binding: BindingFacts,
        attempt: &mut AttemptRecord,
    ) -> Outcome {
        let unsent = || Outcome::DeferredKnownUnsent {
            evidence: "target or deadline changed before native handoff".into(),
        };
        let Ok(_job) = self.native_job.lock() else {
            return unsent();
        };
        if self.phase.load(Ordering::SeqCst) != ACTIVE
            || self.link.is_closed()
            || attempt.state != AttemptState::Invoking
            || attempt.effective_mode != EffectiveMode::Message
            || !valid_manifest(attempt)
            || binding.recipient_note_bytes
                != self
                    .recipient_note
                    .as_ref()
                    .map_or(0, RecipientNote::framed_bytes)
            || ticket == 0
            || attempt.deadline_ms <= current_unix_millis()
            || attempt.fence.recipient != binding.address.to_canonical_string()
            || attempt.fence.endpoint_epoch != binding.endpoint_epoch
        {
            return unsent();
        }
        let Ok(expected) = verified(&binding) else {
            return unsent();
        };
        let Ok(fresh) = self.attest(expected.address()) else {
            return unsent();
        };
        if fresh != expected
            || attempt.actor != fresh.actor_id()
            || !attempt.same_binding(fresh.proof_ref())
            || attempt.deadline_ms <= current_unix_millis()
            || self.link.is_closed()
            || self.phase.load(Ordering::SeqCst) != ACTIVE
        {
            return unsent();
        }
        attempt.recipient_note = self.recipient_note.clone();
        let attempt = &*attempt;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if fresh.address().harness == Harness::CODEX {
                self.codex
                    .lock()
                    .ok()
                    .map(|mut carrier| carrier.send_scoped(source_uid, attempt))
            } else if fresh.address().harness == Harness::CLAUDE_CODE {
                self.claude
                    .lock()
                    .ok()
                    .map(|mut carrier| carrier.send_scoped(source_uid, ticket, attempt))
            } else {
                self.owner
                    .lock()
                    .ok()
                    .map(|mut carrier| carrier.send_scoped(source_uid, attempt))
            }
        }));
        match result {
            Ok(Some(outcome)) => outcome,
            _ => Outcome::OutcomeUnknown {
                reason: "native handoff could not be established".into(),
            },
        }
    }

    /// Applies one parent-owned operation and returns its exact closed reply.
    fn handle(&self, request: Request) -> Response {
        if self.link.is_closed() || self.phase.load(Ordering::SeqCst) == STOPPING {
            return Response::Failed {};
        }
        match request {
            Request::Prepare { epoch }
                if epoch == self.generation && !self.prepared.swap(true, Ordering::SeqCst) =>
            {
                Response::Prepared {
                    uid: self.uid,
                    max_epoch: self.max_epoch,
                    scopes: self.scopes.clone(),
                }
            }
            Request::SetEpochFloor { epoch } => match self.start_endpoints(epoch) {
                Ok(relay_pid) => Response::Ready { relay_pid },
                Err(_) => {
                    self.link.close();
                    Response::Failed {}
                }
            },
            Request::Activate {} => {
                let Ok(_lifecycle) = self.lifecycle.lock() else {
                    return Response::Failed {};
                };
                if self.phase.load(Ordering::SeqCst) == READY
                    && self.running.activate_ingress().is_ok()
                {
                    self.phase.store(ACTIVE, Ordering::SeqCst);
                    Response::Ok {}
                } else {
                    Response::Failed {}
                }
            }
            Request::Quiesce {} => {
                let Ok(_lifecycle) = self.lifecycle.lock() else {
                    return Response::Failed {};
                };
                if matches!(self.phase.load(Ordering::SeqCst), READY | ACTIVE) {
                    self.phase.store(READY, Ordering::SeqCst);
                    self.running.fence_ingress();
                    Response::Ok {}
                } else {
                    Response::Failed {}
                }
            }
            Request::Maintenance { now_ms } => response(self.running.run_maintenance(now_ms)),
            Request::RecordHold {
                target,
                reason,
                now_ms,
            } => response(
                self.running
                    .with_storage(|storage| storage.record_hold(&target, &reason, now_ms)),
            ),
            Request::Freeze { target } => response(
                self.running
                    .with_storage(|storage| storage.freeze_recipient(&target)),
            ),
            Request::Unfreeze { target } => response(
                self.running
                    .with_storage(|storage| storage.unfreeze_recipient(&target)),
            ),
            Request::ApplyBinding { binding, now_ms } => match verified(&binding) {
                Ok(attestation) => response(
                    self.running
                        .with_storage(|storage| storage.observe_binding(&attestation, now_ms)),
                ),
                Err(_) => Response::Failed {},
            },
            Request::ListWork {
                now_ms,
                limit,
                after,
            } if (1..=200).contains(&limit) => match self.running.with_storage(|storage| {
                storage.recipients_with_work(now_ms, limit as usize, after.as_ref())
            }) {
                Ok(recipients) => Response::Work { recipients },
                Err(_) => Response::Failed {},
            },
            Request::ReserveMessage {
                binding,
                now_ms,
                lease_ms,
                handoff_ms,
            } => self.running.with_storage(|storage| {
                reserve_message(
                    storage,
                    &binding,
                    now_ms,
                    &DispatchTiming {
                        lease_ms,
                        handoff_ms,
                    },
                )
            }),
            Request::DrainInject {
                binding,
                tool_boundary,
                now_ms,
                lease_ms,
                handoff_ms,
                reserved_wire_bytes,
            } => self.running.with_storage(|storage| {
                drain_inject(
                    storage,
                    &binding,
                    now_ms,
                    &DispatchTiming {
                        lease_ms,
                        handoff_ms,
                    },
                    tool_boundary,
                    reserved_wire_bytes,
                )
            }),
            Request::MarkInvoking {
                fence,
                binding,
                now_ms,
            } => self
                .running
                .with_storage(|storage| mark_invoking(storage, &fence, &binding, now_ms)),
            Request::ReadAttempt { attempt_seq } => match self
                .running
                .with_storage(|storage| storage.attempt(attempt_seq))
            {
                Ok(attempt) => Response::Attempt {
                    attempt: attempt.map(Box::new),
                    delivery_scope: None,
                },
                Err(_) => Response::Failed {},
            },
            Request::ReleaseAttempt { fence } => self
                .running
                .with_storage(|storage| release_attempt(storage, &fence)),
            Request::RecordOutcome {
                fence,
                outcome,
                now_ms,
            } => response(
                self.running
                    .with_storage(|storage| storage.record_outcome(&fence, outcome.into(), now_ms)),
            ),
            Request::RecordEvidence {
                publisher,
                event_id,
                fence,
                tier,
                detail,
                now_ms,
            } => self.running.with_storage(|storage| {
                let Ok(Some(record)) = storage.attempt(fence.attempt_seq) else {
                    return Response::Failed {};
                };
                if record.fence != fence
                    || !record
                        .members
                        .iter()
                        .any(|member| member.publisher == publisher && member.event_id == event_id)
                {
                    return Response::Failed {};
                }
                response(storage.record_evidence(
                    &publisher,
                    &event_id,
                    fence.attempt_seq,
                    tier,
                    &detail,
                    now_ms,
                ))
            }),
            Request::AttestMessage { target } => match self.attest(&target) {
                Ok(attestation) => Response::Binding {
                    binding: facts(&attestation, self.recipient_note.as_ref()),
                },
                Err(reason) => Response::Held {
                    reason: safe_hold_reason(reason).into(),
                },
            },
            Request::SendMessage {
                source_uid,
                ticket,
                binding,
                mut attempt,
                delivery_scope,
            } => {
                attempt.delivery_scope = delivery_scope;
                Response::Outcome {
                    outcome: self.send(source_uid, ticket, binding, &mut attempt).into(),
                }
            }
            _ => Response::Failed {},
        }
    }

    /// Fences ingress and terminates only the relay this worker started.
    fn stop(&self) {
        self.phase.store(STOPPING, Ordering::SeqCst);
        self.link.close();
        {
            // After shutdown begins, recovering this guard is solely to terminate
            // resources already owned by this worker, never to serve requests.
            let mut lifecycle = self
                .lifecycle
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            self.phase.store(STOPPING, Ordering::SeqCst);
            self.running.fence_ingress();
            if let Some(channel) = lifecycle.channel.take() {
                channel.stop();
            }
            if let Some(mut relay) = lifecycle.relay.take() {
                let _ = relay.kill();
                let _ = relay.wait();
            }
        }
        self.running.shutdown();
        stop_executable_refresh(&self.registry);
    }
}

/// Maps any local core result to the corresponding simple reply.
fn response<T, E>(result: Result<T, E>) -> Response {
    if result.is_ok() {
        Response::Ok {}
    } else {
        Response::Failed {}
    }
}

/// Reserves the next message-path attempt against facts from the fixed parent.
///
/// A binding renewed since those facts were read reserves nothing.
pub(super) fn reserve_message(
    storage: &mut bridge_core::Storage,
    binding: &BindingFacts,
    now_ms: u64,
    timing: &DispatchTiming,
) -> Response {
    let Ok(attestation) = verified(binding) else {
        return Response::Failed {};
    };
    let attempt = match storage.reserve_next_with_note_budget(
        &attestation,
        EffectiveMode::Message,
        now_ms,
        timing,
        binding.recipient_note_bytes,
    ) {
        Ok(Selection::Attempt(attempt)) => Some(attempt),
        Ok(Selection::Idle) | Err(CoreError::Fence(_)) => None,
        Ok(Selection::Held(reason)) => return Response::Held { reason },
        Err(_) => return Response::Failed {},
    };
    Response::Attempt {
        attempt,
        delivery_scope: None,
    }
}

/// Marks a reserved attempt invoking and returns it with its delivery scope.
///
/// A core fence refusal, such as a scope retired since the reservation, proves
/// that nothing was invoked, so it is a release and not a worker failure.
pub(super) fn mark_invoking(
    storage: &mut bridge_core::Storage,
    fence: &AttemptFence,
    binding: &BindingFacts,
    now_ms: u64,
) -> Response {
    let Ok(attestation) = verified(binding) else {
        return Response::Failed {};
    };
    match storage.mark_invoking(fence, &attestation, now_ms) {
        Ok(Invoked::Invoking(attempt)) => Response::Attempt {
            delivery_scope: attempt.delivery_scope.clone(),
            attempt: Some(attempt),
        },
        Ok(Invoked::Released(reason)) => Response::Released { reason },
        Err(CoreError::Fence(_)) => Response::Released {
            reason: "the reservation ended before invocation".into(),
        },
        Err(_) => Response::Failed {},
    }
}

/// Releases a reservation; one that already ended needs no release.
pub(super) fn release_attempt(
    storage: &mut bridge_core::Storage,
    fence: &AttemptFence,
) -> Response {
    match storage.release_attempt(
        fence,
        "coordinator released before native handoff",
        current_unix_millis(),
    ) {
        Ok(()) | Err(CoreError::Fence(_)) => Response::Ok {},
        Err(_) => Response::Failed {},
    }
}

/// Releases an admission slot even when a request handler unwinds.
struct HandlerSlot(Arc<Worker>);
impl Drop for HandlerSlot {
    /// Accounts for this completed request.
    fn drop(&mut self) {
        self.0.active_handlers.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Refuses a non-regular, foreign or, when required, shared database file.
fn validate_database(metadata: &fs::Metadata, uid: u32, private: bool) -> Result<(), &'static str> {
    if !metadata.file_type().is_file()
        || metadata.uid() != uid
        || (private && (metadata.mode() & 0o077 != 0 || metadata.nlink() != 1))
    {
        return Err("database ownership or permissions refused");
    }
    Ok(())
}

/// Checks an existing database path without creating it or following a final symlink.
fn validate_existing_database(path: &Path, uid: u32, private: bool) -> Result<(), &'static str> {
    let metadata = fs::symlink_metadata(path).map_err(|_| "existing database required")?;
    validate_database(&metadata, uid, private)
}

/// Requires an existing private, account-owned directory without following a symlink.
fn validate_database_directory(path: &Path, uid: u32) -> Result<(), &'static str> {
    let metadata = fs::symlink_metadata(path).map_err(|_| "database directory unavailable")?;
    if !metadata.file_type().is_dir() || metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
        return Err("database directory refused");
    }
    Ok(())
}

/// Atomically creates only the explicitly approved private database or validates an existing one.
///
/// The target must be below this account's private `.agent-bridge` directory;
/// parent symlinks, traversal, shared files and multiple hard links are refused.
fn prepare_new_database(path: &Path, home: &Path, uid: u32) -> Result<(), &'static str> {
    if !home.is_absolute()
        || !path.is_absolute()
        || home
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err("database path refused");
    }
    for ancestor in home.ancestors() {
        let metadata = fs::symlink_metadata(ancestor).map_err(|_| "home path unavailable")?;
        if !metadata.file_type().is_dir() {
            return Err("home path refused");
        }
    }
    let home_metadata = fs::symlink_metadata(home).map_err(|_| "home unavailable")?;
    if home_metadata.uid() != uid || home_metadata.mode() & 0o022 != 0 {
        return Err("home ownership or permissions refused");
    }
    let mut directory = home.join(".agent-bridge");
    let relative = path
        .strip_prefix(&directory)
        .map_err(|_| "database path outside home")?;
    if relative.as_os_str().is_empty()
        || relative
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err("database path refused");
    }
    validate_database_directory(&directory, uid)?;
    let parent = relative.parent().ok_or("database path refused")?;
    for component in parent.components() {
        let Component::Normal(name) = component else {
            return Err("database path refused");
        };
        directory.push(name);
        validate_database_directory(&directory, uid)?;
    }
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(file) => {
            validate_database(
                &file
                    .metadata()
                    .map_err(|_| "database metadata unavailable")?,
                uid,
                true,
            )?;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|_| "database permissions unavailable")?;
            validate_database(
                &file
                    .metadata()
                    .map_err(|_| "database metadata unavailable")?,
                uid,
                true,
            )
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            validate_existing_database(path, uid, true)
        }
        Err(_) => Err("database creation failed"),
    }
}

/// The account's Pull configuration. A file that is refused, also because a
/// producer executable is no longer trusted, is logged and turns Pull off for
/// this account: a worker that refused to start would also stop its Push.
fn pull_config(path: &Path, uid: u32) -> Option<PullConfig> {
    PullConfig::load(path, uid)
        .inspect_err(|detail| {
            service::log_event("warn", "pull_config_invalid", &[("detail", detail)]);
        })
        .ok()
}

/// Runs one UID's service, optionally creating only its explicitly approved new database.
pub(crate) fn run(
    daemon_config: &Path,
    interfaces_config: &Path,
    generation: u64,
    stream: UnixStream,
    new_database: Option<&Path>,
) -> Result<(), String> {
    let uid = crate::os::process_facts(std::process::id())
        .and_then(|facts| facts.uid)
        .ok_or("worker identity unavailable")?;
    if uid == 0 {
        return Err("worker must be unprivileged".into());
    }
    let text = fs::read_to_string(daemon_config).map_err(|_| "configuration unreadable")?;
    let mut config = NativeConfig::parse(&text)?;
    drop(text);
    // The cross-account producer ingress is a standalone-daemon opt-in only.
    if !config.producer_ingress.is_empty() {
        return Err("producer ingress is not supported by the system service".into());
    }
    let pull = config
        .pull
        .as_ref()
        .and_then(|settings| pull_config(&settings.config, uid));
    let recipient_note = config.core.recipient_note.clone();
    let home = PathBuf::from(std::env::var_os("HOME").ok_or("worker home unavailable")?);
    if let Some(path) = new_database {
        prepare_new_database(path, &home, uid)?;
        config.core.database = path.to_path_buf();
    } else {
        validate_existing_database(&config.core.database, uid, false)?;
    }
    let channel_dir = config
        .adapters
        .channel
        .parent()
        .ok_or("channel directory unavailable")?;
    if private_directory(channel_dir).map_err(|_| "channel directory refused")? != uid {
        return Err("channel owner mismatch".into());
    }
    let interfaces_text =
        fs::read_to_string(interfaces_config).map_err(|_| "interfaces configuration unreadable")?;
    let interfaces: RelaySocketFile =
        toml::from_str(&interfaces_text).map_err(|_| "interfaces configuration invalid")?;
    drop(interfaces_text);
    let relay_socket = interfaces.root.socket;
    if !relay_socket.is_absolute() {
        return Err("relay socket must be absolute".into());
    }
    let relay_path = home
        .join(".agent-bridge/current/bin/bridge-root-relay")
        .canonicalize()
        .map_err(|_| "current relay unavailable")?;
    let mut matches = config
        .adapters
        .registry
        .relays
        .iter()
        .filter(|relay| relay.path.canonicalize().ok().as_ref() == Some(&relay_path));
    let relay = matches.next().ok_or("current relay is not configured")?;
    if matches.next().is_some()
        || crate::registry::file_sha256(&relay_path).ok().as_deref() != Some(relay.sha256.as_str())
    {
        return Err("current relay does not match its unique configured build".into());
    }
    let (policies, _) = config
        .adapters
        .registry
        .harness_policies()
        .map_err(|_| "registry configuration invalid")?;
    let scopes = policies
        .into_iter()
        .map(|policy| {
            (
                config.adapters.registry.host_id.clone(),
                policy.harness.as_str().to_owned(),
                policy.namespace,
            )
        })
        .collect();
    let registry = Arc::new(Mutex::new(
        Registry::new(config.adapters.registry, uid).map_err(|_| "registry unavailable")?,
    ));
    let (tx, rx) = mpsc::sync_channel(2 * MAX_HANDLERS);
    let link = Link::new(stream, generation, 0, tx).map_err(str::to_owned)?;
    let delivery: Arc<dyn DeliverySink> = Arc::new(RemoteDelivery {
        link: link.clone(),
        recipient_note: recipient_note.clone(),
    });
    let phase = Arc::new(AtomicU8::new(PREPARED));
    let claude = ClaudeLaterCarrier::new_with_delivery(
        Arc::clone(&registry),
        Arc::clone(&delivery),
        ClaudeTiming::default(),
    )
    .map_err(|_| "carrier unavailable")?
    .with_active_input();
    let codex = CodexQueueCarrier::new(
        Arc::clone(&registry),
        config.adapters.sandbox,
        DEFAULT_HELPER_TIMEOUT,
    )
    .with_active_input()
    .with_desktop_directory(channel_dir.to_path_buf());
    let owner = OwnerOnlyCarrier::new(Arc::clone(&registry)).with_active_input();
    let running =
        Arc::new(service::start_coordinated(config.core).map_err(|_| "custody unavailable")?);
    let max_epoch = match running.with_storage(|storage| storage.max_endpoint_epoch()) {
        Ok(epoch) => epoch,
        Err(_) => {
            running.shutdown();
            if let Ok(running) = Arc::try_unwrap(running) {
                running.join();
            }
            return Err("custody epoch unavailable".into());
        }
    };
    let worker = Arc::new(Worker {
        recipient_note,
        uid,
        generation,
        scopes,
        max_epoch,
        registry,
        running,
        link,
        delivery,
        channel_path: config.adapters.channel,
        relay_path,
        relay_socket,
        interfaces_path: interfaces_config.to_path_buf(),
        lifecycle: Mutex::new(Lifecycle {
            channel: None,
            relay: None,
        }),
        phase,
        pull,
        prepared: AtomicBool::new(false),
        active_handlers: AtomicUsize::new(0),
        native_job: Mutex::new(()),
        codex: Mutex::new(codex),
        claude: Mutex::new(claude),
        owner: Mutex::new(owner),
    });
    let acceptance = worker
        .running
        .coordinated_acceptance()
        .ok_or("custody wake unavailable")?;
    let wake_link = worker.link.clone();
    let notifier = std::thread::Builder::new()
        .name("bridge-custody-wake".into())
        .spawn(move || {
            while !wake_link.is_closed() {
                match acceptance.recv_timeout(Duration::from_millis(100)) {
                    Ok(()) => wake_link.send_work_hint(),
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    _ => break,
                }
            }
        })
        .map_err(|_| "cannot spawn custody notifier")
        .inspect_err(|_| worker.stop())?;
    let mut graceful = false;
    loop {
        if worker.link.is_closed() {
            break;
        }
        match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(Incoming::Request {
                request_id,
                request: Request::Stop {},
                ..
            }) => {
                worker.phase.store(STOPPING, Ordering::SeqCst);
                if let Ok(_lifecycle) = worker.lifecycle.lock() {
                    worker.phase.store(STOPPING, Ordering::SeqCst);
                    worker.running.fence_ingress();
                    graceful = worker.link.respond(request_id, Response::Ok {}).is_ok();
                }
                break;
            }
            Ok(Incoming::Request {
                request_id,
                request,
                ..
            }) => {
                if worker
                    .active_handlers
                    .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                        (n < MAX_HANDLERS).then_some(n + 1)
                    })
                    .is_err()
                {
                    worker.link.close();
                    break;
                }
                let state = Arc::clone(&worker);
                if std::thread::Builder::new()
                    .name("bridge-system-work".into())
                    .spawn(move || {
                        let _slot = HandlerSlot(Arc::clone(&state));
                        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            state.handle(request)
                        })) {
                            Ok(response) => {
                                let _ = state.link.respond(request_id, response);
                            }
                            Err(_) => state.link.close(),
                        }
                    })
                    .is_err()
                {
                    worker.active_handlers.fetch_sub(1, Ordering::SeqCst);
                    worker.link.close();
                    break;
                }
            }
            Ok(Incoming::Closed { peer_uid }) => {
                if peer_uid != 0 {
                    worker.link.close();
                }
                break;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Ok(Incoming::Event { .. }) => {
                worker.link.close();
                break;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if worker.link.is_closed() {
                    break;
                }
                let relay_exited = match worker.lifecycle.try_lock() {
                    Ok(mut lifecycle) => lifecycle
                        .relay
                        .as_mut()
                        .is_some_and(|relay| !matches!(relay.try_wait(), Ok(None))),
                    Err(std::sync::TryLockError::WouldBlock) => false,
                    Err(_) => true,
                };
                if relay_exited {
                    worker.link.close();
                    break;
                }
                refresh_executables(&worker.registry);
            }
        }
    }
    worker.stop();
    let _ = notifier.join();
    if graceful {
        Ok(())
    } else {
        Err("coordinator connection lost".into())
    }
}

#[cfg(test)]
mod tests {
    //! Synthetic attempts never contact a native session.

    use super::*;
    use bridge_core::dispatch::{AttemptFence, MemberRef};

    /// A missing Pull file turns Pull off instead of refusing the worker.
    #[test]
    fn an_unusable_pull_file_turns_pull_off() {
        let uid = crate::os::process_facts(std::process::id())
            .unwrap()
            .uid
            .unwrap();
        assert!(pull_config(Path::new("/nonexistent/pull.toml"), uid).is_none());
    }

    /// Static categories survive both filters; arbitrary upstream content never does.
    #[test]
    fn attestation_diagnostics_are_closed_and_safe() {
        for (input, expected) in [
            ("no message binding", "session not bound"),
            (
                "message binding unavailable",
                "session binding unavailable or retired",
            ),
            (
                "native thread state unavailable",
                "native thread state unavailable",
            ),
            (
                "the thread transcript changed since its positive idle (not idle)",
                "idle transcript changed",
            ),
            (
                "native thread unloaded without an idle-end proof",
                "unloaded thread lacks idle proof",
            ),
            (
                "native control socket connection failed",
                "native control socket unavailable",
            ),
            (
                "native control peer incarnation changed",
                "native control peer ownership unavailable",
            ),
            (
                "native owner recipient is not positively idle",
                "native owner recipient is not positively idle",
            ),
            ("session binding inactive", "session binding inactive"),
            (
                "the recipient has no supported native owner",
                "no qualified message route",
            ),
            (
                "native owner peer is unidentified",
                "native owner attestation failed",
            ),
            ("secret /private/path payload", "target attestation failed"),
        ] {
            assert_eq!(attestation_hold_reason(input), expected);
            assert_eq!(safe_hold_reason(attestation_hold_reason(input)), expected);
        }
        assert_eq!(
            safe_hold_reason("native control peer incarnation changed"),
            "target unavailable"
        );
        assert_eq!(
            safe_hold_reason("native thread state unavailable: secret"),
            "target unavailable"
        );
    }

    /// Removes only the unique synthetic tree created by one test.
    struct DatabaseScratch(PathBuf);
    impl Drop for DatabaseScratch {
        /// Removes the test-owned fixture after its files are closed.
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// New databases are atomic, private and never replace existing custody.
    #[test]
    fn explicit_database_is_created_once_and_refuses_unsafe_paths() {
        let task_tmp =
            PathBuf::from(std::env::var_os("TMPDIR").expect("task-owned TMPDIR required"));
        let entropy = crate::os::random_bytes().unwrap();
        let fixture = DatabaseScratch(task_tmp.join(format!(
            "dbtest-{}-{:x}",
            std::process::id(),
            u64::from_le_bytes(entropy[..8].try_into().unwrap())
        )));
        fs::create_dir(&fixture.0).unwrap();
        fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o700)).unwrap();
        let home = fixture.0.join("home");
        fs::create_dir(&home).unwrap();
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
        let root = home.join(".agent-bridge");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let uid = crate::os::process_facts(std::process::id())
            .unwrap()
            .uid
            .unwrap();
        let old = root.join("old.db");
        fs::write(&old, b"old custody").unwrap();
        fs::set_permissions(&old, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(validate_existing_database(&old, uid, false).is_ok());
        let absent = root.join("absent.db");
        assert!(validate_existing_database(&absent, uid, false).is_err());
        assert!(!absent.exists());
        let database = root.join("new.db");
        let barrier = Arc::new(std::sync::Barrier::new(8));
        std::thread::scope(|scope| {
            let calls: Vec<_> = (0..8)
                .map(|_| {
                    let barrier = Arc::clone(&barrier);
                    let database = &database;
                    let home = &home;
                    scope.spawn(move || {
                        barrier.wait();
                        prepare_new_database(database, home, uid)
                    })
                })
                .collect();
            for call in calls {
                assert!(call.join().unwrap().is_ok());
            }
        });
        let metadata = fs::symlink_metadata(&database).unwrap();
        assert!(metadata.file_type().is_file());
        assert_eq!(metadata.uid(), uid);
        assert_eq!(metadata.mode() & 0o777, 0o600);
        fs::write(&database, b"new custody").unwrap();
        prepare_new_database(&database, &home, uid).unwrap();
        assert_eq!(fs::read(&database).unwrap(), b"new custody");
        assert_eq!(fs::read(&old).unwrap(), b"old custody");
        let schema_database = root.join("schema.db");
        prepare_new_database(&schema_database, &home, uid).unwrap();
        let mut storage =
            bridge_core::Storage::open(&schema_database, bridge_core::storage::Limits::new(100))
                .unwrap();
        storage
            .register_source_tag("synthetic", "synthetic")
            .unwrap();
        drop(storage);
        prepare_new_database(&schema_database, &home, uid).unwrap();
        let reopened =
            bridge_core::Storage::open(&schema_database, bridge_core::storage::Limits::new(100))
                .unwrap();
        assert_eq!(reopened.max_endpoint_epoch().unwrap(), 0);
        drop(reopened);
        assert!(validate_database(&metadata, uid.wrapping_add(1), true).is_err());
        fs::set_permissions(&database, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(prepare_new_database(&database, &home, uid).is_err());
        fs::set_permissions(&database, fs::Permissions::from_mode(0o600)).unwrap();
        let alias = root.join("hardlink.db");
        fs::hard_link(&database, &alias).unwrap();
        assert!(prepare_new_database(&database, &home, uid).is_err());
        fs::remove_file(&alias).unwrap();
        let symlink = root.join("symlink.db");
        std::os::unix::fs::symlink(&old, &symlink).unwrap();
        assert!(prepare_new_database(&symlink, &home, uid).is_err());
        assert!(validate_existing_database(&symlink, uid, false).is_err());
        let outside = home.join("outside");
        fs::create_dir(&outside).unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link-directory")).unwrap();
        assert!(prepare_new_database(&root.join("link-directory/db"), &home, uid).is_err());
        assert!(prepare_new_database(&root.join("../outside/escape.db"), &home, uid).is_err());
        assert!(prepare_new_database(&outside.join("escape.db"), &home, uid).is_err());
        assert!(!outside.join("escape.db").exists());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(prepare_new_database(&root.join("shared.db"), &home, uid).is_err());
        assert!(!root.join("shared.db").exists());
        assert_eq!(fs::read(&old).unwrap(), b"old custody");
    }

    /// Synthetic child process that binds exactly one probe socket when requested.
    #[test]
    fn relay_fixture() {
        use std::io::Read;
        if let Some(path) = std::env::var_os("BRIDGE_SYSTEM_TEST_RELAY_SOCKET") {
            let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.read(&mut [0]);
        }
    }

    /// Readiness accepts the actual child identity and refuses another UID.
    #[test]
    fn relay_readiness_checks_kernel_identity() {
        let uid = crate::os::process_facts(std::process::id())
            .unwrap()
            .uid
            .unwrap();
        for expected_uid in [uid, uid.wrapping_add(1)] {
            let task_tmp =
                PathBuf::from(std::env::var_os("TMPDIR").expect("task-owned TMPDIR required"));
            let socket = task_tmp.join(format!("brr-{}-{expected_uid}.sock", std::process::id()));
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "system_worker::tests::relay_fixture",
                    "--nocapture",
                ])
                .env("BRIDGE_SYSTEM_TEST_RELAY_SOCKET", &socket)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let (local, peer) = UnixStream::pair().unwrap();
            let (tx, _rx) = mpsc::sync_channel(2);
            let link = Link::new(local, 1, 0, tx).unwrap();
            let phase = AtomicU8::new(STARTING);
            let result = wait_for_relay(&socket, expected_uid, &mut child, &link, &phase);
            if result.is_err() {
                let _ = child.kill();
            }
            let _ = child.wait();
            drop(peer);
            let _ = fs::remove_file(&socket);
            assert_eq!(result.is_ok(), expected_uid == uid);
        }
        let task_tmp =
            PathBuf::from(std::env::var_os("TMPDIR").expect("task-owned TMPDIR required"));
        let socket = task_tmp.join(format!("brr-{}-actual.sock", std::process::id()));
        let other_socket = task_tmp.join(format!("brr-{}-other.sock", std::process::id()));
        let spawn_fixture = |path: &Path| {
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "system_worker::tests::relay_fixture",
                    "--nocapture",
                ])
                .env("BRIDGE_SYSTEM_TEST_RELAY_SOCKET", path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap()
        };
        let mut actual = spawn_fixture(&socket);
        let mut other = spawn_fixture(&other_socket);
        let (local, peer) = UnixStream::pair().unwrap();
        let (tx, _rx) = mpsc::sync_channel(2);
        let link = Link::new(local, 1, 0, tx).unwrap();
        let result = wait_for_relay(&socket, uid, &mut other, &link, &AtomicU8::new(STARTING));
        let _ = actual.kill();
        let _ = other.kill();
        let _ = actual.wait();
        let _ = other.wait();
        drop(peer);
        let _ = fs::remove_file(socket);
        let _ = fs::remove_file(other_socket);
        assert!(matches!(result, Err("relay identity mismatch")));
    }

    /// The remote sink forwards zero or a bounded reservation in the existing
    /// hook drain request with the note budget; one above the bound leaves
    /// every frame queued without asking the coordinator.
    #[test]
    fn remote_drain_forwards_bounded_reservation() {
        use bridge_core::dispatch::{Capabilities, Lifecycle};

        let (local, parent) = UnixStream::pair().unwrap();
        let (worker_tx, _worker_rx) = mpsc::sync_channel(2);
        let (parent_tx, parent_rx) = mpsc::sync_channel(2);
        let parent = Link::new(parent, 1, 2000, parent_tx).unwrap();
        let note = RecipientNote::new("owner line").unwrap();
        let sink = RemoteDelivery {
            recipient_note: Some(note.clone()),
            link: Link::new(local, 1, 0, worker_tx).unwrap(),
        };
        let attestation = Attestation::verified(
            NativeAddress::new("host", Harness::CLAUDE_CODE, "store", "session").unwrap(),
            "session",
            1,
            Lifecycle::Active,
            Capabilities {
                inject: true,
                message: false,
            },
            "proof",
        )
        .unwrap();
        let timing = DispatchTiming::default();
        let near_limit = MAX_HOOK_RESERVED_WIRE_BYTES - 1;
        for (reserving, expected) in [(None, 0), (Some(near_limit), near_limit)] {
            std::thread::scope(|scope| {
                let drain = scope.spawn(|| match reserving {
                    None => sink.drain_hook(&attestation, 1, &timing, true),
                    Some(reserved) => {
                        sink.drain_hook_reserving(&attestation, 1, &timing, true, reserved)
                    }
                });
                let Incoming::Request {
                    peer_uid: 2000,
                    request_id,
                    request:
                        Request::HookDrain {
                            binding,
                            tool_boundary: true,
                            reserved_wire_bytes,
                        },
                } = parent_rx.recv_timeout(Duration::from_secs(2)).unwrap()
                else {
                    panic!("expected one hook drain request");
                };
                assert_eq!(reserved_wire_bytes, expected);
                assert_eq!(binding.recipient_note_bytes, note.framed_bytes());
                assert_eq!(&binding.address, attestation.address());
                parent
                    .respond(
                        request_id,
                        Response::HookFrames {
                            source_uid: 0,
                            frames: Vec::new(),
                        },
                    )
                    .unwrap();
                assert!(matches!(
                    drain.join().unwrap(),
                    Ok(HookSelection::Frames(frames)) if frames.is_empty()
                ));
            });
        }
        for invalid in [MAX_HOOK_RESERVED_WIRE_BYTES + 1, usize::MAX] {
            assert!(matches!(
                sink.drain_hook_reserving(&attestation, 1, &timing, true, invalid),
                Ok(HookSelection::Idle)
            ));
        }
        assert!(parent_rx.try_recv().is_err());
        assert!(!sink.link.is_closed());
    }

    /// Plans may start only in ACTIVE while the coordinator link is live.
    #[test]
    fn pull_admission_tracks_worker_phase_and_link() {
        let (local, _peer) = UnixStream::pair().unwrap();
        let (tx, _rx) = mpsc::sync_channel(2);
        let link = Link::new(local, 1, 0, tx).unwrap();
        let phase = AtomicU8::new(PREPARED);
        for value in [PREPARED, STARTING, READY, ACTIVE, READY, STOPPING] {
            phase.store(value, Ordering::SeqCst);
            assert_eq!(pull_active(&phase, &link), value == ACTIVE);
        }
        phase.store(ACTIVE, Ordering::SeqCst);
        link.close();
        assert!(!pull_active(&phase, &link));
    }

    /// An invoking attempt with a matching manifest.
    fn synthetic_attempt() -> AttemptRecord {
        let manifest = "frozen payload".to_owned();
        AttemptRecord {
            fence: AttemptFence {
                attempt_seq: 1,
                recipient: "recipient".into(),
                endpoint_epoch: 1,
                manifest_hash: crate::server::sha256_hex(manifest.as_bytes()),
            },
            state: AttemptState::Invoking,
            requested_mode: bridge_core::Mode::Message,
            effective_mode: EffectiveMode::Message,
            actor: "actor".into(),
            proof_ref: "proof".into(),
            granted: "message".into(),
            members: vec![MemberRef {
                publisher: "publisher".into(),
                event_id: "event".into(),
                envelope_hash: "hash".into(),
            }],
            manifest,
            recipient_note: None,
            delivery_scope: None,
            deadline_ms: 1,
            lease_expires_ms: None,
            recheck_ms: None,
            duplicate_risk: false,
            created_ms: 0,
            accept_to_dispatch_ms: None,
            updated_ms: 0,
            note: None,
        }
    }

    /// A corrupted or unbounded manifest cannot reach a hook or message carrier.
    #[test]
    fn manifest_integrity_and_bounds() {
        let mut record = synthetic_attempt();
        assert!(valid_manifest(&record));
        record.manifest.push('!');
        assert!(!valid_manifest(&record));
        record.fence.manifest_hash = crate::server::sha256_hex(record.manifest.as_bytes());
        record.members.clear();
        assert!(!valid_manifest(&record));
        record.members.resize(
            33,
            MemberRef {
                publisher: "publisher".into(),
                event_id: "event".into(),
                envelope_hash: "hash".into(),
            },
        );
        assert!(!valid_manifest(&record));
        record.members.truncate(1);
        record.manifest = "x".repeat(bridge_core::framing::MAX_FRAMED_BYTES + 1);
        record.fence.manifest_hash = crate::server::sha256_hex(record.manifest.as_bytes());
        assert!(!valid_manifest(&record));
    }

    /// A remote sink of one session, its coordinator's link and requests.
    fn remote() -> (RemoteDelivery, Attestation, Link, mpsc::Receiver<Incoming>) {
        use bridge_core::dispatch::{Capabilities, Lifecycle};

        let (local, parent) = UnixStream::pair().unwrap();
        let (worker_tx, _) = mpsc::sync_channel(2);
        let (parent_tx, parent_rx) = mpsc::sync_channel(128);
        let sink = RemoteDelivery {
            recipient_note: None,
            link: Link::new(local, 1, 0, worker_tx).unwrap(),
        };
        let capabilities = Capabilities {
            inject: true,
            message: false,
        };
        let address = NativeAddress::new("host", Harness::CLAUDE_CODE, "store", "session");
        let attestation = Attestation::verified(
            address.unwrap(),
            "session",
            1,
            Lifecycle::Active,
            capabilities,
            "proof",
        );
        let parent = Link::new(parent, 1, 2000, parent_tx).unwrap();
        (sink, attestation.unwrap(), parent, parent_rx)
    }

    /// A coordinator that is a little late answers no hook, but costs the healthy
    /// worker nothing: the hook goes on in time and the late frame is returned.
    #[test]
    fn a_late_drain_answers_the_hook_and_returns_its_frames() {
        let (sink, attestation, parent, requests) = remote();
        let asked = Instant::now();
        let selection = sink.drain_hook(&attestation, 1, &DispatchTiming::default(), true);
        assert!(asked.elapsed() < Duration::from_millis(3_500));
        assert!(matches!(selection, Ok(HookSelection::Idle)));
        let Ok(Incoming::Request { request_id, .. }) = requests.try_recv() else {
            panic!("expected one hook drain request");
        };
        let record = synthetic_attempt();
        let fence = record.fence.clone();
        let frames = vec![HookFrame { ticket: 7, record }];
        let reply = Response::HookFrames {
            source_uid: 1000,
            frames,
        };
        parent.respond(request_id, reply).unwrap();
        let Ok(Incoming::Event {
            event:
                Event::LateOutcome {
                    source_uid: 1000,
                    ticket: 7,
                    fence: returned,
                    outcome: WireOutcome::DeferredKnownUnsent { .. },
                },
            ..
        }) = requests.recv_timeout(Duration::from_secs(2))
        else {
            panic!("expected the late frame back");
        };
        assert_eq!(returned, fence);
        assert!(!sink.link.is_closed());
    }

    /// More sessions than the link has call slots may bind at once: the rest
    /// wait, a hook goes on without frames, and the link stays up.
    #[test]
    fn a_full_call_table_keeps_the_link() {
        let (sink, attestation, parent, requests) = remote();
        std::thread::scope(|scope| {
            let bindings: Vec<_> = (0..80)
                .map(|_| scope.spawn(|| sink.observe_binding(&attestation, 1)))
                .collect();
            let mut open = Vec::new();
            while open.len() < 64 {
                let Ok(Incoming::Request { request_id, .. }) =
                    requests.recv_timeout(Duration::from_secs(5))
                else {
                    panic!("expected a binding");
                };
                open.push(request_id);
            }
            let drained = sink.drain_hook(&attestation, 1, &DispatchTiming::default(), true);
            assert!(matches!(drained, Ok(HookSelection::Idle)));
            for request_id in open {
                parent.respond(request_id, Response::Ok {}).unwrap();
            }
            for _ in 64..80 {
                let Ok(Incoming::Request { request_id, .. }) =
                    requests.recv_timeout(Duration::from_secs(5))
                else {
                    panic!("expected a waiting binding");
                };
                parent.respond(request_id, Response::Ok {}).unwrap();
            }
            for binding in bindings {
                assert!(binding.join().unwrap().is_ok());
            }
        });
        assert!(!sink.link.is_closed());
    }
}
