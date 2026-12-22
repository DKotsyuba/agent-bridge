//! MESSAGE delivery through the already-live native owner only, for OpenCode
//! and for every profile-only harness (one Bridge ships no carrier code for).
//! Native HTTP and inference remain owned by the launcher. No guessed port,
//! independent scheduler, database write or alternate route is introduced.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use bridge_core::dispatch::{AttemptRecord, Attestation, DispatchCarrier, Outcome};
use bridge_core::{Harness, NativeAddress};

use crate::registry::{RecipientBinding, Registry};
use crate::server::lock_registry;

/// Routes a registered OpenCode or profile-only session to the current exact
/// direct-parent owner. Absence or failure holds; no fallback can create another
/// native turn.
pub struct OwnerOnlyCarrier {
    /// Shared protected lifecycle/epoch registry; never locked across owner I/O.
    registry: Arc<Mutex<Registry>>,
    /// Source UID for a coordinated hand-off, absent for standalone delivery.
    source_uid: Option<u32>,
    /// Whether an owner that advertises active input may take urgent messages
    /// for a running recipient. Off unless [`Self::with_active_input`] is used.
    active_input: bool,
}

impl OwnerOnlyCarrier {
    /// Shares the daemon's existing registry without starting a process or task.
    pub fn new(registry: Arc<Mutex<Registry>>) -> Self {
        Self {
            registry,
            source_uid: None,
            active_input: false,
        }
    }

    /// Honors owners that advertise active input ([`crate::owner::FEATURES`]).
    /// Without this call every request keeps the plain wake-only form.
    pub fn with_active_input(mut self) -> Self {
        self.active_input = true;
        self
    }

    /// Sends one frozen attempt with source-qualified native correlation.
    #[cfg(target_os = "linux")]
    pub(crate) fn send_scoped(&mut self, source_uid: u32, attempt: &AttemptRecord) -> Outcome {
        self.source_uid = Some(source_uid);
        let outcome = self.send(attempt);
        self.source_uid = None;
        outcome
    }

    /// Revalidates current process/store/executable facts outside the registry
    /// lock, verifies the live direct-parent owner and closes selection with a
    /// locked snapshot equality check. Every failure precedes native input. The
    /// last value tells whether that owner accepts active input.
    fn route(
        &self,
        recipient: &NativeAddress,
    ) -> Result<(Attestation, RecipientBinding, PathBuf, bool), String> {
        if recipient.harness != Harness::OPENCODE && recipient.harness.is_built_in() {
            return Err("not an OpenCode or profile-only recipient".into());
        }
        crate::registry::refresh_stale(&self.registry);
        let candidate = lock_registry(&self.registry).message_candidate(recipient)?;
        let (attestation, binding) = candidate.validate()?;
        let socket = crate::owner::locate(
            &self.registry,
            binding.harness,
            binding.peer_incarnation.as_ref(),
        )?
        .ok_or("the recipient has no supported native owner")?;
        let active_input = self.active_input
            && crate::owner::accepts_active_input(
                binding.harness,
                binding.peer_incarnation.as_ref(),
            )?;
        lock_registry(&self.registry).message_current(&candidate)?;
        Ok((attestation, binding, socket, active_input))
    }
}

impl DispatchCarrier for OwnerOnlyCarrier {
    /// Attests only a genuine registered actor and a positively proven
    /// owner route, while positively idle or, for an owner that accepts active
    /// input, while active. Busy/unknown/permission states otherwise hold
    /// before reserving an attempt; an epoch race at send is a zero-effect deferral.
    fn attest(&mut self, recipient: &NativeAddress) -> Result<Attestation, String> {
        let (attestation, _, _, active_input) = self.route(recipient)?;
        crate::owner::attest(attestation, active_input)
    }

    /// Hands the frozen manifest once to the same epoch while positively idle,
    /// or active for an active-input attempt.
    /// Only a correlated `<harness>_input` receipt proves durable native admission;
    /// post-write uncertainty is retained and never retried or rerouted here.
    fn send(&mut self, attempt: &AttemptRecord) -> Outcome {
        let address = match NativeAddress::parse(&attempt.fence.recipient) {
            Ok(address) => address,
            Err(_) => {
                return Outcome::KnownUnsent {
                    evidence: "invalid owner-route recipient".into(),
                };
            }
        };
        let (attestation, binding, socket, active_input) = match self.route(&address) {
            Ok(route) => route,
            Err(reason) => {
                return Outcome::DeferredKnownUnsent {
                    evidence: format!("native owner route not proven: {reason}"),
                };
            }
        };
        if binding.epoch != attempt.fence.endpoint_epoch
            || !crate::owner::admits(attempt, attestation.lifecycle(), active_input)
        {
            return Outcome::DeferredKnownUnsent {
                evidence: "epoch or idle lifecycle changed before the owner handoff".into(),
            };
        }
        let suffix = crate::registry::prefix_within(&attempt.fence.manifest_hash, 16);
        let call_id = match self.source_uid {
            Some(uid) => format!("agent-bridge-{uid}-{}-{suffix}", attempt.fence.attempt_seq),
            None => format!("agent-bridge-{}-{suffix}", attempt.fence.attempt_seq),
        };
        crate::owner::deliver(
            &self.registry,
            &socket,
            binding.harness,
            binding.peer_incarnation.as_ref(),
            address.harness,
            &crate::owner::Handoff::new(
                attempt,
                &address.native_session_id,
                &call_id,
                &attempt.recipient_text(),
                active_input,
            ),
        )
    }
}
