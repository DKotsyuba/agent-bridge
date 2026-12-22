//! Payload-free MESSAGE delivery timings, using stable route and receipt categories.

use std::time::Instant;

use bridge_core::dispatch::{AttemptRecord, Outcome};
use bridge_core::service::{current_unix_millis, log_event};

/// Source-side timings carried with the frozen attempt for diagnostics.
#[derive(Clone, Copy)]
pub(crate) struct Dispatch {
    /// Reservation start in Unix epoch milliseconds.
    created_ms: u64,
    /// Elapsed milliseconds from head acceptance to reservation.
    accept_to_dispatch_ms: Option<u64>,
}

impl From<&AttemptRecord> for Dispatch {
    /// Copies the timings without retaining event, session or attempt identity.
    fn from(attempt: &AttemptRecord) -> Self {
        Self {
            created_ms: attempt.created_ms,
            accept_to_dispatch_ms: attempt.accept_to_dispatch_ms,
        }
    }
}

/// A successful native write and its previous dispatch phases.
#[derive(Clone, Copy)]
pub(crate) struct Write {
    /// Static route category.
    route: &'static str,
    /// Monotonic observation of the completed write.
    at: Instant,
    /// Elapsed milliseconds from reservation to write, when driven by custody.
    dispatch_to_write_ms: Option<u64>,
    /// Elapsed milliseconds from head acceptance to reservation.
    accept_to_dispatch_ms: Option<u64>,
}

/// Marks write completion without performing log I/O before reading the receipt.
pub(crate) fn write(route: &'static str, dispatch: Option<Dispatch>) -> Write {
    Write {
        route,
        at: Instant::now(),
        dispatch_to_write_ms: dispatch
            .map(|start| current_unix_millis().saturating_sub(start.created_ms)),
        accept_to_dispatch_ms: dispatch.and_then(|start| start.accept_to_dispatch_ms),
    }
}

impl Write {
    /// Reports elapsed time until the classified post-write result.
    pub(crate) fn receipt(self, outcome: &Outcome) {
        let kind = match outcome {
            Outcome::NativeAccepted { .. } => "native_accepted",
            Outcome::ContextObserved { .. } => "context_observed",
            Outcome::NativeHeld { .. } => "native_held",
            Outcome::WrittenNoReceipt { .. } => "written_no_receipt",
            Outcome::OutcomeUnknown { .. } => "unknown",
            Outcome::KnownUnsent { .. } | Outcome::DeferredKnownUnsent { .. } => "known_unsent",
            Outcome::PermanentRefusal { .. } => "refused",
            Outcome::HookSubmitted { .. } => "stdin_written",
            _ => return,
        };
        self.receipt_kind(kind);
    }

    /// Logs measured phases without including evidence text or an identifier.
    pub(crate) fn receipt_kind(self, kind: &str) {
        let elapsed = self.at.elapsed().as_millis().to_string();
        let queue = self.accept_to_dispatch_ms.map(|ms| ms.to_string());
        let setup = self.dispatch_to_write_ms.map(|ms| ms.to_string());
        let mut fields = vec![
            ("route", self.route),
            ("receipt_kind", kind),
            ("write_to_receipt_ms", elapsed.as_str()),
        ];
        if let Some(ms) = &queue {
            fields.push(("accept_to_dispatch_ms", ms));
        }
        if let Some(ms) = &setup {
            fields.push(("dispatch_to_write_ms", ms));
        }
        log_event("info", "message_delivery_timing", &fields);
    }
}
