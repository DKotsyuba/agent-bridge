//! Generic immutable event intent and custody DTOs; no SDK business outbox.
pub use bridge_protocol::{
    Destination, EventReceipt, FrozenDestination, Metadata, Mode, PUBLICATION_TTL_CAPABILITY,
    Payload, Policy, PublishParams, PublishResult, RetireDeliveryScopeParams, RetireReceipt,
    RetireResult, RetirementAction, TERMINAL_CUSTODY_STATES_CAPABILITY,
    URGENT_PUBLICATION_CAPABILITY,
};
