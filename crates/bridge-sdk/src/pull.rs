//! Opt-in Pull v1 producer surface, re-exported from [`bridge_protocol::pull`].
//!
//! The DTOs, strict codec and the std-only single-event `serve_once`/`serve_stdio`
//! helper live in `bridge-protocol`, so a protocol-only producer needs no SDK
//! transport dependency; this module only gives SDK users the same items. The
//! request grants no authority; in `shadow` mode the handler must have no side
//! effects. See the Pull v1 contract in `bridge-protocol`'s `docs/pull-v1.md`.

pub use bridge_protocol::pull::*;
