//! Single integration-test binary: each module is a former `tests/*.rs` crate.
//! One binary links dependencies once; nextest still runs every test in its own process.

#[path = "../attempt_binding.rs"]
mod attempt_binding;
#[path = "../channel_capacity.rs"]
mod channel_capacity;
#[path = "../child_guard.rs"]
mod child_guard;
#[path = "../common/mod.rs"]
mod common;
#[path = "../hook_load.rs"]
mod hook_load;
#[path = "../hook_token.rs"]
mod hook_token;
#[path = "../native.rs"]
mod native;
#[path = "../native_mcp.rs"]
mod native_mcp;
#[path = "../observations.rs"]
mod observations;
#[path = "../opencode_inject.rs"]
mod opencode_inject;
#[path = "../owner.rs"]
mod owner;
#[path = "../producer.rs"]
mod producer;
#[path = "../producer_ingress.rs"]
mod producer_ingress;
#[path = "../pull_joint.rs"]
mod pull_joint;
#[path = "../qualify_codex.rs"]
mod qualify_codex;
#[path = "../supervised.rs"]
mod supervised;
#[path = "../system_deliver.rs"]
mod system_deliver;
#[path = "../system_faults.rs"]
mod system_faults;
#[path = "../system_multi_uid.rs"]
mod system_multi_uid;
#[path = "../system_owner.rs"]
mod system_owner;
