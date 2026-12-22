//! Read-only Bridge Pull diagnostics: would Pull work with this installation
//! and this configuration?
//!
//! The daemon configuration is read by the daemon's parser and the Pull file
//! by the daemon's loader ([`PullConfig::inspect`]). No producer is started
//! and nothing is written. No command, tool name, field or environment value
//! is reported.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use bridge_adapters::native_config::{NativeConfig, PullSettings};
use bridge_adapters::server::pull::{PullConfig, PullInspection, PullSummary};
use bridge_client::DaemonInfo;
use bridge_core::Harness;
use bridge_core::framing::hook_context_bytes;

use crate::config::{InterfacesConfig, read_secret};
use crate::install::verify_tree;
use crate::lifecycle::{Component, alive, managed_exe, read_record};

/// Longest OpenCode prompt timeout that leaves room in the 35 s an owner has to
/// answer a hand-off: the prompt waits for its context before the owner can
/// answer, and a late answer is an unknown outcome.
const MAX_OPENCODE_PROMPT_TIMEOUT_MS: u32 = 20_000;

/// Where the Pull checks report.
type Push<'a> = dyn FnMut(&str, &'static str, Value) + 'a;

/// What the other checks of one doctor run already know.
pub(super) struct Context<'a> {
    /// Installation home.
    pub home: Option<&'a Path>,
    /// Lifecycle state directory.
    pub state: Option<&'a Path>,
    /// The verified active release directory.
    pub release: Option<&'a Path>,
    /// The loaded interfaces configuration.
    pub interfaces: Option<&'a InterfacesConfig>,
}

/// Runs the Pull checks of the daemon configuration at `path`.
pub(super) fn checks(path: &Path, context: &Context<'_>, push: &mut Push<'_>) {
    let Ok(text) = std::fs::read_to_string(path) else {
        push(
            "pull.config",
            "not_verified",
            json!("daemon configuration unreadable"),
        );
        return;
    };
    let document = toml::from_str::<toml::Value>(&text).ok();
    let settings: Option<PullSettings> = match NativeConfig::parse(&text) {
        Ok(config) => config.pull,
        // Without a `pull` key the other daemon configuration checks speak.
        Err(_) if document.as_ref().is_some_and(|d| d.get("pull").is_none()) => None,
        // The parser's detail never quotes values.
        Err(error) => {
            push(
                "pull.config",
                "fail",
                json!({"reason": error, "file": "daemon configuration"}),
            );
            return;
        }
    };
    let text_of = |value: Option<&toml::Value>| value?.as_str().map(PathBuf::from);
    let core_socket = text_of(document.as_ref().and_then(|d| d.get("socket")));
    let daemon = daemon_info(context.interfaces, core_socket.as_deref());
    let Some(settings) = settings else {
        push(
            "pull.config",
            "not_configured",
            json!("no [pull] table: Pull is off"),
        );
        // A daemon started before the table was removed still has Pull on.
        if let Ok(Some(DaemonInfo {
            pull: Some(state), ..
        })) = &daemon
            && state != "off"
        {
            state_check(&daemon, Some("off"), push);
        }
        return;
    };
    // The daemon runs as the owner of its private channel directory.
    let channel = text_of(
        document
            .as_ref()
            .and_then(|d| d.get("adapters"))
            .and_then(|adapters| adapters.get("channel")),
    );
    let uid = channel
        .as_deref()
        .and_then(Path::parent)
        .and_then(|directory| std::fs::metadata(directory).ok())
        .map(|metadata| metadata.uid())
        .map_or_else(crate::config::own_uid, Ok);
    let Ok(uid) = uid else {
        push("pull.config", "not_verified", json!("daemon user unknown"));
        return;
    };
    let inspection = PullConfig::inspect(&settings.config, uid);
    config_check(&inspection, uid, push);
    if let Some(summary) = &inspection.summary {
        producer_checks(summary, &inspection, push);
        let system = matches!(&daemon, Ok(Some(info)) if info.system == Some(true));
        budget_check(summary, system, push);
    }
    build_check(context, &daemon, push);
    let expected = inspection.summary.as_ref().map(expected_state);
    state_check(&daemon, expected, push);
}

/// `pull.config`: the loader's verdict and the effective summary.
fn config_check(inspection: &PullInspection, uid: u32, push: &mut Push<'_>) {
    if let Err(reason) = inspection.verdict {
        push(
            "pull.config",
            "fail",
            json!({"reason": reason, "checked_as_uid": uid,
                   "note": "refused as pull_config_invalid: a standalone daemon does not start with this file; an account of the Linux system service runs Push with Pull off"}),
        );
        return;
    }
    let Some(summary) = &inspection.summary else {
        push(
            "pull.config",
            "not_verified",
            json!("the file changed while it was read; run doctor again"),
        );
        return;
    };
    let inert = expected_state(summary) == "off"
        || summary.events.is_empty()
        || summary.producers.is_empty();
    push(
        "pull.config",
        if inert { "warn" } else { "ok" },
        json!({"deliver_generations": summary.deliver,
        "shadow_generations": summary.shadow,
        "events": summary.events.iter().map(|e| format!("{}/{}", e.harness, e.event)).collect::<Vec<_>>(),
        "producers": summary.producers.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
        "checked_as_uid": uid,
        "note": if inert {
            "valid, but no hook can get a plan: it needs a generation, a harness event and an enabled producer"
        } else {
            "the file as it is now; a running daemon keeps what it loaded at start. Host hook commands (--pull-gen) and host timeouts are not read"
        }}),
    );
}

/// `pull.producer.<name>`: its effective settings and command trust.
fn producer_checks(summary: &PullSummary, inspection: &PullInspection, push: &mut Push<'_>) {
    for producer in &summary.producers {
        let mut trusted = true;
        let executables: serde_json::Map<String, Value> = inspection
            .executables
            .iter()
            .filter(|entry| entry.producer == producer.name)
            .map(|entry| {
                trusted &= entry.problem.is_none();
                (
                    entry.harness.clone(),
                    json!(entry.problem.unwrap_or("trusted")),
                )
            })
            .collect();
        push(
            &format!("pull.producer.{}", producer.name),
            if trusted { "ok" } else { "fail" },
            json!({"harnesses": producer.harnesses, "events": producer.events,
                   "deadline_ms": producer.deadline_ms, "max_bytes": producer.max_bytes,
                   "cookie": if summary.deliver.is_empty() {
                       "never stored: no deliver generation"
                   } else {
                       "a deliver plan stores the cookie the producer returns"
                   },
                   "executable": executables,
                   "note": "checked, not run"}),
        );
    }
}

/// `pull.budget`: whether the producers fit inside each host hook timeout and
/// their items inside one hook reply. The tighter time limit of a system account
/// counts only when the daemon reported that it is one (`system`); it is always
/// shown. It also warns when an OpenCode prompt may wait longer than
/// [`MAX_OPENCODE_PROMPT_TIMEOUT_MS`].
fn budget_check(summary: &PullSummary, system: bool, push: &mut Push<'_>) {
    let mut warned = false;
    let events: Vec<Value> = summary
        .events
        .iter()
        .map(|budget| {
            let planned: Vec<_> = summary
                .producers
                .iter()
                .filter(|p| {
                    p.harnesses.contains(&budget.harness) && p.events.contains(&budget.event)
                })
                .collect();
            let cut_by = |limit_ms| -> Vec<&str> {
                planned
                    .iter()
                    .filter(|p| p.deadline_ms > limit_ms)
                    .map(|p| p.name.as_str())
                    .collect()
            };
            let cut = cut_by(budget.producer_ms);
            let system_cut = cut_by(budget.system_producer_ms);
            // Less left for producers than Bridge keeps for itself.
            let small = !planned.is_empty() && budget.producer_ms < budget.reserved_ms;
            // A blank line of 2 bytes parts two items; one item per producer at least.
            let item_bytes = planned.iter().map(|p| p.max_bytes as usize).sum::<usize>()
                + 2 * planned.len().saturating_sub(1);
            let limit = Harness::parse(&budget.harness)
                .ok()
                .and_then(hook_context_bytes);
            let over = limit.is_some_and(|limit| item_bytes > limit);
            let slow_prompt = !planned.is_empty()
                && budget.harness == Harness::OPENCODE.as_str()
                && budget.event == "UserPromptSubmit"
                && budget.host_timeout_ms > MAX_OPENCODE_PROMPT_TIMEOUT_MS;
            warned |= small
                || over
                || slow_prompt
                || !cut.is_empty()
                || (system && !system_cut.is_empty());
            json!({"harness": budget.harness, "event": budget.event,
                   "host_timeout_ms": budget.host_timeout_ms, "reserved_ms": budget.reserved_ms,
                   "producer_ms": budget.producer_ms,
                   "system_producer_ms": budget.system_producer_ms, "deadline_cut": cut,
                   "system_deadline_cut": system_cut, "very_small": small,
                   "item_bytes": item_bytes, "context_bytes": limit, "items_over_context": over,
                   "prompt_over_owner_exchange": slow_prompt})
        })
        .collect();
    push(
        "pull.budget",
        if warned { "warn" } else { "ok" },
        json!({"events": events, "system_account": system,
               "note": "producer_ms is an upper bound: admission time is taken from it too. An account of the Linux system service gets system_producer_ms and system_deadline_cut instead; the status considers them only when the running daemon reports that it is one (system_account). For a cut deadline or very_small raise the host hook timeout and host_timeout_ms together, or lower deadline_ms. item_bytes is the sum of max_bytes with one separator between producers; for items_over_context lower max_bytes, or a producer that does not fit the reply is dropped whole. For prompt_over_owner_exchange keep the OpenCode UserPromptSubmit timeout and inject.timeoutMs at 20000 or less: an owner that delivers a prompt waits for it and has 35 s to answer"}),
    );
}

/// `pull.build`: the hook's and the daemon's release identity.
fn build_check(
    context: &Context<'_>,
    daemon: &Result<Option<DaemonInfo>, String>,
    push: &mut Push<'_>,
) {
    let hook = context
        .release
        .and_then(|release| verify_tree(release).ok())
        .map(|manifest| manifest.release_id());
    let reported = daemon
        .as_ref()
        .ok()
        .and_then(|info| info.as_ref()?.build.clone())
        .map(|build| (build, "reported by the running daemon"));
    let running = reported.or_else(|| {
        recorded_build(context).map(|build| (build, "release of the recorded core process"))
    });
    let (Some(hook), Some((build, source))) = (&hook, &running) else {
        let reason = if hook.is_none() {
            "no verified active release: pass --home of the installation whose bridge-hook the hosts run"
        } else {
            match daemon {
                Err(reason) => reason.as_str(),
                Ok(_) => {
                    "the daemon reports no build and --state records no running core from this installation"
                }
            }
        };
        push(
            "pull.build",
            "not_verified",
            json!({"hook": hook, "daemon": running.as_ref().map(|r| &r.0), "reason": reason}),
        );
        return;
    };
    let (status, note) = if hook != build {
        (
            "fail",
            "bridge-hook and the daemon are different builds, which is unsupported: restart the daemon from the active release",
        )
    } else if build.ends_with("+dev") {
        (
            "not_verified",
            "unlabelled dev builds cannot be told apart: package with a build label",
        )
    } else {
        (
            "ok",
            "assumes the host hooks run bridge-hook of the active release",
        )
    };
    push(
        "pull.build",
        status,
        json!({"hook": hook, "daemon": build, "daemon_source": source, "note": note}),
    );
}

/// The release the recorded, live core process was started from.
fn recorded_build(context: &Context<'_>) -> Option<String> {
    let record = read_record(context.state?, Component::Core)
        .ok()?
        .filter(alive)?;
    if !managed_exe(context.home?, Component::Core, &record.exe) {
        return None;
    }
    let release = record.exe.parent()?.parent()?;
    Some(verify_tree(release).ok()?.release_id())
}

/// The Pull state a daemon that loaded `summary` reports.
fn expected_state(summary: &PullSummary) -> &'static str {
    if !summary.deliver.is_empty() {
        "deliver"
    } else if !summary.shadow.is_empty() {
        "shadow"
    } else {
        "off"
    }
}

/// `pull.state`: what the running daemon says Pull does.
fn state_check(
    daemon: &Result<Option<DaemonInfo>, String>,
    expected: Option<&str>,
    push: &mut Push<'_>,
) {
    let reported = match daemon {
        Ok(info) => info
            .as_ref()
            .and_then(|info| info.pull.as_deref())
            .ok_or("the daemon reports no Pull state"),
        Err(reason) => Err(reason.as_str()),
    };
    let state = match reported {
        Ok(state @ ("off" | "shadow" | "deliver" | "store_unavailable")) => state,
        Ok(_) => {
            push(
                "pull.state",
                "not_verified",
                json!({"state": "unknown", "reason": "the daemon reports a state this doctor does not know"}),
            );
            return;
        }
        Err(reason) => {
            push(
                "pull.state",
                "not_verified",
                json!({"state": "unknown", "reason": reason}),
            );
            return;
        }
    };
    let (status, note) = if state == "store_unavailable" {
        (
            "fail",
            "the daemon could not record its Pull run and serves Push with Pull off: repair the store, then restart it",
        )
    } else if expected == Some(state) {
        ("ok", "the running daemon matches the file")
    } else {
        (
            "warn",
            "the running daemon differs from the file: restart it to load the current configuration",
        )
    };
    push(
        "pull.state",
        status,
        json!({"state": state, "expected": expected, "note": note}),
    );
}

/// What the daemon at `core_socket` reports about itself, through the
/// operator's read-only counts request.
///
/// # Errors
///
/// Why it could not be asked.
fn daemon_info(
    interfaces: Option<&InterfacesConfig>,
    core_socket: Option<&Path>,
) -> Result<Option<DaemonInfo>, String> {
    let interfaces = interfaces.ok_or("no usable --config: the daemon cannot be asked")?;
    let operator = interfaces
        .operator
        .as_ref()
        .ok_or("no [operator] section: the daemon cannot be asked")?;
    if core_socket != Some(interfaces.core_socket.as_path()) {
        return Err("--config and --daemon-config name different core sockets".into());
    }
    let token = read_secret(&operator.token_file)
        .map_err(|_| "the operator token is unusable (see secret.operator)")?;
    bridge_client::BridgeClient::connect(&interfaces.core_socket)
        .map_err(|_| "no running daemon answers on the core socket")?
        .counts_report(&token)
        .map(|(_, daemon)| daemon)
        .map_err(|_| "the running daemon refused the operator counts request".into())
}

#[cfg(test)]
mod tests {
    //! Budget warnings that need no installed producer.

    use bridge_adapters::server::pull::{PullEventBudget, PullProducerSummary, PullSummary};

    use super::budget_check;

    /// An OpenCode prompt may wait for its producers inside the owner exchange
    /// that delivers it, so a long prompt timeout warns; other harnesses and the
    /// tool result of OpenCode do not.
    #[test]
    fn a_long_opencode_prompt_timeout_warns() {
        for (harness, event, host_timeout_ms, expected) in [
            ("opencode", "UserPromptSubmit", 20_000, "ok"),
            ("opencode", "UserPromptSubmit", 20_001, "warn"),
            ("opencode", "PostToolUse", 60_000, "ok"),
            ("claude-code", "UserPromptSubmit", 60_000, "ok"),
        ] {
            let summary = PullSummary {
                deliver: vec![1],
                shadow: Vec::new(),
                events: vec![PullEventBudget {
                    harness: harness.into(),
                    event,
                    host_timeout_ms,
                    reserved_ms: 1_500,
                    producer_ms: host_timeout_ms - 1_500,
                    system_producer_ms: host_timeout_ms - 1_500,
                }],
                producers: vec![PullProducerSummary {
                    name: "memory".into(),
                    harnesses: vec![harness.into()],
                    events: vec![event],
                    deadline_ms: 1_000,
                    max_bytes: 1_000,
                }],
            };
            let mut seen = Vec::new();
            budget_check(&summary, false, &mut |name, status, detail| {
                seen.push((name.to_owned(), status, detail));
            });
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].1, expected, "{harness} {event} {host_timeout_ms}");
            assert_eq!(
                seen[0].2["events"][0]["prompt_over_owner_exchange"],
                expected == "warn"
            );
        }
    }
}
