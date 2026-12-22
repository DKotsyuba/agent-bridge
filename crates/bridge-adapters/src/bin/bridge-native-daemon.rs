//! Bridge daemon with native adapters: the core service, the Codex and
//! Claude message carriers, and the adapter channel for hooks and root
//! caller attestation.
//!
//! Usage: `bridge-native-daemon <config.toml>`. The file is the core
//! configuration (database, socket, limits, grants) plus an `[adapters]`
//! table: `channel` (socket path inside a private 0700 directory),
//! `sandbox` (confinement launcher, default `/usr/bin/sandbox-exec`) and
//! the registry fields (`host_id`, `harnesses`, optional `intermediates`,
//! `max_call_age_ms`). The `harnesses` policies name the harness products served,
//! their address namespace and capabilities; no store path or harness
//! executable is declared. Legacy `profiles` still load as migration input, one
//! `legacy_profile_migrated` log line per entry, and authorize nothing; a legacy
//! `owner_relays` table is ignored with one `legacy_owner_relays_ignored` log line.
//! A missing confinement launcher disables only the legacy Codex queue helper.
//! Genuine native-owner and qualified application routes keep their own independent
//! admission checks; a missing or invalid owner never enables helper fallback. `Registry::new` hashes every configured relay and
//! audience executable once before returning (the daemon then reports the counts via
//! the idempotent `Registry::warm_digests`), so no hook request
//! reads a whole executable under the registry lock; startup takes about
//! one streamed read of those files (about 1.6 s per 246 MB optimized, far
//! longer unoptimized) and logs `executable_digests_warmed` with the cached,
//! skipped and unqualified counts (a warning when either of the last two is
//! non-zero: a file is missing, unreadable or changing, or its real hash is
//! not the configured digest; counts only, no paths or contents). Serving never
//! hashes: while running, the
//! main loop notices about twice a second that a configured file's identity
//! changed (an application update) and hashes it on a background thread
//! outside the registry lock, so an update that leaves the approved bytes
//! unchanged qualifies again with no restart; until then the new identity is
//! refused before any state changes. A different digest is cached once and stays
//! refused (update its configured digest and restart).
//!
//! An optional `[pull]` table (`config = "<absolute canonical path>"`) enables
//! opt-in Pull on the adapter channel; that file is loaded, validated and its
//! commands checked before anything starts (see [`bridge_adapters::server::pull`]).
//!
//! Optional `[[producer_ingress]]` entries are off when absent. Each serves
//! one other local account the narrow producer surface of
//! [`bridge_adapters::ingress`].
//!
//! - The entries are validated before anything starts.
//! - All of them are bound and verified before the service starts. A refused
//!   entry stops the daemon before the service starts or anything is served,
//!   and removes every ingress socket bound so far.
//! - They begin serving together once the channel runs.
//!
//! SIGTERM/SIGINT and a failure after the service started take the same stop
//! path:
//!
//! 1. Fence new service work.
//! 2. Signal every ingress: no new connection, no service access, and idle or
//!    partial readers closed.
//! 3. Stop the channel without waiting for the ingresses.
//! 4. Give the ingresses one shared drain budget.
//! 5. End the background refresh and drain the service.

use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bridge_adapters::claude::{ClaudeLaterCarrier, ClaudeTiming};
use bridge_adapters::codex::{CodexQueueCarrier, DEFAULT_HELPER_TIMEOUT};
use bridge_adapters::ingress::{self, ProducerIngress};
use bridge_adapters::native_config::NativeConfig;
use bridge_adapters::registry::LEGACY_OWNER_RELAYS_PREFIX;
use bridge_adapters::server::{ChannelServer, Custody, LateCustody, private_directory};
use bridge_adapters::{Registry, refresh_executables, stop_executable_refresh};
use bridge_core::Running;
use bridge_core::dispatch::DispatchTiming;
use bridge_core::service::{self};
use signal_hook::consts::{SIGINT, SIGTERM};

/// Logs a startup failure and returns the failure code.
fn fail(event: &str, detail: &str) -> ExitCode {
    service::log_event("error", event, &[("detail", detail)]);
    ExitCode::FAILURE
}

/// The single stop path, for a signal and for a failure after the service
/// started.
///
/// 1. Fence new service work at once.
/// 2. Signal every ingress before waiting for any. Each stops accepting,
///    releases the service and closes its idle or partial readers.
/// 3. Stop the channel without waiting for the ingresses.
/// 4. Finish the ingresses within one drain budget that started at the
///    signal.
/// 5. End the background refresh and join the service, which logs
///    `drain_skipped` only if something still shares it.
fn stop_serving(
    running: Arc<Running>,
    channel: Option<ChannelServer>,
    ingresses: Vec<ProducerIngress>,
    registry: &Arc<Mutex<Registry>>,
) {
    running.shutdown();
    for ingress in &ingresses {
        ingress.signal_stop();
    }
    let deadline = Instant::now() + ingress::DRAIN_TIMEOUT;
    if let Some(channel) = channel {
        channel.stop();
    }
    for ingress in ingresses {
        ingress.finish_stop(deadline);
    }
    stop_executable_refresh(registry);
    match Arc::try_unwrap(running) {
        Ok(running) => running.join(),
        Err(_) => service::log_event(
            "warn",
            "drain_skipped",
            &[("reason", "service still shared")],
        ),
    }
}

/// Counts or disposes exact operator-confirmed retirements using the configured store.
fn retire_backlog(arguments: &[String]) -> ExitCode {
    let (apply, arguments) = match arguments {
        [flag, rest @ ..] if flag == "--apply" => (true, rest),
        _ => (false, arguments),
    };
    let [config, addresses @ ..] = arguments else {
        return fail(
            "retirement_usage",
            "usage: --retire-backlog [--apply] <config.toml> <recipient>...",
        );
    };
    if addresses.is_empty() {
        return fail(
            "retirement_usage",
            "supply exact, independently confirmed retired addresses",
        );
    }
    let Ok(recipients) = addresses
        .iter()
        .map(|address| bridge_core::NativeAddress::parse(address))
        .collect::<Result<Vec<_>, _>>()
    else {
        return fail(
            "retirement_address_invalid",
            "expected canonical native recipient addresses",
        );
    };
    let Ok(config) = std::fs::read_to_string(config) else {
        return fail("config_read_failed", "configuration unreadable");
    };
    let config = match NativeConfig::parse(&config) {
        Ok(config) => config,
        Err(detail) => return fail("config_parse_failed", detail),
    };
    let preview = bridge_core::Storage::preview_retired_backlog(&config.core.database, &recipients);
    let Ok(count) = preview else {
        return fail(
            "retirement_preview_failed",
            "could not read the configured custody database",
        );
    };
    if !apply {
        println!("eligible={count} applied=0");
        return ExitCode::SUCCESS;
    }
    let result = service::apply_retired_backlog_offline(
        &config.core,
        &recipients,
        service::current_unix_millis(),
    );
    match result {
        Ok(applied) => {
            println!("eligible={count} applied={applied}");
            ExitCode::SUCCESS
        }
        Err(_) => fail(
            "retirement_apply_failed",
            "retirement requires stopped writers and a current-schema database",
        ),
    }
}

/// Loads the configuration, starts everything and waits for a signal.
fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments
        .first()
        .is_some_and(|arg| arg == "--retire-backlog")
    {
        return retire_backlog(&arguments[1..]);
    }
    #[cfg(target_os = "linux")]
    if arguments.first().is_some_and(|arg| arg == "--system") {
        return bridge_adapters::system::run_system(&arguments[1..]);
    }
    #[cfg(target_os = "linux")]
    if arguments
        .first()
        .is_some_and(|arg| arg == "--system-worker")
    {
        return bridge_adapters::system::run_worker(&arguments[1..]);
    }
    let Some(path) = arguments.first() else {
        eprintln!("usage: bridge-native-daemon <config.toml>");
        return ExitCode::FAILURE;
    };
    let Ok(text) = std::fs::read_to_string(path) else {
        return fail("config_read_failed", "configuration unreadable");
    };
    // The parse error can quote a grant token; it is withheld.
    let config = match NativeConfig::parse(&text) {
        Ok(config) => config,
        Err(detail) => return fail("config_parse_failed", detail),
    };
    // Checked before anything is bound or started; off when the table is absent.
    if let Err(detail) = ingress::validate(
        &config.producer_ingress,
        &config.core,
        &config.adapters.channel,
    ) {
        return fail("producer_ingress_invalid", detail);
    }
    let ingress_entries = config.producer_ingress;
    let pull_settings = config.pull;
    let Some(directory) = config.adapters.channel.parent() else {
        return fail("channel_invalid", "channel socket has no directory");
    };
    let owner = match private_directory(directory) {
        Ok(owner) => owner,
        Err(error) => return fail("channel_directory_refused", &error.to_string()),
    };
    // Opt-in Pull: off without `[pull]`; a named configuration must be trusted
    // and valid before anything starts.
    let pull = match pull_settings {
        None => None,
        Some(settings) => {
            match bridge_adapters::server::pull::PullConfig::load(&settings.config, owner) {
                Ok(pull) => Some(pull),
                Err(detail) => return fail("pull_config_invalid", detail),
            }
        }
    };
    let mut registry = match Registry::new(config.adapters.registry, owner) {
        Ok(registry) => registry,
        Err(error) => return fail("registry_invalid", &error),
    };
    // A legacy profile note keeps its established `legacy_profile_migrated` event;
    // the ignored legacy owner_relays table has its own distinct event.
    for note in registry.migration_notes() {
        match note.strip_prefix(LEGACY_OWNER_RELAYS_PREFIX) {
            Some(text) => {
                service::log_event("warn", "legacy_owner_relays_ignored", &[("note", text)])
            }
            None => service::log_event("warn", "legacy_profile_migrated", &[("note", note)]),
        }
    }
    if !config.adapters.sandbox.is_file() {
        service::log_event(
            "warn",
            "codex_helper_unsupported",
            &[("reason", "no confinement launcher")],
        );
    }
    // `Registry::new` already hashed the configured executables before
    // anything is served; this idempotent call re-reads nothing and only
    // reports the counts.
    let (cached, skipped) = registry.warm_digests();
    let unqualified = registry.unqualified_executables();
    // Counts only, never paths, digests or file contents. A warning means
    // some configured route cannot attest until the files or the
    // configured digests are fixed and the daemon is restarted.
    service::log_event(
        if skipped > 0 || unqualified > 0 {
            "warn"
        } else {
            "info"
        },
        "executable_digests_warmed",
        &[
            ("cached", &cached.to_string()),
            ("skipped", &skipped.to_string()),
            ("unqualified", &unqualified.to_string()),
        ],
    );
    let registry = Arc::new(Mutex::new(registry));
    let late = Arc::new(LateCustody::default());
    let claude = match ClaudeLaterCarrier::new(
        Arc::clone(&registry),
        Arc::clone(&late) as Arc<dyn Custody>,
        ClaudeTiming::default(),
    ) {
        Ok(carrier) => carrier.with_active_input(),
        Err(error) => return fail("carrier_start_failed", &error.to_string()),
    };
    let codex = CodexQueueCarrier::new(
        Arc::clone(&registry),
        config.adapters.sandbox.clone(),
        DEFAULT_HELPER_TIMEOUT,
    )
    .with_active_input()
    .with_desktop_directory(config.adapters.channel.parent().unwrap().to_path_buf());
    let terminate = Arc::new(AtomicBool::new(false));
    let opencode = bridge_adapters::owner_only::OwnerOnlyCarrier::new(Arc::clone(&registry))
        .with_active_input();
    for signal in [SIGTERM, SIGINT] {
        let registered =
            signal_hook::flag::register_conditional_shutdown(signal, 1, Arc::clone(&terminate))
                .and_then(|_| signal_hook::flag::register(signal, Arc::clone(&terminate)));
        if registered.is_err() {
            return fail("signal_registration_failed", "signal handlers unavailable");
        }
    }
    // Every ingress is bound and verified before the service starts, and none
    // serves before all are ready; a failure here starts nothing and removes
    // every ingress socket bound so far.
    let prepared = match ingress::prepare_all(&ingress_entries) {
        Ok(prepared) => prepared,
        Err(error) => return fail("producer_ingress_start_failed", &error.to_string()),
    };
    let running = match service::start_with_carriers(
        config.core,
        vec![Box::new(codex), Box::new(claude), Box::new(opencode)],
    ) {
        Ok(running) => Arc::new(running),
        Err(error) => return fail("service_start_failed", &error.to_string()),
    };
    let custody: Arc<dyn Custody> = Arc::clone(&running) as Arc<dyn Custody>;
    late.attach(&custody);
    drop(custody);
    let channel = match ChannelServer::start_with_pull(
        &config.adapters.channel,
        Arc::clone(&registry),
        Arc::clone(&running) as Arc<dyn Custody>,
        DispatchTiming::default(),
        pull,
    ) {
        Ok(channel) => channel,
        Err(error) => {
            let code = fail("channel_start_failed", &error.to_string());
            drop(prepared);
            stop_serving(running, None, Vec::new(), &registry);
            return code;
        }
    };
    running.set_daemon_info(service::DaemonInfo {
        build: Some(format!(
            "{}+{}",
            env!("CARGO_PKG_VERSION"),
            option_env!("BRIDGE_BUILD_LABEL").unwrap_or("dev")
        )),
        pull: Some(channel.pull_state().into()),
    });
    let ingresses = match ProducerIngress::serve_all(prepared, &running) {
        Ok(ingresses) => ingresses,
        Err(error) => {
            let code = fail("producer_ingress_start_failed", &error.to_string());
            stop_serving(running, Some(channel), Vec::new(), &registry);
            return code;
        }
    };
    service::log_event("info", "native_daemon_started", &[]);
    let mut ticks = 0u32;
    while running.is_running() && !terminate.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(100));
        // Roughly twice a second: a stat per configured executable; a changed
        // file identity (an application update) is hashed on a background
        // thread, never under the registry lock and never on a request.
        ticks = ticks.wrapping_add(1);
        if ticks.is_multiple_of(5) {
            refresh_executables(&registry);
        }
    }
    stop_serving(running, Some(channel), ingresses, &registry);
    ExitCode::SUCCESS
}
