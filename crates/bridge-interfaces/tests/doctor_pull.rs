//! `doctor`'s Pull checks over a real core, a sealed-layout installation and
//! synthetic Pull files: the verdicts, what is never printed and that the
//! file system is left unchanged. No producer is ever started.

use std::collections::BTreeMap;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use bridge_core::service::{Config, DaemonInfo, GrantConfig, Running, start_with_carriers};
use bridge_interfaces::doctor::{self, Check, DoctorInput};
use bridge_interfaces::install::{
    BINARIES, MANIFEST, MANIFEST_SCHEMA, PRODUCT, ReleaseFile, ReleaseManifest, file_sha256, target,
};
use serde_json::json;

/// Operator grant token of the lab core.
const OPERATOR: &str = "operator-token-for-doctor-pull";

/// A marker that must never reach the report.
const SECRET: &str = "s3cr3t-argv-value";

/// The release identity of the fixture installation.
const HOOK_BUILD: &str = "0.1.0+t";

/// A scratch installation, configurations and a running core.
struct Lab {
    /// Canonical private root.
    root: PathBuf,
    /// The running core.
    core: Option<Running>,
}

impl Drop for Lab {
    /// Stops the core and removes the tree, unsealing the release first.
    fn drop(&mut self) {
        if let Some(core) = self.core.take() {
            core.shutdown();
            core.join();
        }
        let release = self.root.join("home/releases").join(HOOK_BUILD);
        for dir in [release.join("bin"), release] {
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755));
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Writes `text` with `mode`.
fn write(path: &Path, text: &str, mode: u32) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Creates a mode 0700 directory.
fn private_dir(path: &Path) {
    std::fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

impl Lab {
    /// A lab whose core reports `daemon`, when given.
    fn new(daemon: Option<DaemonInfo>) -> Lab {
        let random = bridge_adapters::os::random_bytes().unwrap();
        let suffix: String = random[..6].iter().map(|b| format!("{b:02x}")).collect();
        let root = std::env::temp_dir().join(format!("bdp{suffix}"));
        private_dir(&root);
        let root = root.canonicalize().unwrap();
        for dir in [
            "etc",
            "core",
            "channel",
            "bin",
            "state",
            "home",
            "home/releases",
        ] {
            private_dir(&root.join(dir));
        }
        install(&root.join("home"));
        write(&root.join("bin/producer"), "#!/bin/sh\nexit 9\n", 0o700);
        write(&root.join("etc/operator.token"), OPERATOR, 0o600);
        let socket = root.join("core/core.sock");
        write(
            &root.join("etc/interfaces.toml"),
            &format!(
                "core_socket = \"{}\"\n[operator]\ntoken_file = \"{}\"\n",
                socket.display(),
                root.join("etc/operator.token").display()
            ),
            0o600,
        );
        let core = start_with_carriers(
            Config {
                database: root.join("core/bridge.db"),
                socket: socket.clone(),
                limits: serde_json::from_value(json!({"max_admitted_events": 100})).unwrap(),
                universal_limits: Default::default(),
                recipient_note: None,
                grants: vec![GrantConfig {
                    token: OPERATOR.into(),
                    publisher: "bridge-ops".into(),
                    recipients: vec![],
                    kinds: vec![],
                    modes: vec![],
                    policies: vec![],
                    admin: true,
                    managed_feedback: false,
                    diagnostics: false,
                    producer_v1: None,
                }],
            },
            Vec::new(),
        )
        .unwrap();
        if let Some(info) = daemon {
            core.set_daemon_info(info);
        }
        let lab = Lab {
            root,
            core: Some(core),
        };
        lab.daemon_config(true);
        lab
    }

    /// Writes the daemon configuration, with or without `[pull]`.
    fn daemon_config(&self, pull: bool) {
        let root = self.root.display();
        let table = if pull {
            format!("[pull]\nconfig = \"{root}/etc/pull.toml\"\n")
        } else {
            String::new()
        };
        write(
            &self.root.join("etc/daemon.toml"),
            &format!(
                "database = \"{root}/core/bridge.db\"\nsocket = \"{root}/core/core.sock\"\n\
                 [limits]\nmax_admitted_events = 100\n\
                 [adapters]\nchannel = \"{root}/channel/c.sock\"\nhost_id = \"h\"\n{table}"
            ),
            0o600,
        );
    }

    /// The producer command path.
    fn producer(&self) -> PathBuf {
        self.root.join("bin/producer")
    }

    /// Writes a Pull file: one `memory` producer with `deadline_ms` under a
    /// `host_ms` host timeout, running `program` with a secret argument.
    fn pull(&self, host_ms: u32, deadline_ms: u32, program: &Path) {
        write(
            &self.root.join("etc/pull.toml"),
            &format!(
                "version = 1\ndeliver_generations = [7]\nshadow_generations = [8]\n\
                 [harness.claude-code]\nevents = [\"UserPromptSubmit\"]\n\
                 host_timeout_ms = {{ UserPromptSubmit = {host_ms} }}\n\
                 [[producer]]\nname = \"memory\"\norder = 1\nevents = [\"UserPromptSubmit\"]\n\
                 fields = [\"session_id\"]\ndeadline_ms = {deadline_ms}\nmax_bytes = 4096\n\
                 argv.claude-code = [\"{}\", \"--key={SECRET}\"]\n",
                program.display()
            ),
            0o600,
        );
    }

    /// Runs doctor with every input.
    fn doctor(&self) -> Vec<Check> {
        doctor::run(&DoctorInput {
            home: Some(self.root.join("home")),
            bin_dir: None,
            state: Some(self.root.join("state")),
            config: Some(self.root.join("etc/interfaces.toml")),
            daemon_config: Some(self.root.join("etc/daemon.toml")),
        })
    }
}

/// A sealed release of inert binaries labelled `t`, installed as current.
fn install(home: &Path) {
    let release = home.join("releases").join(HOOK_BUILD);
    let bin = release.join("bin");
    private_dir(&release);
    private_dir(&bin);
    let files = BINARIES
        .iter()
        .map(|name| {
            let path = bin.join(name);
            if *name == "bridge-native-daemon" {
                // A real executable, so a test can record it as running.
                std::fs::copy("/bin/sh", &path).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            } else {
                write(&path, &format!("#!/bin/sh\necho {name}\n"), 0o755);
            }
            ReleaseFile {
                name: (*name).into(),
                sha256: file_sha256(&path).unwrap(),
                bytes: std::fs::metadata(&path).unwrap().len(),
            }
        })
        .collect();
    let manifest = ReleaseManifest {
        schema: MANIFEST_SCHEMA,
        product: PRODUCT.into(),
        version: "0.1.0".into(),
        build_label: "t".into(),
        target: target(),
        core_schema: 4,
        files,
        plugin_files: Vec::new(),
    };
    std::fs::write(
        release.join(MANIFEST),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    for dir in [bin, release] {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    }
    std::os::unix::fs::symlink(format!("releases/{HOOK_BUILD}"), home.join("current")).unwrap();
    write(
        &home.join("install-state.json"),
        &format!(r#"{{"current":"{HOOK_BUILD}","previous":null,"max_core_schema":4}}"#),
        0o600,
    );
}

/// What a daemon of the installed build with Pull in `state` reports.
fn info(build: &str, state: &str) -> Option<DaemonInfo> {
    Some(DaemonInfo {
        build: Some(build.into()),
        pull: Some(state.into()),
        system: None,
    })
}

/// The check `name`.
fn check<'a>(checks: &'a [Check], name: &str) -> &'a Check {
    checks
        .iter()
        .find(|check| check.name == name)
        .unwrap_or_else(|| panic!("no {name} in {checks:?}"))
}

/// The Pull checks' names and statuses.
fn statuses(checks: &[Check]) -> BTreeMap<&str, &str> {
    checks
        .iter()
        .filter(|check| check.name.starts_with("pull."))
        .map(|check| (check.name.as_str(), check.status))
        .collect()
}

/// Every entry of `dir` except the running core's own directory: mode, size,
/// modification time and content.
fn snapshot(dir: &Path, core: &Path, into: &mut BTreeMap<PathBuf, (u32, u64, i64, Vec<u8>)>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path == core {
            continue;
        }
        let meta = std::fs::symlink_metadata(&path).unwrap();
        let bytes = if meta.is_file() {
            std::fs::read(&path).unwrap()
        } else {
            Vec::new()
        };
        into.insert(
            path.clone(),
            (meta.mode(), meta.len(), meta.mtime_nsec(), bytes),
        );
        if meta.is_dir() {
            snapshot(&path, core, into);
        }
    }
}

/// Without `[pull]` there is one `not_configured` check and no failure.
#[test]
fn pull_not_configured_is_not_a_failure() {
    let lab = Lab::new(info(HOOK_BUILD, "off"));
    lab.daemon_config(false);
    let checks = lab.doctor();
    assert_eq!(
        statuses(&checks),
        BTreeMap::from([("pull.config", "not_configured")])
    );
}

/// A valid file over a matching daemon: every Pull check is `ok`, the summary
/// is reported without the command, and nothing on disk changes.
#[test]
fn a_valid_pull_configuration_is_ok_and_read_only() {
    let lab = Lab::new(info(HOOK_BUILD, "deliver"));
    lab.pull(10_000, 2_000, &lab.producer());
    let core = lab.root.join("core");
    let mut before = BTreeMap::new();
    snapshot(&lab.root, &core, &mut before);
    let checks = lab.doctor();
    let mut after = BTreeMap::new();
    snapshot(&lab.root, &core, &mut after);
    assert_eq!(before, after, "doctor changed the file system");
    assert_eq!(
        statuses(&checks),
        BTreeMap::from([
            ("pull.budget", "ok"),
            ("pull.build", "ok"),
            ("pull.config", "ok"),
            ("pull.producer.memory", "ok"),
            ("pull.state", "ok"),
        ]),
        "{checks:?}"
    );
    let config = &check(&checks, "pull.config").detail;
    assert_eq!(config["deliver_generations"], json!([7]));
    assert_eq!(config["shadow_generations"], json!([8]));
    assert_eq!(config["events"], json!(["claude-code/UserPromptSubmit"]));
    let producer = &check(&checks, "pull.producer.memory").detail;
    assert_eq!(producer["deadline_ms"], 2_000);
    assert_eq!(producer["max_bytes"], 4096);
    assert_eq!(producer["executable"], json!({"claude-code": "trusted"}));
    let report = serde_json::to_string(&checks).unwrap();
    for hidden in [SECRET, "--key", "bin/producer", "session_id", OPERATOR] {
        assert!(!report.contains(hidden), "{hidden} leaked: {report}");
    }
}

/// A file the loader refuses fails with exactly the loader's reason and
/// quotes nothing from the file.
#[test]
fn an_invalid_pull_file_fails_with_the_loaders_reason() {
    let lab = Lab::new(info(HOOK_BUILD, "off"));
    write(
        &lab.root.join("etc/pull.toml"),
        &format!("version = \"{SECRET}\"\n"),
        0o600,
    );
    let checks = lab.doctor();
    let config = check(&checks, "pull.config");
    assert_eq!(config.status, "fail");
    let uid = std::fs::metadata(&lab.root).unwrap().uid();
    let reason =
        bridge_adapters::server::pull::PullConfig::load(&lab.root.join("etc/pull.toml"), uid)
            .unwrap_err();
    assert_eq!(config.detail["reason"], reason);
    // A system account keeps running with Pull off.
    let note = config.detail["note"].as_str().unwrap();
    assert!(note.contains("Pull off"), "{note}");
    assert_eq!(doctor::exit_code(&checks), 2);
    assert!(!serde_json::to_string(&checks).unwrap().contains(SECRET));
}

/// A missing, a world-writable and a setuid command are each named by
/// producer and harness, never by path.
#[test]
fn missing_and_untrusted_producer_executables_fail() {
    let lab = Lab::new(info(HOOK_BUILD, "deliver"));
    let absent = lab.root.join("bin/absent");
    let expect = |program: &Path, problem: &str, loader_refuses: bool| {
        lab.pull(10_000, 2_000, program);
        let checks = lab.doctor();
        let producer = check(&checks, "pull.producer.memory");
        assert_eq!(producer.status, "fail", "{problem}");
        assert_eq!(producer.detail["executable"]["claude-code"], problem);
        let config = check(&checks, "pull.config");
        if loader_refuses {
            assert_eq!(config.status, "fail");
            assert_eq!(
                config.detail["reason"],
                "pull producer executable is not trusted"
            );
        } else {
            assert_eq!(config.status, "ok");
        }
        assert_eq!(doctor::exit_code(&checks), 2);
        let report = serde_json::to_string(&checks).unwrap();
        for hidden in [SECRET, "bin/absent", "bin/producer"] {
            assert!(!report.contains(hidden), "{hidden} leaked: {report}");
        }
    };
    expect(&absent, "executable is missing", true);
    let program = lab.producer();
    let mode = |mode| {
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    mode(0o722);
    expect(&program, "file owner or mode is not trusted", true);
    mode(0o4700);
    expect(
        &program,
        "the hook refuses a setuid or setgid executable",
        false,
    );
}

/// A 2000 ms host timeout leaves 500 ms: a longer deadline is cut and the
/// rest is reported as very small.
#[test]
fn a_deadline_that_does_not_fit_the_host_timeout_warns() {
    let lab = Lab::new(info(HOOK_BUILD, "deliver"));
    lab.pull(2_000, 2_000, &lab.producer());
    let checks = lab.doctor();
    let budget = check(&checks, "pull.budget");
    assert_eq!(budget.status, "warn");
    let event = &budget.detail["events"][0];
    assert_eq!(event["producer_ms"], 500);
    assert_eq!(event["reserved_ms"], 1_500);
    assert_eq!(event["deadline_cut"], json!(["memory"]));
    assert_eq!(event["very_small"], true);
    assert_eq!(event["system_producer_ms"], 0);
    assert_eq!(event["system_deadline_cut"], json!(["memory"]));
    // A deadline that fits still warns for the small remainder only.
    lab.pull(2_000, 400, &lab.producer());
    let checks = lab.doctor();
    let event = &check(&checks, "pull.budget").detail["events"][0];
    assert_eq!(event["deadline_cut"], json!([]));
    assert_eq!(check(&checks, "pull.budget").status, "warn");
}

/// Producers whose items and separator together exceed one hook reply warn for
/// the harness with that limit only, one byte above it.
#[test]
fn producers_above_the_hook_context_limit_warn() {
    let lab = Lab::new(info(HOOK_BUILD, "deliver"));
    let path = lab.root.join("etc/pull.toml");
    for (second, status, over) in [(5_902, "ok", false), (5_903, "warn", true)] {
        lab.pull(10_000, 2_000, &lab.producer());
        let base = std::fs::read_to_string(&path).unwrap();
        let program = lab.producer();
        let program = program.display();
        let command =
            format!("argv.claude-code = [\"{program}\"]\nargv.opencode = [\"{program}\"]\n");
        let text = format!(
            "{base}argv.opencode = [\"{program}\"]\n\
             [harness.opencode]\nevents = [\"UserPromptSubmit\"]\n\
             host_timeout_ms = {{ UserPromptSubmit = 10000 }}\n\
             [[producer]]\nname = \"nudge\"\norder = 2\nevents = [\"UserPromptSubmit\"]\n\
             fields = [\"session_id\"]\ndeadline_ms = 2000\nmax_bytes = {second}\n{command}"
        );
        write(&path, &text, 0o600);
        let checks = lab.doctor();
        let budget = check(&checks, "pull.budget");
        assert_eq!(budget.status, status, "{checks:?}");
        let events = budget.detail["events"].as_array().unwrap();
        assert_eq!(events.len(), 2);
        for event in events {
            let limited = event["harness"] == "claude-code";
            assert_eq!(event["item_bytes"], 4_096 + 2 + second);
            assert_eq!(
                event["context_bytes"],
                if limited { json!(10_000) } else { json!(null) }
            );
            assert_eq!(event["items_over_context"], limited && over);
        }
    }
}

/// A deadline that only a system account cannot keep is always listed, and
/// warns only when the running daemon reports that it serves such an account.
#[test]
fn a_deadline_cut_only_in_the_system_service_warns_for_its_accounts() {
    for (system, status) in [(None, "ok"), (Some(true), "warn")] {
        let daemon = info(HOOK_BUILD, "deliver").map(|info| DaemonInfo { system, ..info });
        let lab = Lab::new(daemon);
        lab.pull(9_000, 5_000, &lab.producer());
        let checks = lab.doctor();
        let budget = check(&checks, "pull.budget");
        assert_eq!(budget.status, status);
        assert_eq!(budget.detail["system_account"], system.is_some());
        let event = &budget.detail["events"][0];
        assert_eq!(event["system_producer_ms"], 4_250);
        assert_eq!(event["deadline_cut"], json!([]));
        assert_eq!(event["system_deadline_cut"], json!(["memory"]));
    }
}

/// A daemon of another build fails; one that reports nothing is unknown.
#[test]
fn differing_builds_fail_and_an_unreporting_daemon_is_not_verified() {
    let lab = Lab::new(info("0.1.0+u", "deliver"));
    lab.pull(10_000, 2_000, &lab.producer());
    let checks = lab.doctor();
    let build = check(&checks, "pull.build");
    assert_eq!(build.status, "fail");
    assert_eq!(build.detail["hook"], HOOK_BUILD);
    assert_eq!(build.detail["daemon"], "0.1.0+u");
    assert_eq!(doctor::exit_code(&checks), 2);
    drop(lab);

    let lab = Lab::new(None);
    lab.pull(10_000, 2_000, &lab.producer());
    let checks = lab.doctor();
    assert_eq!(check(&checks, "pull.build").status, "not_verified");
    let state = check(&checks, "pull.state");
    assert_eq!(state.status, "not_verified");
    assert_eq!(state.detail["state"], "unknown");
}

/// The daemon's Pull state: a lost store fails, a stale daemon warns.
#[test]
fn the_daemon_pull_state_is_compared_with_the_file() {
    for (reported, status) in [
        ("store_unavailable", "fail"),
        ("off", "warn"),
        ("shadow", "warn"),
        ("later-state", "not_verified"),
    ] {
        let lab = Lab::new(info(HOOK_BUILD, reported));
        lab.pull(10_000, 2_000, &lab.producer());
        let checks = lab.doctor();
        assert_eq!(check(&checks, "pull.state").status, status, "{reported}");
    }
}

/// A daemon that reports nothing still has its build read from the recorded
/// core process of this installation.
#[cfg(target_os = "linux")]
#[test]
fn the_recorded_core_process_supplies_the_daemon_build() {
    let lab = Lab::new(None);
    lab.pull(10_000, 2_000, &lab.producer());
    let release = lab.root.join("home/releases").join(HOOK_BUILD);
    // A record names a live process whose executable is the release binary.
    let exe = release.join("bin/bridge-native-daemon");
    let mut child = std::process::Command::new(&exe)
        .args(["-c", "read line"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let start_time = bridge_adapters::os::process_facts(child.id())
        .unwrap()
        .start_time;
    write(
        &lab.root.join("state/core.pid"),
        &serde_json::to_string(&json!({"pid": child.id(), "start_time": start_time,
            "exe": exe, "socket": lab.root.join("core/core.sock")}))
        .unwrap(),
        0o600,
    );
    let checks = lab.doctor();
    child.kill().unwrap();
    child.wait().unwrap();
    let build = check(&checks, "pull.build");
    assert_eq!(build.status, "ok", "{build:?}");
    assert_eq!(
        build.detail["daemon_source"],
        "release of the recorded core process"
    );
    assert_eq!(build.detail["daemon"], json!(HOOK_BUILD));
}
