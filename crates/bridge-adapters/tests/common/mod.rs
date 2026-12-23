//! Shared lab for adapter integration tests: an owned temporary directory,
//! a harness-level fixture policy, an in-memory custody store, the
//! real adapter channel and owned fixture harness processes.
//!
//! Nothing here touches a user's harness, store or session: every store is
//! a fresh directory under `TMPDIR`, every harness is a `bridge-fixture`
//! process started by the test.

#![allow(dead_code, reason = "some helpers serve Linux-only test modules")]

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};

use bridge_adapters::registry::{
    HarnessPolicy, Registry, RegistryConfig, RelayExecutable, file_sha256,
};
use bridge_adapters::server::{ChannelServer, Custody, private_directory};
use bridge_core::dispatch::{AttemptRecord, DispatchTiming};
use bridge_core::{
    Envelope, EventId, Harness, Kind, Metadata, Mode, NativeAddress, Payload, Policy, PublisherId,
    Storage,
};
use serde_json::{Value, json};

/// Publisher identity of the synthetic test publisher.
pub const PUBLISHER: &str = "synthetic-pub";

/// Host id of the lab.
pub const HOST: &str = "lab-host";

/// Guard that removes its directory when dropped.
pub struct TempDir(pub PathBuf);

impl TempDir {
    /// A fresh owned directory under `TMPDIR`. Its fixed 12-hex basename leaves
    /// room for real native inbox and callback paths even with long test labels.
    pub fn new(_tag: &str) -> TempDir {
        let nonce: String = bridge_adapters::os::random_bytes().unwrap()[..6]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let path = std::env::temp_dir().join(nonce);
        std::fs::create_dir(&path).unwrap();
        TempDir(path.canonicalize().unwrap())
    }
}

impl Drop for TempDir {
    /// Removes the test-owned tree.
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Resolved path of the fixture executable, optionally a byte-identical private
/// test-owned copy when the build filesystem gives binaries shared write permissions.
///
/// The registry refuses a build written or changed (mtime or ctime) in the
/// same whole second a process started or later (the loaded bytes are then
/// unproven), so when the fixture was linked this very second the call first waits,
/// honestly, until the clock is in a later second; any process started from it afterwards is born
/// strictly after its mtime and ctime. An older fixture costs nothing.
pub fn fixture_exe() -> PathBuf {
    use std::os::unix::fs::MetadataExt;
    static FIXTURE: OnceLock<PathBuf> = OnceLock::new();
    let path = FIXTURE.get_or_init(|| {
        let built = PathBuf::from(env!("CARGO_BIN_EXE_bridge-fixture"))
            .canonicalize()
            .unwrap();
        let Some(copy) = std::env::var_os("BRIDGE_TEST_FIXTURE") else {
            return built;
        };
        let copy = PathBuf::from(copy).canonicalize().unwrap();
        assert_eq!(
            file_sha256(&copy).unwrap(),
            file_sha256(&built).unwrap(),
            "private fixture differs from the built executable"
        );
        copy
    });
    let metadata = std::fs::metadata(path).unwrap();
    let written = metadata.mtime().max(metadata.ctime());
    while i64::try_from(now() / 1000).unwrap() <= written {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    path.clone()
}

/// Path of the product hook executable.
pub fn hook_exe() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_bridge-hook"))
        .canonicalize()
        .unwrap()
}

/// Now in Unix epoch milliseconds.
pub fn now() -> u64 {
    bridge_core::service::current_unix_millis()
}

/// One lab: stores, registry, custody and the running channel.
pub struct Lab {
    /// Root directory (removed on drop).
    pub dir: TempDir,
    /// Claude test store.
    pub claude_store: PathBuf,
    /// Codex test store.
    pub codex_store: PathBuf,
    /// OpenCode test database parent, isolated from both older harness stores.
    pub opencode_store: PathBuf,
    /// Store of the profile-only [`GENERIC`] fixture harness.
    pub generic_store: PathBuf,
    /// Channel socket.
    pub socket: PathBuf,
    /// Exact prepared fixture configuration for owned restart tests.
    pub config: RegistryConfig,
    /// The registry.
    pub registry: Arc<Mutex<Registry>>,
    /// The custody store.
    pub storage: Arc<Mutex<Storage>>,
    /// The running channel.
    pub channel: Option<ChannelServer>,
}

/// Profile-only harness of the fixture lab: Bridge ships no code for it, so it
/// exercises the generic profile path (its store comes from [`GENERIC_STORE_ENV`]).
pub const GENERIC: Harness = Harness::from_static("zlab");

/// Store variable of the profile-only [`GENERIC`] fixture harness.
pub const GENERIC_STORE_ENV: &str = "ZLAB_HOME";

/// The harness-level policy of the fixture lab: inject and message supported.
/// A harness that is not built in gets the store rule [`GENERIC_STORE_ENV`].
pub fn harness_policy(namespace: &str, harness: Harness) -> HarnessPolicy {
    HarnessPolicy {
        harness,
        namespace: namespace.into(),
        inject: harness != Harness::OPENCODE,
        message: true,
        executable_markers: vec!["bridge-fixture".into()],
        store_env: (!harness.is_built_in()).then(|| GENERIC_STORE_ENV.into()),
        store_home: None,
        child_address: None,
        caller_proof: Vec::new(),
    }
}

impl Lab {
    /// A lab whose relay entries carry `sha256` (the real digest unless a test
    /// wants a mismatch).
    pub fn with_digest(tag: &str, sha256: Option<String>) -> Lab {
        Lab::build(tag, sha256, false)
    }

    /// Builds private stores with explicit mode 0700 even under inherited default
    /// ACLs. The registry names no native owner path or digest: the
    /// owner route needs none.
    fn build(tag: &str, sha256: Option<String>, native_discovery: bool) -> Lab {
        let dir = TempDir::new(tag);
        let claude_store = dir.0.join("cs");
        let codex_store = dir.0.join("xs");
        let opencode_store = dir.0.join("os");
        let generic_store = dir.0.join("zs");
        use std::os::unix::fs::DirBuilderExt;
        for store in [&claude_store, &codex_store, &opencode_store, &generic_store] {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(store)
                .unwrap();
        }
        let channel_dir = dir.0.join("ch");
        let owner_uid = private_directory(&channel_dir).unwrap();
        let socket = channel_dir.join("c.sock");
        let sha = sha256.unwrap_or_else(|| file_sha256(&fixture_exe()).unwrap());
        let exe = fixture_exe();
        let config = RegistryConfig {
            host_id: HOST.into(),
            harnesses: vec![
                harness_policy("claude-lab", Harness::CLAUDE_CODE),
                harness_policy("codex-lab", Harness::CODEX),
                harness_policy("opencode-lab", Harness::OPENCODE),
                harness_policy("zlab-lab", GENERIC),
            ],
            profiles: Vec::new(),
            intermediates: ["/bin/sh", "/bin/bash", "/bin/zsh", "/bin/dash"]
                .iter()
                .map(PathBuf::from)
                .collect(),
            max_call_age_ms: 600_000,
            relays: vec![RelayExecutable {
                path: exe.clone(),
                sha256: sha.clone(),
            }],
            audiences: Vec::new(),
            run_readers: Vec::new(),
            managed_tools: Vec::new(),
            owner_v2_routes: Vec::new(),
            native_discovery,
            legacy_owner_relays: 0,
        };
        let registry = Arc::new(Mutex::new(
            Registry::new(config.clone(), owner_uid).unwrap(),
        ));
        let limits = serde_json::from_value(json!({"max_admitted_events": 1000})).unwrap();
        let mut storage = Storage::open_in_memory(limits).unwrap();
        storage.register_source_tag(PUBLISHER, PUBLISHER).unwrap();
        let storage = Arc::new(Mutex::new(storage));
        let channel = ChannelServer::start(
            &socket,
            Arc::clone(&registry),
            Arc::clone(&storage) as Arc<dyn Custody>,
            DispatchTiming::default(),
        )
        .unwrap();
        Lab {
            dir,
            claude_store,
            codex_store,
            opencode_store,
            generic_store,
            socket,
            registry,
            config,
            storage,
            channel: Some(channel),
        }
    }

    /// A lab with the real fixture digest.
    pub fn new(tag: &str) -> Lab {
        Lab::with_digest(tag, None)
    }

    /// Explicit opt-in for fixtures exercising experimental replacement discovery.
    pub fn with_discovery(tag: &str) -> Lab {
        Lab::build(tag, None, true)
    }

    /// The address of `session` in the Claude test store.
    pub fn claude_address(&self, session: &str) -> NativeAddress {
        NativeAddress::new(HOST, Harness::CLAUDE_CODE, "claude-lab", session).unwrap()
    }

    /// The address of `thread` in the Codex test store.
    pub fn codex_address(&self, thread: &str) -> NativeAddress {
        NativeAddress::new(HOST, Harness::CODEX, "codex-lab", thread).unwrap()
    }
    /// The native address of an OpenCode fixture session in its own store.
    pub fn opencode_address(&self, session: &str) -> NativeAddress {
        NativeAddress::new(HOST, Harness::OPENCODE, "opencode-lab", session).unwrap()
    }

    /// The native address of a profile-only [`GENERIC`] fixture session.
    pub fn generic_address(&self, session: &str) -> NativeAddress {
        NativeAddress::new(HOST, GENERIC, "zlab-lab", session).unwrap()
    }

    /// Publishes one synthetic event.
    pub fn publish(&self, event_id: &str, to: &NativeAddress, mode: Mode, payload: &str) {
        self.publish_class(event_id, to, mode, payload, false);
    }

    /// Publishes synthetic normal or urgent work to the fixture store.
    pub fn publish_class(
        &self,
        event_id: &str,
        to: &NativeAddress,
        mode: Mode,
        payload: &str,
        urgent: bool,
    ) {
        let mut envelope = Envelope::new(
            PublisherId::new(PUBLISHER).unwrap(),
            EventId::new(event_id).unwrap(),
            to.clone(),
            Kind::new("worker.completed").unwrap(),
            mode,
            Policy::KeepAll,
            Payload::new(payload).unwrap(),
            Metadata::new(),
            None,
        )
        .unwrap();
        envelope.urgent = urgent;
        self.storage
            .lock()
            .unwrap()
            .publish(&envelope, now())
            .unwrap();
    }

    /// Tries to publish; returns the core error text on refusal.
    pub fn try_publish(
        &self,
        event_id: &str,
        to: &NativeAddress,
        mode: Mode,
    ) -> Result<(), String> {
        let envelope = Envelope::new(
            PublisherId::new(PUBLISHER).unwrap(),
            EventId::new(event_id).unwrap(),
            to.clone(),
            Kind::new("worker.completed").unwrap(),
            mode,
            Policy::KeepAll,
            Payload::new("x").unwrap(),
            Metadata::new(),
            None,
        )
        .unwrap();
        self.storage
            .lock()
            .unwrap()
            .publish(&envelope, now())
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    /// The newest attempt of an event.
    pub fn attempt(&self, event_id: &str) -> Option<AttemptRecord> {
        self.storage
            .lock()
            .unwrap()
            .latest_attempt(PUBLISHER, event_id)
            .unwrap()
    }
}

/// A command for `program` without any inherited dynamic-loader (`LD_*`)
/// variable. Test runners such as nextest export `LD_LIBRARY_PATH`, and the
/// managed and SDK peer proofs correctly refuse a peer started with any loader
/// variable, so every owned fixture process starts without them.
pub fn loader_free_command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    use std::os::unix::ffi::OsStrExt;
    let mut command = Command::new(program);
    for (key, _) in std::env::vars_os() {
        if key.as_bytes().starts_with(b"LD_") {
            command.env_remove(key);
        }
    }
    command
}

/// An owned child process that is killed and reaped when the guard drops,
/// including while a failed assertion unwinds, so a failing test cannot leave
/// the process running.
///
/// The child stays in the test's own process group on purpose: a runner that
/// terminates a slow or cancelled test (nextest on timeout or Ctrl-C) signals
/// that whole group and so reaches the child too, which a separate group would
/// escape. On Linux the child is also started with `PR_SET_PDEATHSIG=SIGKILL`
/// (through `setpriv`, see [`ChildGuard::command`]) so it
/// still dies when the test process itself is killed without running `Drop`.
/// Without `setpriv` only the guard and the runner's group signal apply, and
/// `cargo xtask check-daemons` is the backstop that reports a survivor.
pub struct ChildGuard(Child);

impl ChildGuard {
    /// A command that runs `program` and dies with the spawning test process.
    ///
    /// Where `setpriv` exists the command is `setpriv --pdeathsig=KILL --
    /// <program>`, which `exec`s `program` in the same process (same pid,
    /// argument vector after the program, and executable); elsewhere it is
    /// plain `program`. The caller adds arguments, environment and stdio to the
    /// returned command, then passes it to [`ChildGuard::spawn`].
    pub fn command(program: impl AsRef<std::ffi::OsStr>) -> Command {
        const SETPRIV: &str = "/usr/bin/setpriv";
        if cfg!(target_os = "linux") && Path::new(SETPRIV).exists() {
            let mut command = Command::new(SETPRIV);
            command.arg("--pdeathsig=KILL").arg("--").arg(program);
            command
        } else {
            Command::new(program)
        }
    }

    /// Spawns `command` (built by [`ChildGuard::command`]) under this guard;
    /// panics if it cannot be started.
    pub fn spawn(mut command: Command) -> ChildGuard {
        ChildGuard(command.spawn().unwrap())
    }

    /// Kills the child if it still runs and reaps it. Never panics; calling it
    /// again, or after the test already waited, is harmless.
    pub fn kill_and_wait(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl std::ops::Deref for ChildGuard {
    type Target = Child;

    /// The guarded child, for `id`, `try_wait` and its pipes.
    fn deref(&self) -> &Child {
        &self.0
    }
}

impl std::ops::DerefMut for ChildGuard {
    /// The guarded child, for `kill`, `wait` and taking its pipes.
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.0
    }
}

impl Drop for ChildGuard {
    /// Kills and reaps the child; never panics.
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

/// Starts the real `bridge-native-daemon` on `config` under a [`ChildGuard`];
/// its stderr goes to `stderr`, stdin and stdout are closed.
pub fn spawn_native_daemon(config: &Path, stderr: Stdio) -> ChildGuard {
    let mut command = ChildGuard::command(env!("CARGO_BIN_EXE_bridge-native-daemon"));
    command
        .arg(config)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr);
    ChildGuard::spawn(command)
}

/// A running owned fixture harness process.
pub struct Harnessed {
    /// The process.
    pub child: Child,
    /// Command input.
    stdin: ChildStdin,
    /// Reply lines.
    stdout: BufReader<ChildStdout>,
}

/// Features value that hides the owner from the harness; see [`Harnessed::start_hidden`].
const HIDDEN_OWNER: &str = "hidden";

impl Harnessed {
    /// Starts a distinct owned synthetic Run recovery endpoint in an existing
    /// private directory after the previous socket path has been removed.
    pub fn start_receipt_only(executable: &Path, directory: &Path) -> Harnessed {
        let mut child = loader_free_command(executable)
            .arg("receipt-only")
            .arg(directory)
            .env_remove("AGENT_RUN_LAUNCH_ID")
            .env_remove("BRIDGE_NATIVE_OWNER_SOCKET")
            .env_remove("BRIDGE_NATIVE_OWNER_SOCKET_V2")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut fixture = Harnessed {
            child,
            stdin,
            stdout,
        };
        assert!(fixture.cmd(json!({"cmd":"owner_log"}))["run_queries"].is_u64());
        fixture
    }
    /// Starts a CLI fixture harness whose store variable names `store`, stripping
    /// real Desktop capabilities so owned stand-ins cannot select the GUI route.
    pub fn start(harness: Harness, store: &Path) -> Harnessed {
        Self::start_with_app(&fixture_exe(), harness, store, None, None, None)
    }

    /// Starts a CLI fixture harness from the executable copy `exe` instead of the
    /// shared fixture.
    pub fn start_from(exe: &Path, harness: Harness, store: &Path) -> Harnessed {
        Self::start_with_app(exe, harness, store, None, None, None)
    }

    /// Starts a fixture process with NO product marker: a copy of the fixture at
    /// `copy` (an executable path that names no product marker of any lab policy)
    /// that still names `store` in its environment, so it is not a Codex or Claude
    /// harness for any hook it relays whatever its environment says. Ambient
    /// native-owner locators are removed so this fixture cannot probe a live owner.
    pub fn start_unmarked(copy: &Path, store: &Path) -> Harnessed {
        std::fs::copy(fixture_exe(), copy).unwrap();
        let mut child = loader_free_command(copy)
            .arg("harness")
            .env("HOME", "/nonexistent-bridge-test-home")
            .env("CLAUDE_CONFIG_DIR", store)
            .env("CODEX_HOME", store)
            .env_remove("OPENCODE_DB")
            .env_remove("CODEX_APP_TOOLS_PIPE_PATH")
            .env_remove("CODEX_MCP_NODE_PATH")
            .env_remove("BRIDGE_NATIVE_OWNER_SOCKET")
            .env_remove("BRIDGE_NATIVE_OWNER_SOCKET_V2")
            .env_remove("AGENT_RUN_LAUNCH_ID")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        exec_settled(&child);
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Harnessed {
            child,
            stdin,
            stdout,
        }
    }

    /// Starts an owned Codex Desktop stand-in from the executable copy `exe`.
    pub fn start_desktop_from(exe: &Path, store: &Path, pipe: &Path) -> Harnessed {
        Self::start_with_app(exe, Harness::CODEX, store, Some(pipe), None, None)
    }

    /// Starts an owned Codex Desktop stand-in with its own native pipe capability;
    /// no installed application, frontend, or caller evidence is fabricated.
    pub fn start_desktop(store: &Path, pipe: &Path) -> Harnessed {
        Self::start_with_app(
            &fixture_exe(),
            Harness::CODEX,
            store,
            Some(pipe),
            None,
            None,
        )
    }

    /// Starts a scripted stand-in native owner (a fixture process) whose direct
    /// child is the harness fixture with `store` selected and the owner socket
    /// named in its environment. `directory` is created private; the socket is
    /// `directory/o.sock`. Commands are forwarded to the harness; the owner
    /// commands `owner_script`, `owner_log`, `owner_stop_harness` and
    /// `owner_die` are answered by the owner itself.
    pub fn start_owned(harness: Harness, store: &Path, directory: &Path) -> Harnessed {
        Self::start_owned_from(&fixture_exe(), harness, store, directory)
    }

    /// Like [`Harnessed::start_owned`] with the owner process started from
    /// `owner_exe` (a copy of the fixture); its harness child still runs the
    /// shared fixture, so the owner executable can be changed independently.
    pub fn start_owned_from(
        owner_exe: &Path,
        harness: Harness,
        store: &Path,
        directory: &Path,
    ) -> Harnessed {
        Self::start_owned_from_inner(owner_exe, harness, store, directory, None, false, None)
    }

    /// Like [`Harnessed::start_owned`] with `BRIDGE_NATIVE_OWNER_FEATURES` set to
    /// `features` in the harness environment.
    pub fn start_owned_with_features(
        harness: Harness,
        store: &Path,
        directory: &Path,
        features: &str,
    ) -> Harnessed {
        Self::start_owned_from_inner(
            &fixture_exe(),
            harness,
            store,
            directory,
            None,
            false,
            Some(features),
        )
    }

    /// Like [`Harnessed::start_owned`], but nothing in the harness environment
    /// names the owner; it must register the session on the channel.
    pub fn start_hidden(harness: Harness, store: &Path, directory: &Path) -> Harnessed {
        Self::start_owned_with_features(harness, store, directory, HIDDEN_OWNER)
    }

    /// Starts a synthetic managed owner with an explicit launch and optional
    /// separate v2/receipt sockets; no inherited locator is ever retained.
    pub fn start_owned_v2(
        owner_exe: &Path,
        harness: Harness,
        store: &Path,
        directory: &Path,
        launch: &str,
        enabled: bool,
    ) -> Harnessed {
        Self::start_owned_from_inner(
            owner_exe,
            harness,
            store,
            directory,
            Some(launch),
            enabled,
            None,
        )
    }

    /// Implements the explicitly configured owned synthetic owner process.
    fn start_owned_from_inner(
        owner_exe: &Path,
        harness: Harness,
        store: &Path,
        directory: &Path,
        launch: Option<&str>,
        v2_enabled: bool,
        features: Option<&str>,
    ) -> Harnessed {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(directory)
            .unwrap();
        let variable = match harness {
            Harness::CODEX => "CODEX_HOME",
            Harness::CLAUDE_CODE => "CLAUDE_CONFIG_DIR",
            Harness::OPENCODE => "OPENCODE_DB",
            _ => GENERIC_STORE_ENV,
        };
        let value = if harness == Harness::OPENCODE {
            store.join("opencode.db")
        } else {
            store.to_path_buf()
        };
        let mut command = loader_free_command(owner_exe);
        command
            .arg("owner")
            .arg(directory)
            .env("BRIDGE_FIXTURE_HARNESS_EXE", fixture_exe())
            .env_remove("CODEX_HOME")
            .env_remove("CLAUDE_CONFIG_DIR")
            .env_remove("OPENCODE_DB")
            .env_remove("BRIDGE_NATIVE_OWNER_SOCKET")
            .env_remove("BRIDGE_NATIVE_OWNER_SOCKET_V2")
            .env_remove("BRIDGE_NATIVE_OWNER_FEATURES")
            .env_remove("BRIDGE_FIXTURE_OWNER_V2")
            .env_remove("BRIDGE_FIXTURE_OWNER_HIDDEN")
            .env_remove("AGENT_RUN_LAUNCH_ID")
            .env(variable, value)
            .env_remove("CODEX_APP_TOOLS_PIPE_PATH")
            .env_remove("CODEX_MCP_NODE_PATH")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        if let Some(launch) = launch {
            command.env("AGENT_RUN_LAUNCH_ID", launch);
        }
        if v2_enabled {
            command.env("BRIDGE_FIXTURE_OWNER_V2", "1");
        }
        match features {
            Some(HIDDEN_OWNER) => {
                command.env("BRIDGE_FIXTURE_OWNER_HIDDEN", "1");
            }
            Some(features) => {
                command.env("BRIDGE_NATIVE_OWNER_FEATURES", features);
            }
            None => {}
        }
        let mut child = command.spawn().unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut owned = Harnessed {
            child,
            stdin,
            stdout,
        };
        // The owner answers only after its socket is bound; a script command is
        // a cheap readiness barrier.
        owned.cmd(json!({"cmd": "owner_script", "mode": "silent"}));
        owned
    }

    /// Starts a plain (ownerless) harness stand-in whose own environment carries
    /// `BRIDGE_NATIVE_OWNER_SOCKET` set to the raw bytes `locator`, which need not
    /// be valid UTF-8 or name any socket.
    pub fn start_with_locator(harness: Harness, store: &Path, locator: &[u8]) -> Harnessed {
        use std::os::unix::ffi::OsStrExt;
        Self::start_with_app(
            &fixture_exe(),
            harness,
            store,
            None,
            Some(std::ffi::OsStr::from_bytes(locator)),
            None,
        )
    }

    /// Starts an owned fixture with an explicit synthetic launch UUID.
    pub fn start_with_launch(harness: Harness, store: &Path, launch: &str) -> Harnessed {
        Self::start_with_app(&fixture_exe(), harness, store, None, None, Some(launch))
    }

    /// Starts one owned harness with two valid synthetic product stores so
    /// overlapping executable markers do not invent frontend role ambiguity.
    pub fn start_with_dual_stores(claude: &Path, codex: &Path, launch: &str) -> Harnessed {
        let mut child = loader_free_command(fixture_exe())
            .arg("harness")
            .env("HOME", "/nonexistent-bridge-test-home")
            .env("CLAUDE_CONFIG_DIR", claude)
            .env("CODEX_HOME", codex)
            .env_remove("OPENCODE_DB")
            .env_remove("CODEX_APP_TOOLS_PIPE_PATH")
            .env_remove("CODEX_MCP_NODE_PATH")
            .env_remove("BRIDGE_NATIVE_OWNER_SOCKET")
            .env_remove("BRIDGE_NATIVE_OWNER_SOCKET_V2")
            .env("AGENT_RUN_LAUNCH_ID", launch)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        exec_settled(&child);
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Harnessed {
            child,
            stdin,
            stdout,
        }
    }

    /// Starts the fixture with the specified store, optional owned Desktop pipe
    /// and optional raw owner-locator environment value; inherited application
    /// capabilities, other products' stores and native-owner locators are
    /// removed. Only the explicitly supplied synthetic locator may select an
    /// owner, never the test runner's environment.
    fn start_with_app(
        exe: &Path,
        harness: Harness,
        store: &Path,
        pipe: Option<&Path>,
        locator: Option<&std::ffi::OsStr>,
        launch: Option<&str>,
    ) -> Harnessed {
        let variable = match harness {
            Harness::CODEX => "CODEX_HOME",
            Harness::CLAUDE_CODE => "CLAUDE_CONFIG_DIR",
            Harness::OPENCODE => "OPENCODE_DB",
            _ => GENERIC_STORE_ENV,
        };
        let value = if harness == Harness::OPENCODE {
            store.join("opencode.db")
        } else {
            store.to_path_buf()
        };
        let mut command = loader_free_command(exe);
        command
            .arg("harness")
            // No default store exists for the other product: only the store
            // variable below can name this harness's store.
            .env("HOME", "/nonexistent-bridge-test-home")
            .env_remove("CODEX_HOME")
            .env_remove("CLAUDE_CONFIG_DIR")
            .env_remove("OPENCODE_DB")
            .env(variable, value)
            .env_remove("CODEX_APP_TOOLS_PIPE_PATH")
            .env_remove("CODEX_MCP_NODE_PATH")
            .env_remove("BRIDGE_NATIVE_OWNER_SOCKET")
            .env_remove("BRIDGE_NATIVE_OWNER_SOCKET_V2")
            .env_remove("AGENT_RUN_LAUNCH_ID")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        if let Some(launch) = launch {
            command.env("AGENT_RUN_LAUNCH_ID", launch);
        }
        if let Some(pipe) = pipe {
            command.env("CODEX_APP_TOOLS_PIPE_PATH", pipe);
        }
        if let Some(locator) = locator {
            command.env("BRIDGE_NATIVE_OWNER_SOCKET", locator);
        }
        let mut child = command.spawn().unwrap();
        exec_settled(&child);
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Harnessed {
            child,
            stdin,
            stdout,
        }
    }

    /// Sends one command and reads its reply.
    pub fn cmd(&mut self, command: Value) -> Value {
        writeln!(self.stdin, "{command}").unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }

    /// Runs the product hook for `payload` under this harness.
    pub fn hook(&mut self, socket: &Path, harness: Harness, payload: Value) -> Value {
        self.cmd(json!({
            "cmd": "hook", "bin": hook_exe(), "socket": socket,
            "harness": harness.as_str(), "payload": payload
        }))
    }

    /// Runs the hook with its stdout closed before it can print.
    pub fn hook_lost_stdout(&mut self, socket: &Path, harness: Harness, payload: Value) -> Value {
        self.cmd(json!({
            "cmd": "hook", "bin": hook_exe(), "socket": socket,
            "harness": harness.as_str(), "payload": payload, "close_stdout": true
        }))
    }

    /// Attests an MCP request's `_meta` from this harness's MCP child.
    pub fn mcp(&mut self, socket: &Path, meta: Value) -> Value {
        self.cmd(json!({"cmd": "mcp", "socket": socket, "meta": meta}))
    }

    /// Like [`Harnessed::mcp`] but also obtains a sealed proof.
    pub fn mcp_sealed(&mut self, socket: &Path, meta: Value) -> Value {
        self.cmd(json!({"cmd": "mcp", "socket": socket, "meta": meta, "seal": true}))
    }

    /// Ends the process and waits for it.
    pub fn stop(mut self) {
        let _ = writeln!(self.stdin, "{}", json!({"cmd": "exit"}));
        let _ = self.child.wait();
    }
}

impl Drop for Harnessed {
    /// Kills and reaps the owned fixture process on every exit path, so a failing
    /// assertion cannot leak it. After [`Harnessed::stop`] the process is already
    /// reaped and both calls are harmless no-ops.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Waits, for at most five seconds, until a just-spawned fixture finished its
/// `exec`: a vfork-based spawn may return while `/proc/<pid>/exe` still names
/// this test binary, and right after the switch `/proc/<pid>/environ` is empty
/// until the loader has placed the new environment, so a test reading the
/// child's process facts or environment at once would see the parent's
/// executable or no environment. Every fixture is started with an
/// environment. Returns at once where there is no `/proc` or the child
/// already exited.
pub fn exec_settled(child: &Child) {
    let own = std::fs::read_link("/proc/self/exe").ok();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        let exe = std::fs::read_link(format!("/proc/{}/exe", child.id())).ok();
        let environ = std::fs::read(format!("/proc/{}/environ", child.id()));
        if exe.is_none() || (exe != own && environ.is_ok_and(|bytes| !bytes.is_empty())) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// A native hook payload.
pub fn hook(event: &str, session: &str) -> Value {
    json!({"hook_event_name": event, "session_id": session, "cwd": "/ignored"})
}

/// A tool hook payload, optionally from a child agent.
pub fn tool_hook(event: &str, session: &str, call: &str, agent: Option<&str>) -> Value {
    let mut value = json!({
        "hook_event_name": event, "session_id": session,
        "tool_use_id": call, "tool_name": "mcp__bridge__send"
    });
    if let Some(agent) = agent {
        value["agent_id"] = json!(agent);
    }
    value
}

/// Polls `check` for up to `millis`.
pub fn eventually(millis: u64, mut check: impl FnMut() -> bool) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(millis);
    while std::time::Instant::now() < deadline {
        if check() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    check()
}

/// Redeems a sealed proof from a relay process started directly by the
/// test (not a harness descendant).
pub fn relay_redeem(socket: &Path, proof: &str) -> Value {
    relay_redeem_from(&fixture_exe(), socket, proof)
}

/// Like [`relay_redeem`] but the relay process runs from the executable `exe`.
pub fn relay_redeem_from(exe: &Path, socket: &Path, proof: &str) -> Value {
    let mut child = loader_free_command(exe)
        .arg("relay")
        .arg(socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(proof.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    serde_json::from_slice(&output.stdout).unwrap()
}
