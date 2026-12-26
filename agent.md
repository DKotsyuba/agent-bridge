# Agent guide

Extended orientation for AI coding agents and new contributors working in Agent
Bridge. Use [AGENTS.md](AGENTS.md) for the compact operational map,
[README.md](README.md) for the user overview, [docs/index.md](docs/index.md) for
the full documentation index, and [CONTRIBUTING.md](CONTRIBUTING.md) for the
contribution and release process.

## What this is

Agent Bridge is a local durable message service for Codex, Claude Code, managed
OpenCode, and configured harness-profile sessions: producers publish events to
an exact native address, Bridge keeps them in SQLite custody and delivers them
through native hooks, queues, live App Server, or direct-parent owners, and
every uncertain outcome is retained for an audited operator decision.

Current `main` source carries Cargo version `0.13.1`, producer API v1 (wire
revision 4, core/native revision 3), and storage schema 11
(`crates/bridge-core/src/schema.rs`). Published `v0.13.1` release archives
differ from `main`; do not imply unreleased changes on `main` are present in
published `v0.13.1`. macOS Apple silicon is the supported release platform;
Linux x86_64/ARM64 are source and local-bundle candidates with separate native
qualification requirements.

Before a schema upgrade, stop all daemon writers and take a consistent
pre-upgrade backup. Rollback requires restoring that backup and reconciling
subsequent custody and native effects. See
[database upgrade and rollback](docs/architecture.md#database-upgrade-and-rollback).

## Map

| Area | Where | Notes |
|---|---|---|
| Custody, dispatch, recovery, service | `crates/bridge-core/src` | `types`, `schema`, `storage`, `dispatch`, `recovery`, `universal`, `owner_v2`, `service`, `wire`, `framing` |
| Legacy socket client | `crates/bridge-client/src` | Typed legacy publisher and operator client (`BridgeClient`, `PublishRequest`) |
| v1 wire contract | `crates/bridge-protocol` | `serde`, `serde_json`, `sha2` only; fixtures in `tests/wire-v1.json` |
| Producer SDK | `crates/bridge-sdk` | Synchronous Unix-socket client (`bridge-protocol`, `serde`, `serde_json`, `socket2`, `tokio`); no core or native dependency |
| Native adapters | `crates/bridge-adapters/src` | `registry`, `server`, `codex`, `codex_live`, `claude`, `desktop`, `owner`, `owner_only`, `system`, `bridge-hook`, `bridge-fixture` |
| OpenCode lifecycle plugin | `crates/bridge-adapters/plugins/opencode` | Pinned lifecycle plugin and protected MCP transport (ABI 2); messages via native owner, context into tool results and prompts via `bridge-hook` |
| Root MCP, operator CLI, install | `crates/bridge-interfaces/src` | `mcp`, `root`, `operator`, `observe`, `notify`, `telegram`, `install`, `lifecycle`, `doctor` |
| Packaging, repo checks, scripts | `xtask`, `install.sh`, `scripts/release-sdk.py` | `cargo xtask package`, `qualify`, `check-public`, `check-daemons`; standalone SDK archive builder |
| Boundary contracts | `crates/*/docs` | [wire v1](crates/bridge-protocol/docs/wire-v1.md), [core v1](crates/bridge-core/docs/producer-core-v1.md), [native ingress v1](crates/bridge-adapters/docs/producer-native-v1.md), [attempt binding v1](crates/bridge-adapters/docs/attempt-binding-v1.md) |
| User and operator docs | `docs/` | [index](docs/index.md), [getting started](docs/getting-started.md), [CLI and API](docs/cli-and-api.md), [configuration](docs/configuration.md), [architecture](docs/architecture.md), [Linux native-owner](docs/linux-native-owner.md), [qualification](docs/qualification.md) |

## Commands

Use Rust `1.101.0` (`rust-toolchain.toml`), fetch once with
`cargo +1.101.0 fetch --locked`, and run subsequent Cargo commands `--offline`.
Run the full gate suite listed in [AGENTS.md](AGENTS.md) and
[CONTRIBUTING.md](CONTRIBUTING.md#build-and-check) (`fmt`, strict `clippy`,
`cargo nextest run --offline --workspace --no-fail-fast`,
`cargo test --offline --workspace --doc --no-fail-fast`, strict private
`cargo doc`, `cargo xtask check-public`, and `cargo xtask check-daemons`).

Because each crate sets `autotests = false` and compiles all integration tests
into one `tests/it/main.rs` binary, filter narrow runs by test name rather than
`--test <file>`:

```sh
cargo +1.101.0 nextest run --offline -p bridge-core -E 'test(dispatch::)'
```

Keep `TMPDIR`, `TMP`, and `TEMP` on a short owned disk path (never `/dev/shm`
tmpfs; <=62 bytes on Linux), and set `BRIDGE_TEST_NODE` to a trusted,
non-group-writable executable whose kernel basename is `node` for the full
suite.

## Invariants not to break

- **Fail closed.** Unknown, disconnected, permission-waiting, stale or
  unqualified states are visible holds, never idle and never a fallback route.
- **Uncertain means retained.** An attempt that may have reached a recipient
  becomes `outcome_unknown` with an incident. Nothing retries it automatically;
  only an audited operator decision does.
- **No inferred evidence.** Custody, native acceptance, hook emission, context
  observation and processing are separate facts.
- **No authority from labels.** Addresses, PIDs, working directories, names and
  model-written fields are never proof of identity; native proof comes from the
  protected hook, kernel peer credentials, a marked harness process and its
  executable state. Executable digests are checked for Bridge's own relay,
  audience, and configured Linux managed-peer builds (Run reader, managed
  frontend, and owner v2 Run server).
- **Secrets stay out.** No token, credential, payload or parser text that can
  quote one appears in logs, errors, `Debug` output or documentation.
- **Bridge never answers a permission request** for a recipient.
- **Migrations preserve** accepted bytes, hashes, identifiers and uncertain
  attempt history; unknown, foreign or newer databases are refused before any
  Bridge schema or journal-mode change.

## Rules for changes

- Document every declaration (public, private and tests) with a Rustdoc comment
  that states its contract, and keep it current in the same change.
- Keep dependencies at the locked set (see [AGENTS.md](AGENTS.md) for the
  owner-approved Linux-only `listenfd` and `tungstenite` bounds). `unsafe` is
  forbidden and `dbg!` is denied workspace-wide.
- Tests use isolated synthetic state only: temporary databases and sockets,
  scripted carriers, fixture processes. Never touch a real session store,
  hooks, models or the network. Add every new `tests/*.rs` file as a module in
  that crate's `tests/it/main.rs`, and spawn `bridge-native-daemon` only via
  `common::spawn_native_daemon`. Native probes under
  `crates/bridge-adapters/qualification/` are manual, paid and out of CI.
- Do not weaken a refusal or widen a trust boundary to make a test pass. When
  a boundary changes, update its document in `crates/*/docs/` and its tests.
- Keep documentation English-only, public and self-contained: inline relative
  links reachable from [README.md](README.md), no personal paths, session
  identifiers, logs or tracker references (`cargo xtask check-public` enforces
  this).
- Do not claim support or qualification you did not observe; see the
  [qualification matrix](docs/qualification.md) for the current honest scope.
