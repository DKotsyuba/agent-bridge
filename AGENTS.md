# AGENTS.md

Actionable map for coding agents and contributors working in Agent Bridge.
Extended orientation: [agent.md](agent.md). Human workflow: [CONTRIBUTING.md](CONTRIBUTING.md).
Full docs map: [docs/index.md](docs/index.md).

## Current source and platform scope

- **Source state:** `main` currently carries Cargo version `0.13.1`, storage
  schema 11 (`crates/bridge-core/src/schema.rs`), producer API v1 (wire
  revision 4, core/native revision 3), and Rust `1.101.0` (`rust-toolchain.toml`).
  Published `v0.13.1` release archives differ from `main`; do not imply
  unreleased changes on `main` are in published `0.13.1`.
- **Platforms:** macOS Apple silicon is the supported release platform; Linux
  x86_64 and ARM64 are source and local-bundle candidates. Native qualification
  is route-specific and manual; see [docs/qualification.md](docs/qualification.md).
  Windows is unsupported.

## Entry points, crates, and scripts

| Path | Role / entry points |
|---|---|
| `crates/bridge-core` | Core library + `bridge-daemon` (SQLite schema 11 custody, framing, dispatch, recovery, v1/legacy socket service) |
| `crates/bridge-client` | Typed legacy publisher and operator socket client (`BridgeClient`, `PublishRequest`) |
| `crates/bridge-protocol` | Dependency-light v1 wire DTOs, strict JSON decoding, canonical fingerprints, `peer_proof`, `attempt`, `managed_owner` |
| `crates/bridge-sdk` | Synchronous v1 producer client (`bridge-protocol`, `serde`, `serde_json`, `socket2`, `tokio`); examples `producer`, `publish` |
| `crates/bridge-adapters` | `bridge-native-daemon` (standalone, Linux `--system`, offline `--retire-backlog`), `bridge-hook` (hook + `mcp-proxy`), `bridge-fixture`, Codex/Claude/owner-only carriers, registry, manual probes under `qualification/` |
| `crates/bridge-adapters/plugins/opencode` | First-party OpenCode lifecycle and `native-context` (ABI 2) plugin (`index.js`, `package.json`, `index.test.js`); messages via native owner, context into tool results and prompts via `bridge-hook` |
| `crates/bridge-interfaces` | `bridge` CLI (`version`, `send`, `observe`, `operator`, `notify`, `package`, `verify`, `self-install`, `rollback`, `service`, `doctor`), `bridge-root-mcp`, `bridge-root-relay` |
| `xtask` | Workspace automation: `cargo xtask package`, `qualify --prefix DIR`, `check-public`, `check-daemons` |
| `install.sh` | Pre-execution SHA-256 bundle verifier and installer (`bridge-bundle-v1`) |
| `scripts/release-sdk.py` | Builds and tests the standalone `bridge-protocol` + `bridge-sdk` source archive using locked dependency identities |
| `skills/agent-bridge/SKILL.md` | Agent-facing skill summary of Bridge's purpose and domain boundary |

## Managed family metadata (`family.toml`)

Root `family.toml` (there is no `.family/family.toml` in this repository) records
family-level metadata for `agent-bridge`: environment prefix `AGENT_BRIDGE_`,
resident process / local state / `stdio` + `unix-socket` profiles, supported MCP
protocol revisions (`2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`),
candidate targets (`aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`,
`aarch64-unknown-linux-gnu`), empty `qualified_targets`/`qualified_hosts`
(`qualification = "not_verified"`), and the `bridge-bundle-v1` /
`local-build-digest` delivery profile. Leave `family.toml` untouched unless the
task explicitly authorizes changing family metadata.

## Checks and test rules

Run `cargo +1.101.0 fetch --locked` once, then run all Cargo commands `--offline`
using Rust `1.101.0`. Before finishing code or doc changes, run every gate below
(CI runs these on `macos-15` and `ubuntu-24.04` in `.github/workflows/ci.yml`):

```sh
cargo +1.101.0 fmt --all --check
cargo +1.101.0 clippy --offline --workspace --all-targets -- -D warnings
BRIDGE_TEST_NODE="$(command -v node)" cargo +1.101.0 nextest run --offline --workspace --no-fail-fast
cargo +1.101.0 test --offline --workspace --doc --no-fail-fast
RUSTDOCFLAGS="-D warnings" cargo +1.101.0 doc --offline --workspace --no-deps --document-private-items
cargo +1.101.0 xtask check-public
cargo +1.101.0 xtask check-daemons
```

- **Temporary directory:** set `TMPDIR`, `TMP`, and `TEMP` to a short owned
  directory on disk (never tmpfs such as `/dev/shm` because trusted-path checks
  reject world-writable parents; keep <=62 bytes on Linux so Unix socket paths
  stay under 108 bytes), without a group-writable default ACL, with `umask 077`.
- **Node for full tests:** `BRIDGE_TEST_NODE` must be an absolute, trusted,
  non-group-writable executable whose kernel basename is `node` (needed for
  deterministic Desktop regressions; not required to build or run Bridge or the
  SDK).
- **Integration-test layout:** each crate compiles its integration tests as one
  `tests/it/main.rs` binary with `autotests = false`. Add every new `tests/*.rs`
  file there as a module (`cargo xtask check-public` enforces both). A test
  re-running itself with `--exact` must pass the module-qualified test name.
- **Test daemon hygiene:** any test spawning `bridge-native-daemon` must use
  `common::spawn_native_daemon` (a `ChildGuard` that kills and reaps on failure);
  run `cargo xtask check-daemons` after tests to verify no test daemon survived.
- **Synthetic tests only:** unit and integration tests use isolated synthetic
  state only (temporary DBs/sockets, scripted carriers, `bridge-fixture`). Never
  touch real session stores, hooks, models, or the network. Manual probes under
  `crates/bridge-adapters/qualification/` stay out of `cargo test` and CI.

## Non-negotiable invariants and rules

- **Fail closed:** unknown, disconnected, permission-waiting, stale, or
  unqualified states are visible holds, never idle and never a fallback route.
- **Never retry uncertain delivery:** an attempt that may have reached a
  recipient becomes `outcome_unknown` with an incident; only an audited operator
  decision resolves or retries it.
- **Never infer evidence or identity from labels:** custody, native acceptance,
  hook emission, context observation, and processing are separate facts; native
  proof comes from protected hooks, kernel peer credentials, marked harness
  processes, and loaded executable state.
- **Never log secrets or payloads:** no token, credential, payload, or parser
  text quoting one may appear in logs, errors, `Debug` output, or docs. Bridge
  never answers a permission request for a recipient.
- **Migrations preserve history:** forward migrations preserve accepted bytes,
  hashes, identifiers, and uncertain attempt history; unknown, foreign, or newer
  databases are refused before any Bridge schema or journal-mode change.
- **Code quality and lints:** document every declaration (public, private, and
  tests) with Rustdoc stating its contract; `unsafe_code = "forbid"` and
  `dbg_macro = "deny"` workspace-wide; update matching `crates/*/docs/` files
  when any wire/core/native boundary changes.
- **Dependencies:** keep the locked set; adding a crate requires prior review.
  - Owner-approved Linux-only `listenfd =1.0.2` for safe inherited socket
    ownership: keep its use at single-threaded frontend startup and retain
    kernel parent/UID checks.
  - Owner-approved Linux-only `tungstenite =0.30.0` with `handshake` feature
    only for the protected live Codex App Server route: no TLS features or new
    network listeners; keep exact peer/incarnation and registry fences.
- **Public documentation hygiene:** English only; inline relative links reachable
  from `README.md` with valid `#fragment` headings; no private host paths,
  personal directories, private doc names, or internal tracker IDs
  (`cargo xtask check-public` enforces this).

## Runbooks and boundary contracts

- Install, package, verify, upgrade, and rollback: [docs/getting-started.md](docs/getting-started.md)
- Schema 11 upgrade/rollback and retired backlog: [docs/architecture.md#database-upgrade-and-rollback](docs/architecture.md#database-upgrade-and-rollback), [docs/architecture.md#retired-recipient-backlog](docs/architecture.md#retired-recipient-backlog)
- CLI, daemon, root MCP, and observer reference: [docs/cli-and-api.md](docs/cli-and-api.md)
- Standalone and Linux `--system` configuration: [docs/configuration.md](docs/configuration.md)
- Linux native-owner integration (development candidate): [docs/linux-native-owner.md](docs/linux-native-owner.md)
- Operator recovery and Telegram notifier: [crates/bridge-interfaces/README.md#operator-recovery-guide](crates/bridge-interfaces/README.md#operator-recovery-guide)
- Manual native qualification probes: [crates/bridge-adapters/README.md#manual-native-qualification-probes](crates/bridge-adapters/README.md#manual-native-qualification-probes)
- Contracts: [wire v1](crates/bridge-protocol/docs/wire-v1.md), [core v1](crates/bridge-core/docs/producer-core-v1.md), [native ingress v1](crates/bridge-adapters/docs/producer-native-v1.md), [attempt binding v1](crates/bridge-adapters/docs/attempt-binding-v1.md)
