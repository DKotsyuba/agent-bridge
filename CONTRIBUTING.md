# Contributing

Thank you for helping. Agent Bridge handles message custody and delivery
evidence, so changes are judged first on whether they keep its guarantees:
fail closed, never infer evidence, never repeat an uncertain delivery.

## Before you start

- Open an issue to discuss anything that changes delivery semantics, the
  producer API, the database schema, or what a hook, adapter or credential is
  trusted to do. Bug fixes and documentation corrections can go straight to a
  pull request.
- Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md),
  not in an issue or pull request.
- The supported release platform is macOS on Apple silicon; Linux x86_64/ARM64
  source and local-bundle candidates run the same synthetic checks. Portable
  code is welcome, but a change must not claim support for another platform
  without a way to verify it.

## Build and check

Use the pinned toolchain (`rust-toolchain.toml`, Rust 1.101.0) and fetch
dependencies once; later commands run offline against `Cargo.lock`.

```sh
cargo +1.101.0 fetch --locked
cargo +1.101.0 fmt --all --check
cargo +1.101.0 clippy --offline --workspace --all-targets -- -D warnings
BRIDGE_TEST_NODE="$(command -v node)" cargo +1.101.0 nextest run --offline --workspace --no-fail-fast \
  && cargo +1.101.0 test --offline --workspace --doc --no-fail-fast
RUSTDOCFLAGS="-D warnings" cargo +1.101.0 doc --offline --workspace --no-deps --document-private-items
cargo +1.101.0 xtask check-public
cargo +1.101.0 xtask check-daemons
```

These are the checks CI runs on `macos-15` and `ubuntu-24.04`. Test environment
and hygiene rules:

- **Temporary directory:** set `TMPDIR`, `TMP` and `TEMP` to a short directory
  you own on disk (never tmpfs such as `/dev/shm`, because trusted-path checks
  reject world-writable parents). Leave room for a seven-digit PID and a socket
  name plus its terminator: on Linux, a temporary root longer than 62 bytes can
  exceed the 108-byte Unix socket path limit. Use a private root without a
  group-writable default ACL and run the suite with `umask 077`. Lifecycle
  startup and `private_directory` create new state and channel directories with
  private permissions atomically.
- **Integration-test layout:** each crate sets `autotests = false` and compiles
  its integration tests as one `tests/it/main.rs` binary (`cargo xtask
  check-public` rejects any `tests/*.rs` file omitted there). Self-re-running
  tests pass module-qualified `--exact` names.
- **Daemon cleanup:** any test starting `bridge-native-daemon` must spawn it
  through `common::spawn_native_daemon` (a `ChildGuard`) so a failed assertion
  cannot leave it running; `cargo xtask check-daemons` runs after the tests and
  fails when a daemon whose command line points into `TMPDIR`, `TMP` or `TEMP`
  survived (it only reports, it never kills).
- **Node for full tests:** set `BRIDGE_TEST_NODE` to an absolute Node.js
  executable (`command -v node`); the full workspace tests, including the
  deterministic Desktop regressions, require it and fail without it. Node is not
  needed to build or use Bridge or the SDK. Its resolved executable must be
  trusted and non-group-writable, with kernel basename `node`.
- **Synthetic state only:** tests must use only isolated synthetic state (fresh
  temporary databases, private sockets, scripted carriers and `bridge-fixture`
  processes) and never touch real Codex, Claude Code or OpenCode stores,
  sessions or hooks, call a model, or use the network.

The native probes in `crates/bridge-adapters/qualification/` need real harness
builds, may spend model budget and read host state. They are run deliberately by
a maintainer, never from `cargo test` or CI, and a contributor does not need
them for an ordinary change. See
[manual qualification probes](crates/bridge-adapters/README.md#manual-native-qualification-probes)
and the [qualification matrix](docs/qualification.md).

### Known operational and hardening notes

- The unreleased schema-2 route journal embedded managed receipts. If migration
  to the separate managed journal cannot commit, Bridge preserves the scrubbed
  embedded ledger and refuses managed operations until repair. Legacy route
  writes can continue, but a nearly full retained ledger can still exhaust the
  shared snapshot limit in that recovery state. Released schema-1 stores do not
  contain that embedded ledger.
- Managed hook ingress currently relies on the verified harness ancestry and the
  restricted managed role; it does not pin the hook executable. A future
  hardening change should verify the actual `bridge-hook` peer against an
  explicitly pinned build without weakening the same-incarnation and role
  fences.
- Managed journal key fences are permanent and currently consume per-store space
  even after an issuer namespace is retired. The 16 MiB byte limit can be
  reached before the 65,536-slot fence limit; the actual number depends on the
  records retained. With the daemon configuration supplied, `bridge doctor`
  reports the fence count, remaining reserved slots and journal byte headroom as
  a point-in-time observation. Neither remaining figure guarantees that a new
  invocation will fit. Namespace-level compact fences are future work.

## Code conventions

- Every declaration, including private ones and tests, has a Rustdoc comment
  that states its contract: meaning of inputs, result, failure modes, side
  effects and invariants. Update the comment in the same change as the code.
- Keep dependencies at the locked set. Adding a crate needs a prior discussion
  and a reason the standard library or an existing dependency cannot serve (see
  [AGENTS.md](AGENTS.md) for the owner-approved Linux-only `listenfd` and
  `tungstenite` bounds).
- `unsafe` is forbidden and `dbg!` is denied workspace-wide.
- Never print or log credentials, tokens, payloads or parser text that can
  quote a value; keep errors secret-safe.
- A change to a documented boundary (wire v1, core v1, native ingress v1,
  attempt binding v1) updates the matching document under `crates/*/docs/` and
  its tests together.
- Add a test that fails without your change. For a safety rule, prove the test
  detects a real violation: break the behavior on purpose, see it fail, restore
  it.

## Documentation

Documents are English-only plain Markdown reachable from [README.md](README.md)
(typically via [docs/index.md](docs/index.md)). Use inline relative links;
`cargo xtask check-public` fails on a broken link or fragment, an unreachable
document, an owner-specific path or a private tracker identifier. Describe what
current source does and what was actually observed; distinguish unreleased
`main` changes from published release archives, do not claim a qualification
that was not run, and keep personal paths, session identifiers and logs out of
the repository.

## Tagged releases

Update the workspace and plugin versions, lockfile, current-version examples and
changelog together. Push the release commit to `main` and wait for its macOS and
Linux `ci` jobs to succeed before pushing an annotated `v<version>` tag.
The [release workflow](.github/workflows/release.yml) refuses a different version
or a commit without those successful checks. It builds both platform bundles,
exercises isolated install/upgrade/rollback (`cargo xtask qualify`), installs
the exact final bundle, generates signed provenance (`.sigstore.jsonl`) and
`checksums.sha256`, tests the standalone SDK source archive
(`scripts/release-sdk.py`) and publishes only after both jobs pass. Assets are
staged in a draft and never overwritten; a partial failed upload requires
inspecting that draft before recovery. Each platform archive contains the
bundle, installer and digest of its own `bundle/SHA256SUMS`.

## Commits and pull requests

Use [Conventional Commits](https://www.conventionalcommits.org/) such as
`fix(storage): preserve the current file on stale writes`. Keep a pull request
to one concern, describe the behavior change and the checks you ran, and update
[CHANGELOG.md](CHANGELOG.md) for user-visible changes.

By contributing you agree that your work is licensed under the [MIT
license](LICENSE).
