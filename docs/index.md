# Agent Bridge documentation

Documentation map for current `main` source (Cargo version `0.13.1`, storage
schema 11, producer API v1, Rust `1.101.0`). Published `v0.13.1` release archives
differ from `main`; verify the release manifest and changelog of any prebuilt
archive before assuming unreleased changes on `main` are included.

## Guides and references

- [Overview](../README.md) — problem statement, capabilities, quick start, and domain fit
- [Getting started](getting-started.md) — prerequisites, build, tests, full check gates, packaging, install, upgrade, and first message
- [CLI and API reference](cli-and-api.md) — `bridge` CLI, daemons, hooks, root MCP tools, diagnostics observer, producer v1 examples, and message framing
- [Configuration](configuration.md) — standalone `daemon.toml` and `interfaces.toml`, Linux `--system` service, grants, harness policies, native owners, and environment variables
- [Architecture](architecture.md) — components, SQLite custody, schema 11 upgrade/rollback, dispatch contract, retired recipient backlog, service protocol, and message format
- [Harness profiles](harness-profiles.md) — connecting Claude-hook-compatible harnesses and `hook-token` caller proofs via configuration without Bridge code changes
- [Producer integration](producer-integration.md) — onboarding external tools with `bridge-protocol` and `bridge-sdk`, lifetimes, recovery, and detached assertions
- [Qualification and support matrix](qualification.md) — macOS vs Linux status, exact observed builds, and explicit untested limits
- [Linux native-owner integration (development candidate)](linux-native-owner.md) — Linux deployment paths, Codex App Server and OpenCode 2.2.5 setup, protected MCP proxy, and owner wire contract

## Crate guides and boundary contracts

- [Native adapters](../crates/bridge-adapters/README.md) — trust model, delivery paths, restart recovery, and manual qualification probes
- [Interfaces](../crates/bridge-interfaces/README.md) — restricted root MCP, operator recovery guide, outbound Telegram notifier, packaging, and `bridge observe`
- [Producer SDK](../crates/bridge-sdk/README.md) — synchronous v1 Rust client, transport deadlines, and Linux managed-attempt pinning
- [Wire contract v1](../crates/bridge-protocol/docs/wire-v1.md) — NDJSON envelope, DTO bounds, fingerprints, and exact native reads
- [Pull v1 contract](../crates/bridge-protocol/docs/pull-v1.md) — opt-in standalone daemon and `--pull-gen` hook context exchange: request/reply bounds, cookie commit rules, and limits
- [Core contract v1](../crates/bridge-core/docs/producer-core-v1.md) — core producer authority, bounded root delivery, routes, and lifetimes
- [Native ingress contract v1](../crates/bridge-adapters/docs/producer-native-v1.md) — adapter channel registration, evidence claims, and audience assertions
- [Attempt binding v1](../crates/bridge-adapters/docs/attempt-binding-v1.md) — Linux managed-attempt private journal, B1/B2 wire, and owner v2 boundaries
- [Cross-account producer ingress v1](../crates/bridge-adapters/docs/producer-ingress-v1.md) — opt-in socket for one producer account: peer UID, publisher binding, and the narrow publish/status surface

## Project and agent files

- [AGENTS.md](../AGENTS.md) — actionable repository map, crates, scripts, `family.toml`, gates, invariants, and runbooks
- [Agent guide](../agent.md) — extended orientation for AI coding agents and new contributors
- [Agent Bridge skill](../skills/agent-bridge/SKILL.md) — agent-facing summary of when to use Bridge vs Agent Run or Agent Pool
- [Contributing](../CONTRIBUTING.md) — contribution workflow, code conventions, and tagged release process
- [Security policy](../SECURITY.md) — vulnerability reporting and same-user trust boundary
- [Changelog](../CHANGELOG.md) — release history
- [License](../LICENSE) — MIT license
