# Agent Bridge

When a background job finishes or another coding agent has an answer, how do you get that
message into the right chat without losing it or sending it twice? Agent Bridge is a local
message service for Codex, Claude Code, and managed OpenCode sessions that delivers to one
exact running session and tells you honestly whether it arrived.

## What you can do

- **Reach the exact chat.** Address one specific running session instead of guessing by
  folder, process name, or "latest chat."
- **Deliver while busy or idle.** Active sessions receive messages at natural hook points;
  idle sessions use native queues or owners (OpenCode supports idle messages only).
- **Avoid silent drops and duplicates.** Messages stay saved on disk until delivered,
  unreachable chats stay visibly held, and uncertain sends wait for a human decision.
- **Connect any tool cleanly.** Works with coding sessions, CLIs, and background workers
  without modifying Agent Bridge.

## Quick start

Requires macOS Apple silicon (supported release target) or Linux x86_64/ARM64
([development candidate](docs/linux-native-owner.md); native wake is route-specific;
Windows unsupported), a C compiler, Bash with `sha256sum` or `shasum`, and
[rustup](https://rustup.rs) (Rust 1.101.0). Current `main` source differs from published
`v0.13.0` release archives; crates are not on crates.io.

```sh
cargo +1.101.0 fetch --locked
cargo +1.101.0 xtask package
```

A successful run builds the release binaries offline, writes a verified local bundle under
`dist/`, and prints its manifest and SHA-256 digest for `./install.sh`. Follow
[Getting started](docs/getting-started.md) to install, start the services, and send your
first message.

## How it fits

Suppose you start a long test run in a background worker and keep coding in your chat. When
the worker finishes, it passes the result to Agent Bridge addressed to your exact session.
Bridge stores it on disk, delivers it into that chat labeled as external data, and reports
whether the host accepted it.

Agent Bridge only delivers messages to running sessions — it does not start agents (use
Agent Run) or coordinate group discussions (use Agent Pool).

## Documentation

- [Documentation map](docs/index.md) — full index of guides, contracts, and project docs
- [Getting started](docs/getting-started.md) — prerequisites, tests, installation, and first run
- [CLI and API reference](docs/cli-and-api.md) — CLI commands, MCP tools, SDK examples, and framing
- [Configuration](docs/configuration.md) — daemon, adapter, grant, and Linux system service setup
- [Architecture](docs/architecture.md) — custody store, upgrades, dispatch rules, and recovery
- [Qualification and support matrix](docs/qualification.md) — macOS/Linux status and untested limits
- [AGENTS.md](AGENTS.md) — contributor and coding-agent repository map
