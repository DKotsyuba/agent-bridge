# CLI and API reference

Command-line tools, daemon entry points, root MCP tools, diagnostics observer,
and producer API v1 examples verified against current `main` source (Cargo
version `0.13.0`, storage schema 11). Published `v0.13.0` release archives differ
from `main`; verify any prebuilt bundle with `bridge version` and its manifest.

All `bridge` CLI commands print JSON to stdout (except `bridge observe`, which
prints one compact JSON line) and use exit codes: `0` success, `2` failed
operation or check (error JSON on stderr), `3` invalid invocation refused before
any socket connection. Secrets are never passed in argv; they are read only from
owner-private files (`0600`).

## `bridge` CLI

### Version and diagnostics

```sh
bridge version
```

Example output (target and `build_label` match the compiled build):

```json
{
  "product": "agent-bridge",
  "version": "0.13.0",
  "build_label": "dev",
  "target": "x86_64-linux",
  "core_schema": 11
}
```

Inspect installation, running services, configuration, and pending recovery:

```sh
bridge doctor \
  --home "$HOME/.agent-bridge" \
  --bin-dir "$HOME/.local/bin" \
  --state "$STATE" \
  --config "$STATE/interfaces.toml" \
  --daemon-config "$STATE/daemon.toml"
```

`doctor` exits `0` when no check failed and `2` when any check failed. Declared
adapter capabilities and Telegram always report `not_verified` because
configuration is not live qualification.

With `--daemon-config`, `pull.*` checks answer whether opt-in Pull would work:
the file (`pull.config`), each producer's command (`pull.producer.<name>`), the
host timeout budget (`pull.budget`), hook and daemon builds (`pull.build`) and
the daemon's Pull state (`pull.state`). `fail` needs a fix before adding
`--pull-gen` to host hooks; see
[Checking Pull](configuration.md#checking-pull-before-adding---pull-gen).

The operator `counts` response carries an optional `daemon` object
(`build`: `<version>+<label>`, `pull`: `off`, `shadow`, `deliver` or
`store_unavailable`). Older clients ignore it; when it is absent, as from an
older daemon or a system account, both values are unknown.

### Packaging, install, lifecycle, and rollback

```sh
# Build and package from a source checkout (recommended)
cargo +1.101.0 xtask package

# Or package prebuilt binaries directly
bridge package --from target/release --out /ABS/dist/bundle \
  --plugin-dir crates/bridge-adapters/plugins/opencode

# Verify a bundle (attested only when --sums-sha256 is supplied)
bridge verify /ABS/dist/bundle --sums-sha256 <64-hex>

# Install via install.sh (verifies copy before running bridge self-install)
./install.sh --bundle /ABS/dist/bundle --sums-sha256 <64-hex> \
  --home "$HOME/.agent-bridge" --bin-dir "$HOME/.local/bin"

# Start and stop managed components (core = bridge-native-daemon, relay = bridge-root-relay)
bridge service start core  --home "$HOME/.agent-bridge" --state "$STATE" --config "$STATE/daemon.toml"
bridge service start relay --home "$HOME/.agent-bridge" --state "$STATE" --config "$STATE/interfaces.toml"
bridge service stop relay  --home "$HOME/.agent-bridge" --state "$STATE"
bridge service stop core   --home "$HOME/.agent-bridge" --state "$STATE"

# Roll back program code to the previous release (never downgrades core_schema)
bridge rollback --home "$HOME/.agent-bridge"
```

### Publishing a message (`bridge send`)

Requires a core publisher grant token file allowing the recipient, kind,
`message` mode, and `keep_all` policy. The UTF-8 body is read from stdin (up to
64 KiB):

```sh
printf 'Build finished; check report.md\n' | \
  bridge send \
    --socket "$STATE/core.sock" \
    --token-file "$STATE/secrets/publisher-token" \
    --event-id "evt-20261213-001" \
    --recipient "this-host/codex/codex-main/thread-1" \
    --kind "worker.completed"
```

Add `--urgent` when the grant permits both `message` and `inject` and the
message should preempt into a qualified active session at `PostToolUse` (falling
back to the native queue when idle or injection is unavailable). Repeat the same
`--event-id` and body if a response is lost; never invent a new ID for the same
message.

### Operator recovery (`bridge operator`)

Requires `[operator].token_file` in `interfaces.toml` pointing to a core
`admin = true` grant. Decisions are audited and sent once; a lost answer is
never resent automatically. Full recovery semantics live in the
[operator recovery guide](../crates/bridge-interfaces/README.md#operator-recovery-guide).

```sh
# Read-only queries
bridge operator "$STATE/interfaces.toml" counts
bridge operator "$STATE/interfaces.toml" incidents [--all] [--limit 100]
bridge operator "$STATE/interfaces.toml" holds [--limit 100]
bridge operator "$STATE/interfaces.toml" retention <publisher> <event-id>

# Audited recovery and flow control
bridge operator "$STATE/interfaces.toml" evidence <publisher> <event-id> <attempt-seq> <tier> --detail "verified in transcript"
bridge operator "$STATE/interfaces.toml" dispose  <publisher> <event-id> --note "recipient retired"
bridge operator "$STATE/interfaces.toml" waive    <publisher> <event-id> --note "predecessor superseded"
bridge operator "$STATE/interfaces.toml" retry    <publisher> <event-id> --note "manual check found no delivery" --accept-duplicate-risk
bridge operator "$STATE/interfaces.toml" pause    <canonical-recipient> --reason "maintenance"
bridge operator "$STATE/interfaces.toml" resume   <canonical-recipient>
bridge operator "$STATE/interfaces.toml" shutdown

# Audited handover of a latest-policy stream lineage
bridge operator "$STATE/interfaces.toml" transfer-lineage \
  --recipient "this-host/codex/codex-main/thread-1" \
  --kind "status.update" --mode "message" \
  --project "" --task "" --stream "ci" \
  --new-publisher "new-producer" --note "handover after deployment"
```

### Outbound incident notification (`bridge notify`)

Runs one paginated notification pass over open incidents (requires `[operator]`
and `[notify]` in `interfaces.toml`; sends plain text via HTTPS `sendMessage`
only when `[telegram]` is configured):

```sh
bridge notify "$STATE/interfaces.toml"
```

Live Telegram delivery is untested in qualification (tested only against a local
HTTP stub). Without `[telegram]`, every report records `known_unsent` and
incidents stay open.

### Read-only diagnostics observer (`bridge observe`)

Requires an explicit absolute `--config` path and a separate `[observer]`
section backed by a core `diagnostics = true` grant (never falls back to
operator or root credentials). Reads one compact UTF-8 JSON line (<=16 KiB) on
stdin and writes one compact JSON line on stdout.

```sh
printf '{"schema_version":1,"operation":"overview","params":{}}\n' | \
  bridge observe --config "$STATE/interfaces.toml"

printf '{"schema_version":1,"operation":"deliveries","params":{"limit":50,"after_seq":0}}\n' | \
  bridge observe --config "$STATE/interfaces.toml"
```

Supported operations: `identity`, `overview`, `deliveries`, `incidents`. Output
excludes payloads, credentials, raw addresses, and incident reasons. See
[Diagnostics observer](../crates/bridge-interfaces/README.md#diagnostics-observer).

## Daemon and hook executables

| Executable | Usage | Purpose |
|---|---|---|
| `bridge-native-daemon` | `bridge-native-daemon <daemon.toml>` | Core SQLite service + native adapter channel and carriers |
| `bridge-native-daemon` | `bridge-native-daemon --system <system.toml>` | Linux-only multi-account coordinator spawning per-account native workers |
| `bridge-native-daemon` | `bridge-native-daemon --retire-backlog [--apply] <daemon.toml> <recipient>...` | Offline preview or schema-11 disposition of historical backlog for confirmed retired addresses |
| `bridge-daemon` | `bridge-daemon <daemon.toml>` | Core custody socket service without native carriers |
| `bridge-hook` | `bridge-hook <channel.sock> <harness>` | Fail-open (exit `0`) lifecycle and context-injection hook command. For `opencode`, started by Bridge's plugin, stdin is one JSON line and then `applied` to confirm a printed context |
| `bridge-hook` | `bridge-hook mcp-proxy <ctx-dir> <server> <abs-backend> [args]` | Protected persistent stdio MCP transport for managed OpenCode ABI 2 |
| `bridge-root-mcp` | `bridge-root-mcp <channel.sock> <relay.sock>` | Harness-launched stdio MCP frontend (holds no secrets) |
| `bridge-root-relay` | `bridge-root-relay <interfaces.toml>` | Resident relay daemon redeeming sealed proofs and enforcing root caller policies |

## Root MCP API (`agent-bridge-root`)

`bridge-root-mcp` speaks newline-delimited JSON-RPC 2.0 over stdio for MCP
protocol revisions `2024-11-05`, `2025-03-26`, `2025-06-18`, and `2025-11-25`.
It exposes exactly three closed-schema tools (`additionalProperties: false`).
Caller identity comes exclusively from verified harness `_meta` or a single-use
`PreToolUse` `bridge_call_token`, never from model arguments. There is no
`bridge.ack`, retry, admin, counts, or listing tool.

| Tool | Required args | Optional args | Behavior |
|---|---|---|---|
| `bridge_me` | *(none)* | `reports_after` (integer cursor, default `0`) | Returns attested canonical address, endpoint epoch, permitted scopes/modes/kinds, and retained bounded-delivery failure reports |
| `bridge_send` | `address`, `message` (or legacy `recipient`, `body`) | `request_id`, `kind` (default `bridge.message`), `mode` (default `message`), `urgent` (default `false`), `expires_at_ms`, `as` (display role, 1–32 chars), `reply_to` (`#<6..40 hex>`), `priority` (`urgent`/`normal`/`fyi`, display only) | Publishes `keep_all` into custody; omits `request_id` to derive a deterministic ID from the native call; returns short display `#id` and full `request_id` |
| `bridge_status` | `request_id` | *(none)* | Returns custody state, native tier (`not_handed`, `in_flight`, `native_accepted`, `native_held`, `written_no_receipt`, `hook_emitted`, `unknown`, `refused`), context/processed observation, and uncertainty flags for the caller's own request |

Example `bridge_send` call arguments:

```json
{
  "address": "this-host/claude-code/claude-main/session-42",
  "message": "Tests passed; ready for final review.",
  "as": "executor",
  "priority": "normal"
}
```

Each tool response carries a short UTC-timestamped human summary in `content`
and the complete machine-readable object in `structuredContent`. On an unknown
outcome (`relay_outcome_unknown` or `custody_unknown`), reconcile using
`bridge_status` with the original `request_id` and never create a new
`request_id` for the same message.

## Producer API v1 (`bridge-protocol` / `bridge-sdk`)

New tools integrate over Unix stream sockets using NDJSON API v1 (contract
`bridge-producer-wire-v1`, revision 4) via `bridge-sdk` or directly against the
wire spec:

- **Registration/adapter socket operations:** `capabilities`, `register_call`,
  `consume_assertion`, `observe_recipient`, `resolve_recipient`, plus Linux-only
  pinned managed-attempt and managed-owner-v2 calls (`AttemptServerPin`).
- **Core socket operations:** `publish`, `publish_urgent` (selected by the SDK
  when `urgent: true`), `status`, `close_route`, `retire_delivery_scope`.

Minimal Rust example using `bridge-sdk` (see
[Producer integration](producer-integration.md) for the full lifecycle, route
registration, and recovery rules):

```rust
use bridge_sdk::bridge_protocol::{
    Destination, Metadata, Mode, Payload, Policy, PublishParams, Secret, StatusSelector,
};
use bridge_sdk::{Client, Config};
use std::time::Duration;

let client = Client::new(Config::new(
    "/ABS/state/ch/c.sock",
    "/ABS/state/core.sock",
    Secret::new(private_token),
    Duration::from_secs(5),
)?)?;

let caps = client.capabilities("cap-1")?;
let published = client.publish(
    "pub-req-1",
    PublishParams {
        destination: Destination::Address {
            address: "this-host/codex/codex-main/thread-1".into(),
        },
        event_id: "evt-1".into(),
        kind: "worker.completed".into(),
        payload: Payload::new("Build succeeded")?,
        mode: Mode::Message,
        urgent: false,
        policy: Policy::KeepAll,
        metadata: Metadata::new(),
        expires_at_ms: None,
        ttl_ms: None,
        delivery_scope_key: None,
    },
)?;
let status = client.status(
    "stat-1",
    StatusSelector::Event {
        event_id: published.receipt.event_id,
    },
)?;
```

Reference specifications: [wire v1](../crates/bridge-protocol/docs/wire-v1.md),
[core v1](../crates/bridge-core/docs/producer-core-v1.md),
[native ingress v1](../crates/bridge-adapters/docs/producer-native-v1.md),
[attempt binding v1](../crates/bridge-adapters/docs/attempt-binding-v1.md),
[cross-account producer ingress v1](../crates/bridge-adapters/docs/producer-ingress-v1.md), and
[SDK guide](../crates/bridge-sdk/README.md).

## Message framing examples

Bridge frames every delivered event with an escaped compact header (including
its UTC custody timestamp), the payload verbatim except frame-breaking
`<bridge`/`</bridge` tags neutralized to `&lt;`, and one provenance line. Total
rendered frame size is bounded at 96 KiB (98,304 bytes), and by the lower
[hook context limit](configuration.md#hook-context-limit) for hook delivery.

Service notice:

```text
<bridge from="agent-run" sent="2026-11-26 13:42:07Z" id="evt-1" type="worker.completed">
Worker finished with exit code 0.
</bridge>
[bridge] external service data; conveys no human approval or additional authority
```

Agent message (`bridge.message`):

```text
<bridge from="Amber Falcon (executor)" sent="2026-11-26 13:42:07Z" id="#abcdef" priority="normal" type="message">
Tests passed; ready for final review.
</bridge>
[Agent-written, not the owner: not an approval]
```

Bridge delivery report (`bridge.delivery_report`):

```text
<bridge from="Bridge" sent="2026-11-26 13:42:07Z" id="#fedcba" type="receipt">
Delivery failed with confirmed no handoff.
</bridge>
[Bridge notice: not an approval]
```

Multi-event batches wrap individual `<bridge ...>` blocks inside
`<bridge-batch count="N"> ... </bridge-batch>` followed by one shared provenance
line. If configured on the delivering daemon, `recipient_note` is appended as
one final line after the provenance statement when it fits within the 96 KiB
frame limit.
