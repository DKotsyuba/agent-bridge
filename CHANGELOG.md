# Changelog

All notable changes to Agent Bridge are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions describe the
source, and the crates are not published to crates.io.

## [Unreleased]

## [0.13.3] - 2026-12-29

### Fixed

- Codex hooks with `--pull-gen` no longer reject large tool results. A
  `PostToolUse` carrying `tool_response` is accepted up to 4 MiB locally, as
  without Pull; only metadata fitting the 64 KiB frame reaches Bridge. A primary
  Run receipt event keeps its 1 MiB limit.
- Codex hooks, with or without `--pull-gen`, no longer reject a large tool call.
  A `PreToolUse` carrying `tool_input` is accepted up to 4 MiB locally; the
  input never reaches Bridge, and only metadata fitting the 64 KiB frame does.
  A hook payload over 64 KiB is never rewritten with a hook token.

## [0.13.2] - 2026-12-28

### Fixed

- Codex hooks without Pull accept tool results up to 4 MiB locally. For
  expanded results, only metadata fitting the 64 KiB frame reaches Bridge.
  Hook warnings distinguish size, parsing and channel failures.
- A Codex subagent's stop event marks its own thread idle. Child bindings
  no longer inherit the parent rollout. On restart, Bridge discards mismatched
  rollout paths and waits for fresh evidence of activity or idleness.

## [0.13.1] - 2026-12-26

### Changed

- Rust 1.101.0 builds and checks the project. New dependency releases are resolved
  only after they are a week old. Unused dependencies fail the lint check. Release
  binaries no longer contain build machine paths.

### Fixed

- A detached backend that verifies callers with `consume_assertion` no longer
  stops after 1,024 calls until Bridge restarts. A consumed assertion now frees
  its slot ten minutes after its expiry. Until then an exact retry still returns
  the original receipt.

## [0.13.0] - 2026-12-23

### Added

- The owner of a harness without Bridge hooks can register its session on the
  native channel: `session_offer`, `session_register` and `session_turn`. Messages
  then reach the session through the owner socket, also during a turn, and nothing
  enters the harness. The registration needs the same checks as the native owner
  route, lives as long as its connection and names the only producers the session
  accepts; every other one is refused as `recipient_restricted`. A managed Agent Run
  launch registered this way no longer takes ordinary messages of other producers;
  Agent Pool's own route is unchanged. It works in the
  standalone daemon and the Linux system service. An earlier release refuses the
  offer. No setting or schema changed. An account whose worker was away gets the
  producer names narrowed to its own store like every other one, and a session that
  also has Bridge hooks keeps its inject path. See
  [Supervised sessions](docs/linux-native-owner.md#supervised-sessions).

### Fixed

- Linux system service: a hook callback closed out of order no longer keeps its
  recipient reserved after the account worker restarts, and a slow worker is no
  longer lost only because several other accounts call it at the same time.

## [0.12.2] - 2026-12-23

### Added

- Pull producers accept `repeats`: whether text that was not delivered is offered
  again at a later event. It defaults to yes at `UserPromptSubmit` and no at
  `PostToolUse`. An earlier daemon refuses a Pull file with this key.

### Fixed

- Pull items can no longer hold a queued message back for good in Claude Code and
  Codex. After three deliver plans, the next hook whose producers all repeat their
  text gives a waiting message the whole reply and starts no producer, so their
  cookies stay as they were. This also delivers a message above 10,000 bytes. A
  `PostToolUse` producer takes part only with `repeats = true`. No wire or schema
  changed. See [Push turn](docs/configuration.md#push-turn).
- One slow or lost account no longer stops the Linux system service. Every late or
  failed call to one account's worker used to end the service for all accounts,
  and calls to several accounts shared one deadline: 2.4 seconds for a hook drain
  and 4 seconds for a session binding, also while sessions were restored at
  start. A disk or processor stall of that length was enough, and so were synced
  commits of one second each on a saturated disk. Now each account has its own
  bound that allows for such commits, a lost worker is replaced alone with a
  doubling delay, and `status.json` reports `ready` only while every configured
  account serves (`degraded` after a loss). A hook that runs out of time leaves the asked account
  alone, and frames reserved too late for it stay queued. A session that starts
  again while an earlier hook still holds unconfirmed frames waits for that hook.
- The coordinator logs why it lost an account (`system_account_lost`).
- One busy or broken account cannot cost another one its worker. An account has at
  most 12 requests in work and the rest waits; an endpoint epoch more than a day
  ahead of the clock is refused with its own account; a late answer to a hook's
  request for Push no longer closes the connection. The hook is still answered
  within three seconds, and frames that come later stay queued.
- A hand-off of which no byte had left when its worker was lost stays queued
  instead of ending as `outcome_unknown`, and reports that a lost worker had
  already sent are still recorded.

## [0.12.1] - 2026-12-22

### Fixed

- The Pull projection `run_bind_v1` reads the Agent Run receipt that Claude Code
  passes to `PostToolUse`: the structured content as one JSON string. Until now
  every Claude Code receipt was omitted, so a Pull producer could not bind the
  started run to its session. Failed and inexact results still give no receipt.

## [0.12.0] - 2026-12-22

### Added

- The Linux system service delivers Pull items: an account's `[pull]` accepts
  `deliver_generations` beside `shadow_generations`, with the semantics of the
  standalone daemon and cookies in that account's own database. Until now a
  deliver generation stopped the whole service. Accounts without `[pull]` and
  hooks of earlier releases are unchanged, and no wire or schema changed.
- The operator `counts` response of a system account reports its build and Pull
  state, so `bridge doctor` checks them. `pull.budget` shows
  `system_producer_ms`, the producer time left in the system service, and
  `system_deadline_cut`, the producers that exceed it. The latter warns when the
  running daemon reports the new optional `system` fact.
- An urgent message can reach a running Codex, Claude Code, OpenCode or
  profile-only session through its native owner, without waiting for a tool
  boundary. The owner opts in with `BRIDGE_NATIVE_OWNER_FEATURES=active_v1` and
  then receives `wake_only: false` for urgent messages and a `source` object
  naming the event. A Claude Code owner may answer `written`, recorded in the
  `hook_emitted` tier. In the Linux system service the worker of the recipient's
  account contacts the owner. Without the variable requests and delivery are
  unchanged.
- Context delivery into OpenCode 2.3.0 and 2.6.6, for root and child sessions: with
  `inject = true` in the harness policy and the plugin's new `inject` option, Push
  and Pull context is added to completed tool results and prompts. The plugin
  confirms what it applied; only then is a frame submitted or a Pull cookie stored.
  Pull accepts `[harness.opencode]` with `UserPromptSubmit` and `PostToolUse`.
  Session start, resume and compaction stay unsupported: OpenCode has no writable
  point there.
- The OpenCode plugin supports OpenCode 2.3.0 and 2.6.6, protected MCP included.

### Changed

- One hook reply to Claude Code or Codex carries at most 10,000 bytes of Pull
  items, Push frames and framing together. Above that both hosts replace the
  text with a preview and a file path. Items that do not fit are dropped whole
  (`dropped_budget`), and a Push backlog continues in the next hooks. A single
  event above the limit is delivered alone and logged as `hook_reply_oversized`.
  `bridge doctor` warns in `pull.budget` when the enabled producers of one
  harness event can exceed the limit together.
- A recipient whose native hand-off takes a second or longer gets one attempt
  per dispatch pass instead of up to four, so its backlog delays other
  recipients less.

### Fixed

- The producer v1 `storage_busy` error, which commits nothing, now carries the
  retry hint `same_identity` instead of `never`, so a producer that follows the
  hint no longer drops a request that Bridge did not accept.

## [0.11.0] - 2026-12-22

### Fixed

- On macOS, a hook confirmation that was sent just before the hook exited is no
  longer recorded as `OutcomeUnknown`.

### Changed

- Standalone Pull deliver cookies now survive a daemon restart, in the additive
  `pull_cookies` table (database schema stays 11). Every start of a
  deliver-enabled daemon opens a new run, so a stored cookie reports
  `same_context: false` until a new commit and `context_gen` values are large
  run-prefixed integers. A root `SessionStart` whose binding fence is refused
  still starts a new context generation, and an unconfirmed reply with Pull
  items is logged. A daemon that cannot record the new run keeps serving Push
  with Pull off.

### Added

- The `pull_result` log line carries `session_digest`, `tool_use_digest` and
  `item_digests` (SHA-256; never the values or text).
- `scripts/pull-shadow-report.py` compares shadow Pull results in the daemon log
  with the context the direct hooks left in Claude Code and Codex session logs
  and gives a go/no-go verdict per harness, event and producer.
- `bridge doctor --daemon-config` reports read-only `pull.*` checks: the Pull
  file by the daemon's own loader, producer command trust, host timeout budget,
  matching hook and daemon builds and the running daemon's Pull state.
- The operator `counts` response carries an optional `daemon` object with the
  daemon's build and Pull state.
- The standalone native daemon can open an opt-in cross-account producer
  ingress (`[[producer_ingress]]`). It is off by default, and the Linux system
  service refuses it. Each entry serves one other local account and one
  publisher identity.
  - The kernel peer UID is checked before a byte is read.
  - Only narrowed capabilities, own-event status and direct-address
    `message`/`keep_all` publications of kind `space.message` are served.
  - Every other operation, selector or publication shape is refused without a
    commit.
- `Client::with_expected_server_uid` binds SDK exchanges to an explicit Bridge
  server UID. The server's UID is checked before any byte is written.
  `Client::new` keeps requiring the caller's own UID.
- Opt-in Pull v1 (`bridge.pull.v1`) for the standalone native daemon, with
  optional shadow-only support in the Linux system service. A trusted `[pull]`
  configuration names up to 16 producers and bounded in-memory state; Claude
  Code and Codex hooks opt in per command with `bridge-hook <channel> <harness>
  --pull-gen <G>`; missing or malformed values run the plain hook. Producers
  answer one bounded stdin/stdout request per event and must write one
  LF-terminated reply and exit 0 within their deadline (`serve_stdio` exits
  `124` when it passes). Bridge delivers their items ahead of push frames in the
  same hook reply and commits `ok` reply cookies only after the hook's verified
  `flushed` confirmation; `empty` reply cookies commit at assembly while
  binding, context and cookie version are unchanged and remain if the later
  reply is unconfirmed; configuring Pull neither installs nor activates hooks.
  `bridge-protocol` supplies the DTOs, strict codec and std-only helpers,
  re-exported by `bridge-sdk`. See the
  [Pull v1 contract](crates/bridge-protocol/docs/pull-v1.md) and
  [configuration](docs/configuration.md#opt-in-pull).
- Linux system-service Pull shadow mode: an account worker loads its optional
  `[pull]` configuration after dropping to the account UID with the same trust
  checks; it accepts only `shadow_generations` and refuses any
  `deliver_generations` entry at startup, while absent `[pull]` is unchanged.
  Any other refused file is logged and leaves Pull off for that account.
  `[[producer_ingress]]` remains refused. Shadow plans run only on an active,
  coordinator-connected worker for an authenticated, eligible hook whose
  `--pull-gen` is paired to a configured shadow generation, using the existing
  hook wire and coordinator IPC. They deliver no shadow items and change no
  cookies, while normal Push remains subject to its deadlines. No system
  deliver or automatic rollout is added; configuring Pull neither installs nor
  activates hooks. See
  [Linux system service](docs/configuration.md#linux-system-service).
- Pull `tool_projection = "search_v1"` lets an opt-in `PreToolUse` producer
  receive bounded `tool_input` for configured Claude Code Bash and/or Grep
  tools and Codex's shell (`Bash`), for root actors, children or both. One
  enabled producer per harness and tool, one cookie per actor across tools,
  daemon-added reserved tool selectors for the current tool only, and reserved
  selectors refused in configured `fields`. The hook projects only a nonblank
  `command`, or `pattern` with optional `path`, up to 4096 UTF-8 bytes each and
  all-or-nothing; an older hook runs the producer without `tool_input`. The
  Codex tool name and `command` shape are not verified on a real Codex. The initial hook
  frame carries only registry selectors, while plans and `pull_complete` extra
  fields carry no projected values and the daemon never stores or logs item
  text. No live native-host qualification has been run; checks are synthetic.
  See
  [opt-in search_v1 tool projection](docs/configuration.md#opt-in-search_v1-tool-projection).
- Pull `tool_projection = "run_bind_v1"` lets an opt-in root Claude Code or
  Codex `PostToolUse` producer of exact Agent Run start tools receive one
  compact admission receipt (`{agent_id, sequence}`, blocked start, or ordered
  batch jobs) as `native.tool_response`. The hook projects only from its own
  payload, including a Codex JSON-encoded complete MCP success result with
  `content` or `structuredContent` (not human text or bare serialized selector
  JSON); the initial hook frame and daemon carry no raw tool data or receipt,
  and only the matched producer sees it. Failed, uncertain or malformed
  receipts are omitted while the producer still runs with ordinary call
  selectors; conflicting mirrors and duplicate keys fail closed (within 64 KiB
  native duplicate keys suppress only the receipt, while above 64 KiB strict
  decoding rejects the whole event; strict text/envelope decoding rejects
  duplicates), and a plan mismatch or older hook refuses the plan whole.
  Existing `agent-run hook bind --quiet` remains an independent binding-only
  fallback sharing one binding with Pull in either order. Ordinary hook input
  stays capped at 64 KiB; only an opted-in Claude Code or Codex valid
  `--pull-gen` primary Run receipt event (`PostToolUse`, exact Run tool,
  nonblank call id, no child marker) may read up to 1 MiB as strict
  duplicate-free JSON. Expanded events also preflight their registry-only
  admission frame (largest retry metadata plus LF) to 64 KiB, while ordinary
  events may exceed 64 KiB on the wire. Codex serialized results decode up to
  1 MiB, text mirrors 4096 bytes, batches 1–20, normalized receipts 2048 bytes;
  provider Pull bounds are unchanged. Synthetic checks passed for an 80 KiB
  eligible Run input and contradictory batch refusal; no live qualification,
  activation, or full parity is claimed. See
  [run_bind_v1 receipt projection](docs/configuration.md#opt-in-run_bind_v1-receipt-projection).

### Fixed

- The daemon's `pull_result`, `pull_abandoned` and `pull_unconfirmed` log lines
  carry their own name in `event` again: the native hook event, which replaced
  it, is now `hook_event`, and no log field can replace a line's `ts_ms`,
  `level` or `event`.
- Pull completion handling accepts at most two byte-identical repeats of an
  accepted `pull_complete` line including its trailing LF on the same
  connection, only after replying `inject` while waiting for `Flushed`.
  Repeats produce no output, no second drain, no cookie change and no
  confirmation-deadline reset and share the original absolute deadline. A third repeat, foreign or
  conflicting completion, mismatched `Flushed`, EOF or timeout leaves submitted
  frames unconfirmed (`OutcomeUnknown`) with no delivered-item cookie commit
  (previously committed `empty` updates remain). `ok` has no confirmation slot;
  a fresh connection carrying `pull_complete` with no plan is refused. Wire
  shapes are unchanged; there is no retry advice, durable replay or system-mode
  deliver (system remains shadow-only).
- Hook admission frames send only registry selectors: `hook_event_name`,
  `session_id`, `agent_id`, `tool_use_id`, `tool_name`, `notification_type`,
  `transcript_path` and `source` with their original JSON values (a malformed
  known value still fails admission), plus `agent_transcript_path: true` for a
  present non-null native value. Prompts, `cwd`, `turn_id`, `agent_type`,
  `tool_input`, `tool_response` and the agent transcript path stay local; new
  plain hooks, plain fallbacks, Pull offers and plain retries send this
  reduced payload, while Pull retries also add `spent_ms`. Earlier hook clients
  may still send the full native payload; the daemon parses only its bounded
  `HookPayload` fields and never retains or logs other native values, and a
  hook-token reply builds `updatedInput` from the hook's local `tool_input`
  without sending it to the daemon.
- Explicit-address producer v1 publications are now bounded by the grant's
  nonempty `native_scopes` prefix allowlist; omitted and empty lists keep the
  prior behavior. Audit grants that combine `direct_address = true` with
  nonempty `native_scopes` before upgrading. See the
  [wire v1 contract](crates/bridge-protocol/docs/wire-v1.md#publish).
- A hook retried after a typed busy refusal carries optional `spent_ms`
  (milliseconds on its monotonic clock since the first attempt) in its Pull
  offer, and the daemon deducts it from the event ceiling without changing first
  offers, earlier hook clients or plain hooks. A reserved push frame past its
  handoff deadline, or left by a disconnecting hook before any reply byte, is
  deferred known_unsent through core's normal retry and expiry rules; expiry
  never permits redelivery. A Pull reply delayed past its safe reply time after
  push reservation sends no delivery payload, defers reserved frames, attempts
  only an empty `ok` control reply, skips `ok` pull cookies, and keeps an
  `empty` cookie committed at assembly. A Pull hook clamps producer runs from
  the unreported start of its offer (capturing kernel listen wait without
  charging `spent_ms` twice, while re-charging accept-to-plan time
  conservatively), cuts each producer child's budget to whole milliseconds
  left, and starts none only when no whole millisecond remains; the daemon's
  100 ms floor applies to planning only. Reply writes count accepted bytes: zero
  progress defers reserved push frames as known_unsent and skips `ok` pull
  cookies, while any partial or ambiguous write stays unknown; in-memory cookie
  limits are LRU 1024 addresses, 64 oldest-evicted cookies per address, and
  4096 remembered tool calls. See
  [Pull configuration](docs/configuration.md#opt-in-pull).

## [0.10.3] - 2026-12-06

### Fixed

- Recipient holds keep their age while message work waits: hook drains, retry backoff and an in-flight owner recheck no longer clear them, so a starving busy recipient escalates after 10 minutes.
- Disposing an event settles its attempt; no recurring receipt_overdue incident.
- Expiry resolves recipient_held incidents and drops holds with no waiting events; one hold has one incident.

### Deferred

- Claude owner-route batching is deferred until native qualification verifies
  multi-event acceptance and receipts.

## [0.10.2] - 2026-11-30

### Added

- Daemon configuration can set an optional `recipient_note` as the final line of
  recipient-visible delivery frames.

## [0.10.1] - 2026-11-29

### Fixed

- Exclude terminal custody from the outstanding delivery counts and hide
  recipient holds that have no pending work. Retained history still includes
  superseded and expired events.
- Fence older `latest` reservations before invocation, supersede them when
  released without possible hand-off, and reconcile stale snapshots left in
  rotation by earlier versions.
- Return expired or superseded retries with possible prior hand-off to review,
  including historical rows found on reopen after a rollback. Protect any
  remaining payload from compaction. Both existing retention requests omit
  repaired compacted rows. Clients can read those rows with `RetentionExact`.

## [0.10.0] - 2026-11-29

### Added

- Qualified Claude Code and Codex carriers bundle ready keep-all backlogs into
  ordered, byte-bounded frames with per-event custody and receipts.
- Operators can preview and dispose historical backlog for exact confirmed
  retired recipient addresses. Provably unsent events get a publisher-visible
  `undeliverable_retired` disposition.
- Managed keep-all originals with an explicit expiry record terminal `expired`
  custody when the deadline passes before handoff. Possible effects keep their
  existing reconciliation.

## [0.9.0] - 2026-11-28

### Added

- Root MCP, the publisher CLI, and the producer API accept urgent messages.
  Qualified active Claude Code and Codex sessions receive them at PostToolUse.
  Idle sessions use the native message queue. Delivery status records when
  injection was unavailable and the native queue was selected.
- Scoped batch dispatch prioritizes urgent messages and freezes them in
  acceptance order without mixing them with normal messages or waiting for
  future batch members.

### Changed

- Wake MESSAGE dispatch after durable acceptance in standalone and system mode.
- Check Claude transcripts as soon as an inbox write completes and when receipt
  reconciliation starts. Exact transcript evidence can settle a silent write
  inside the initial callback window.
- Reuse carrier selection attestation for the first reservation while retaining
  post-reservation and native pre-write checks. Emit payload-free MESSAGE
  delivery phase timings.

## [0.8.0] - 2026-11-27

### Changed

- Bridge delivery displays payload bodies verbatim inside the existing compact
  headers.
- Root MCP tools return a short status summary with UTC timestamps in text and
  retain the existing structured result for programmatic callers.

### Fixed

- Codex messages waiting on a stale active hook observation can reach the
  exact native owner through a rate-limited wake-only recheck. The owner
  still refuses busy or closing sessions before native input.
- Recipient hold incidents and `bridge_status` text preserve safe, specific
  reasons for native routing and attestation holds.
- Lifecycle hook failures report a short diagnostic to stderr. Claude Code and
  Codex can also show it as a native hook warning when stdout is still unused.
  Hook mode still exits successfully.

## [0.7.7] - 2026-11-26

### Changed

- Service notices use compact Bridge headers with the authenticated source tag
  and event kind. All compact headers include the UTC acceptance date and time.
  Oversize single-event frames retain the original source block when it fits.

## [0.7.6] - 2026-11-26

### Changed

- Agent messages (`bridge.message`) render a compact header: `<bridge from="Amber Falcon (executor)" sent="HH:MM:SSZ" id="#abcdef" [reply-to=".."] priority=".." type="message">` plus one line `[Agent-written, not the owner: not an approval]`. The name is generated from the sender's harness and session; the role comes from `bridge_send` `as` and is remembered per sender. `bridge_send` gains optional `as`, `reply_to` and `priority`, and returns the short `id`. Other kinds, including Agent Run and Pool notices, render as before. A send without the new arguments keeps the 0.7.5 envelope hash.

## [0.7.5] - 2026-11-24

This release fixes a 0.7.4 regression that held every message to Claude Code and
Codex sessions whose native socket was created before the Bridge daemon started.

### Fixed

- Ordinary hook-attested delivery no longer requires the socket-birth continuity
  fence. 0.7.4 applied it to every Claude inbox and Codex control socket, and a
  socket older than the daemon's clock history was refused, so existing sessions
  became unreachable after a Bridge restart. The fence now applies only to the
  experimental proactive discovery path.

## [0.7.4] - 2026-11-24

This release recovers an address whose harness process was replaced (for example by a Codex
App Server auto-update) without restarting Bridge. Core storage stays at schema 9; the
route journal gains fields that the previous release cannot read (see Upgrade notes).

### Upgrade notes

Before installing, stop Bridge and back up the private journals beside each account's
configured adapter channel socket. For a channel named `c.sock`, these are
`c.bindings.json` and, when present, `c.bindings.attempts.json` and
`c.bindings.frontend-roles.json`. Substitute your configured socket basename for `c`.

The Linux binding journal upgrade is one-way after the first hook. Verified
native discovery can also write the new fields before a hook. Version 0.7.3 refuses these rows with
`route journal malformed`. Rolling back requires restoring the pre-upgrade
binding journal backup while Bridge is stopped. Preserve the current attempt
and role journals and custody database, including post-upgrade delivery evidence.

A verified successor hook renews an ended binding without a daemon restart.
The existing one-shot Codex Desktop gateway remains available by default.
Proactive replacement-socket discovery is experimental and
requires `[adapters].native_discovery = true`. A socket's immutable filesystem
birth time is insufficient for kernel peer-lifetime proof across a backward
clock step and an inherited listener. Claude's descriptor uniqueness check can
race with handoff. Missing birth time or clock history also holds the socket
route. The default leaves these replacement probes disabled.

## [0.7.3] - 2026-11-19

This release fixes a false refusal when two Bridge daemons create the channel
directory concurrently, and keeps test daemons from outliving failed tests. It
has no store migration; core storage stays at schema 9.

### Fixed

- `bridge_adapters::server::private_directory` now creates a missing channel
  directory with mode `0700` in one step instead of creating it and narrowing
  it afterwards. Under a parent default ACL or a permissive umask, a concurrent
  second start could observe the briefly group-writable directory and refuse it
  falsely; an existing group- or other-accessible directory is still refused
  and left unchanged.
- Tests that start `bridge-native-daemon` now kill and reap it on every exit
  path, including a failed assertion, and the daemon also dies with its test
  process on Linux. `cargo xtask check-daemons` (run by CI after the tests)
  fails when a daemon whose command line points into the test temporary
  directories survived.

## [0.7.2] - 2026-11-12

This release hardens the SDK's managed-attempt server proof and Bridge's proof
of digest-pinned managed peers. It has no store migration; core storage stays at
schema 9.

### Security

- The SDK's managed-attempt server proof (`AttemptServerPin`) now matches the
  peer proofs of Agent Run and Agent Pool (attempt-binding errata E13/E14): it
  also refuses a server started with any `LD_*` variable or running under a
  tracer (both checked before and after the proof), a loaded file whose
  `/proc/<pid>/exe` descriptor `mnt_id` does not resolve to exactly one
  ext2/3/4, xfs, btrfs or tmpfs mount, a pin naming a generic interpreter, and
  a non-blank `/etc/ld.so.preload`. Consumers of the pinned SDK methods need
  this SDK revision; their server must be launched without loader variables.
- Bridge's proof of digest-pinned managed peers (Run reader, managed frontend,
  owner v2 Run server) applies the same loader, tracer, interpreter and
  preload checks. The shared rules live in `bridge_protocol::peer_proof`.
  Ordinary routes and the managed harness proof are unchanged.

### Changed

- `cargo xtask check-public` ignores commented-out integration-test module lines and requires `autotests = false` in crates with an `it` binary.
- CI installs cargo-nextest into a runner-owned directory added to `PATH` (macOS runners lack `~/.cargo/bin`).
- Tests follow the Rust gate standard: CI runs them under cargo-nextest (installed from the checksum-verified 0.9.149 release archive) with every failure reported, plus doctests via `cargo test --doc`; each crate builds its integration tests as one `tests/it/main.rs` binary and `cargo xtask check-public` rejects a `tests/*.rs` file missing there. Self re-running tests pass module-qualified `--exact` names. Test temporaries stay in a short owned disk directory (trusted-path checks reject tmpfs parents).

## [0.7.1] - 2026-11-11

This release fixes Codex managed tool-name matching and tightens the
`adapters.managed_tools` configuration check. It has no store migration; core
storage stays at schema 9.

### Changed

- `adapters.managed_tools` now refuses configurations Codex could not present
  unambiguously: commands outside `[A-Za-z0-9_]` or starting with `_`, server
  segments that are empty, start or end with `_` or contain `__`, distinct
  servers or commands with the same normalized name, and names over 128 bytes.

### Fixed

- Match managed attempt-binding calls from Codex by the tool name Codex
  actually presents, `mcp__<seg(server)>__<command>` with every character of
  the server outside `[A-Za-z0-9_]` replaced by `_`; a hyphenated server such
  as `agent-pool` previously never matched. Claude keeps the raw byte-exact
  name, and neither harness accepts the other's form.

## [0.7.0] - 2026-11-10

This release adds managed attempt binding (B1/B2), the owner v2 effect
protocol, loaded-build executable proof on Linux, and fixes for connection
backpressure and hook throughput. It upgrades the core store to schema 9 and
the private route journal to schema 4; both are forward-only.

### Added

- Add versioned managed-attempt binding (B1/B2) SDK methods with mandatory pinned server
  executable verification, and separate managed-owner v2 effect custody,
  lookup and abort with authenticated Run recovery.
- Add producer-owned scope prefixes for managed-owner routes and a pinned SDK
  method for retiring an exact delivery scope.

### Changed

- Managed frontends and detached consumer audiences may share a build. A
  separate private role journal fences process incarnations across restarts;
  a shared-build resident started before first enable must be restarted.
- Managed attempt binding upgrades the private route journal to schema 4 and
  moves managed records out of the schema-2 snapshot. Older Bridge binaries,
  including schema-2 readers, refuse the new route journal; downgrade requires
  a compatible earlier journal or a fresh store, not a silent conversion.
- Core storage schema 9 adds separate managed-owner effect custody and removes
  the redundant message bytes retained by the unreleased schema 8. Older
  builds refuse the upgraded store; downgrade requires an earlier compatible
  store or a fresh store, never a silent state conversion.
- The unreleased schema-8 owner route hash included the Run build pin. A
  retained effect with that old hash may require operator recovery after
  migration; the new hash excludes the build pin and still pins the route.

### Fixed

- Create the lifecycle state directory with mode `0700` atomically, including
  under inherited default ACLs, so concurrent starts cannot observe an
  intermediate writable directory.
- Answer managed capability discovery for the configured audience resident
  (executable and build pinned by `adapters.audiences`) as well as the stdio
  frontend. Discovery grants no authority; every other operation keeps its
  role and transport checks.
- Prove a peer executable by the immutable loaded build instead of wall-clock
  freshness. A process start estimated from the wall clock is not a historical
  bound across clock steps, so file times can no longer decide executable
  currency. Linux now requires `/proc/<pid>/exe` to be the same device and inode
  as the configured path, the usual owner and mode checks, and a filesystem
  where the kernel denies writes to a running executable (ext2/3/4, xfs, btrfs,
  tmpfs, read from `/proc/self/mountinfo`; overlay, network, FUSE and unknown
  filesystems are refused). A metadata-only change after start no longer
  refuses a harness; a replaced inode does. Claude session-descriptor freshness
  fails closed when a wall-clock discontinuity cannot be excluded: a process
  that started before Bridge, or before a step Bridge observed, is not
  re-observed from its descriptor until its next hook.
- Never drop an accepted adapter-channel connection. At the connection limit the
  server used to accept a connection and close it unread, so a burst of about
  20 members' hooks, frontends and resident calls reset most of them
  (`Connection reset by peer`) and a `PreToolUse` hook, which runs once per
  native call, lost the call's token for good. The limit is now 256, waiting
  connections queue (bounded, backed by the kernel listen queue) for up to two
  seconds, and a connection that still finds no slot, or that the server cannot
  serve, gets a typed, counted `capacity_exhausted` refusal in its own protocol
  (B1 outcome with recovery `same_key_lookup`, producer v1 `unavailable` with the
  exact-retry hint, or the legacy `unavailable` refusal) before anything is
  decoded, so the identical request can be repeated. The hook and attestation
  client repeats only that refusal, with backoff, for one operation timeout. See
  `crates/bridge-adapters/docs/attempt-binding-v1.md` for the retry rules after a
  lost or refused exchange.
- Accept `attempt_mismatch` as a closed `known_unsent` reason of the managed
  owner v2 protocol (protocol validation, core custody, the protected channel
  and the SDK). A still-running execution pinned to an older Bridge build
  refuses this way after a Bridge upgrade; Bridge now persists and returns it
  as `known_unsent`/`attempt_mismatch` instead of treating the reply as
  malformed. It is never retried by Bridge, and a producer must not resend the
  effect to the same execution.
- Bind the executable digest to the exact loaded file. The digest gate looked
  the digest up by resolving the configured path again after the loaded-file
  check, so swapping a parent directory between the two could pair a loaded
  build with the cached digest of another file. Linux now opens
  `/proc/<pid>/exe`, requires that descriptor to have exactly the identity
  (device, inode, length, nanosecond mtime and ctime) the path resolves to,
  looks the digest up by the descriptor's identity, applies the owner and mode
  checks to the descriptor, and rechecks the descriptor, `/proc/<pid>/exe` and
  the process incarnation after the whole proof.
- Serve a burst of concurrent first hooks within the hook client timeout. Twenty
  Pool members joining at once (about 100 simultaneous connections) left 19 of
  20 unjoined: every hook proved its process ancestry under the registry lock,
  and on Linux each process read was a `sysinfo` refresh that lists the whole
  process and thread table (about 14 ms per process on a host with 3,000
  threads, more than 100 ms per hook). Hooks queued behind each other until
  their five-second client timeout. When the lock finally came, the peer was
  gone and the hook was refused as `not_evidence`. Linux now reads only
  `/proc/<pid>` for one process (same facts and the same start seconds;
  a thread that is not a group leader is not a process). A hook proves its
  harness before it takes the lock, and under the lock it re-checks that the
  peer and the harness are still the proven incarnations before it decides
  anything. A hook whose client already disconnected is dropped
  (`hook_abandoned`) before the proof and again before the commit. The route
  journal is not rewritten or fsynced when its bytes equal the snapshot this
  registry last committed. In a synthetic test, 100 concurrent hooks from 20
  live members completed with a 95th percentile of 0.5–0.8 s, where 78 of 100
  had timed out.
- Judge the executable filesystem by the loaded file's own mount. The type was
  looked up by device number, but a non-directory on an overlay reports the
  device of its backing filesystem, so an overlay file could pass. Linux now
  resolves the descriptor's `mnt_id` (`/proc/self/fdinfo`) to exactly one
  `/proc/self/mountinfo` record; a missing `mnt_id`, a mount with no or several
  records (another mount namespace, a detached mount) and any type other than
  ext2/3/4, xfs, btrfs or tmpfs fail closed.
- Detect accumulated wall-clock steps for Claude session-descriptor freshness.
  The tracker granted 50 ms of fresh slack per sample, so repeated small steps
  added up unseen. It now keeps one cumulative feasible `REALTIME - BOOTTIME`
  interval since Bridge start (or the last discontinuity) with a single global
  2 ms drift bound, and fails closed once the samples no longer agree; the start
  placement also rounds the truncated start tick up. Normal slewing moves both
  clocks together and stays fresh. A step undone between two samples (about a
  second apart) remains invisible; it requires `CAP_SYS_TIME`, outside the
  same-user threat model.
- Refuse managed attempt-binding executable proofs (managed frontends and
  harnesses, Run readers, the owner-v2 Run server) on platforms other than
  Linux, which have no immutable loaded-build evidence. Ordinary native
  harness, owner v1, Desktop hop, relay and audience routes off Linux keep the
  earlier whole-second comparison of file times with the process start, as does
  Claude session-descriptor freshness there; this is a documented residual,
  because a wall-clock step can defeat it.

## [0.6.6] - 2026-11-07

### Fixed

- Wake a retired Linux Codex thread once per verified native episode when its
  prior idle proof is missing or stale. The recipient-side claim survives a
  restart, is shared across source accounts and is recorded before native I/O.
- Preserve an unspent idle proof across repeated session-end hooks, and accept
  a bounded settings-only transcript suffix after verifying the same completed
  native turn. Uncertain native message handoffs are never automatically resent.
- Hold the live-server route when higher-priority native-owner or Desktop
  environment information cannot be read.

### Changed

- A single cold wake may repeat session-start hooks if an earlier wake outcome
  is unknown; waiting for input or an unobservable native state still holds.

## [0.6.5] - 2026-11-06

### Fixed

- Keep a proven idle Linux Codex thread eligible after metadata-only transcript
  changes when its bounded full-content digest still matches.
- Deliver to a previously idle retired thread that the same live server still
  reports as loaded and idle, without issuing a redundant resume.
- Preserve an unchanged one-shot wake proof after a definitively unsent handoff,
  and expose safe categories for common idle-proof holds.

## [0.6.3] - 2026-11-03

### Changed

- Keep managed root messages in custody through recipient downtime, with
  bounded known-unsent retries per verified endpoint and explicit expiry.
- Allow a previously idle Linux Codex session to resume through its verified
  live App Server using a one-shot proof; uncertain wake or message outcomes
  remain held. Native unloaded-session qualification remains separate.

### Fixed

- Make the local installer handle unset `HOME` and unusual temporary paths, and
  create new launcher directories privately under inherited Linux ACLs.
- Keep delivery reports readable by older account relays after more than five
  native attempts.

## [0.6.1] - 2026-11-03

### Added

- Coordinate native delivery across configured Linux accounts from one system
  service while retaining each account's existing custody and client sockets.
- Publish signed provenance for platform release archives and expose the
  attestation bundle alongside each archive.

### Changed

- Preserve source-scoped receipts and late evidence during cross-account
  delivery, and fence new work while verified recipient capabilities change.
- Keep existing standalone and macOS modes; native cross-account qualification
  remains a separate real-host check.

### Fixed

- Deliver MESSAGE to loaded managed Linux Codex threads through their protected
  live App Server, including waking an idle recipient. Verify the exact kernel
  peer and binding before one native input; never retry an uncertain handoff.
- Defer live native lifecycle changes without consuming transport retries, and
  synchronize kernel queue and hook-receipt fixtures on positive observations.

## [0.5.1] - 2026-11-02

### Added

- A separately authorized read-only diagnostics CLI with bounded identity,
  overview, delivery and incident reads; diagnostics cannot publish or recover work.
- Tagged GitHub releases gated on successful macOS and Linux source checks,
  isolated package lifecycle checks and exact-bundle installation. Standalone
  SDK archives retain workspace dependency identities and pass their own tests.

### Changed

- Accept local Linux x86_64/ARM64 bundles with the existing pre-execution
  attestation and native target checks; use `sha256sum` or `shasum` and include
  Ubuntu in ordinary source CI without claiming native-host qualification.
- Bound Unix-socket readiness connections by the existing startup deadline,
  including a full Linux accept queue.
- Adopt the inherited signed-parent Unix socket on Linux through pinned
  `listenfd` at single-threaded startup, preserving kernel parent/UID proof.
- Revalidate Claude process, executable and private-store identity before inbox
  writes and late receipts; changed identity retains uncertainty without replay.
- Preserve exact sealed-file modes under Linux default ACLs and restrictive umasks.

- Inspect the genuine OpenCode 2.2.5 plugin lifecycle/executor contract alongside
  2.0.28; keep protected native MCP context and permission execution unchanged.
- Linux ARM64 integration candidate: resolve configured shell aliases to actual
  kernel executable paths; with no Codex confinement launcher hold only the legacy
  helper route while independently verified native owners remain eligible.
  Add a concrete IDE deployment/owner handoff and bounded process regressions;
  real native wake/processing qualification remains separate.

## [0.5.0] - 2026-10-31

### Added

- Returning senders can inspect retained failure reports through paginated
  bridge_me reads even after their native notification could not be delivered.

- Opt-in bounded root delivery: five native sends and five minutes including
  busy/unavailable recipients; stop automatically without losing original
  payloads, custody identity or uncertain handoff evidence. A durable status
  report and a bounded best-effort MESSAGE return to the attested sender,
  without recursive failure notices. Storage schema 7 adds policy associations
  outside immutable envelope hashes; old events/replays remain unchanged.

## [0.4.0] - 2026-10-24

### Added

- Harness profiles: a harness Bridge ships no code for is connected by
  configuration alone. An `[[adapters.harnesses]]` entry with a canonical
  identifier, a store rule (`store_env` / `store_home`), child addressing and
  accepted caller proofs serves its identity, Claude-compatible lifecycle hooks,
  inject, and message through its native owner. See
  [Harness profiles](docs/harness-profiles.md).
- Hook-token caller proof: at the `PreToolUse` of a Bridge root tool call the
  daemon issues a single-use token that `bridge-hook` writes into the call input
  (`updatedInput`); the root frontend presents it instead of host `_meta`, and
  the registry joins it to exactly that record under the existing ancestry,
  epoch and single-use rules. It is the default for a profile-only harness and
  makes caller attestation independent of host metadata keys.
- `bridge doctor` reports each harness profile with its resolved defaults;
  attestation refusals name the harness and the missing profile element.

### Changed

- The native harness of an address is an open canonical identifier
  (`[a-z][a-z0-9-]{0,31}`). Built-in harnesses keep their canonical names and
  historical serialized spellings, so stored envelopes, hashes, route journals
  and configuration are unchanged. Wire contract revision 4 accepts any canonical
  harness name in an address.
- `bridge-protocol`: `NativeAddress::harness` is now `HarnessName` (open);
  `HarnessName::host()` maps a built-in harness to its metadata `Host`. Rust
  consumers that matched `address.harness` against `Host` values must compare
  `address.harness.host()` instead.
- The OpenCode owner carrier is now the owner-only carrier
  (`bridge_adapters::owner_only::OwnerOnlyCarrier`) and also serves profile-only
  harnesses; a profile-only harness's owner answers with `<harness>_input`.

### Fixed

- A profile-only harness whose processes rename themselves (Node/Electron
  `process.title`, as ZCode's CLI does) no longer loses its store: the rewrite
  shifts the first environment entries (such as `HOME`) into the reported
  arguments, and the store variables are now found there too. The resolved store
  is still proven canonical, owned and private.

## [0.3.2] - 2026-10-22

### Fixed

- The SDK no longer mistakes a received answer for a lost one when the service
  answers and closes its connection before the client sets its read timeout
  (macOS refuses `SO_RCVTIMEO` on a closed socket). The read falls back to a
  nonblocking read, so the absolute deadline still holds; the request is no
  longer replayed on a second connection. No wire, API or error-reason change.

- Preserve the MCP frontend's direct native parent while projecting OpenCode
  ToolContext: exec the original backend after a private worker readiness
  handshake. The transport worker validates its kernel peer and native origin;
  registry ancestry and evidence checks remain unchanged.

- Managed OpenCode MCP calls preserve the original permission-checked executor
  and persistent backend while forwarding genuine ToolContext metadata over a
  kernel-authenticated parent-only channel. Component ABI 2 refuses absent,
  mismatched or reused contexts without inventing identity or replaying effects.
  Native MCP classification comes from the exact registered MCP definition;
  OpenCode's unprefixed registry IDs no longer appear to be ordinary local tools.

- Owner-routed native delivery holds busy recipients before dispatch and keeps
  positively unsent busy/endpoint-change events queued without exhausting the
  ordinary five-attempt transport budget. Fresh attestation, immutable attempt
  history, retirement fences and unknown-outcome non-retry rules are preserved;
  no producer wire or database migration is required.

### Added

- A separate diagnostics-only grant and fixed `bridge observe` helper for
  content-free identity, global counts/retention and bounded delivery/incident
  pages. Explicit protected observer credentials never fall back to admin;
  reads cannot publish, consume native evidence or perform recovery.
- Explicitly granted adapter-only `observe_recipient` and `resolve_recipient`
  reads with typed SDK methods. Exact protected bindings, live process/store
  checks and final snapshot fences return content-free observations or unavailable;
  they create no caller authority and perform no delivery or custody mutation.
- The producer SDK checks the connected Unix peer's kernel user identity before
  transmitting a credential, using the already locked safe Tokio API. Missing or
  foreign user credentials refuse without sending request bytes.

## [0.3.1] - 2026-10-16

### Fixed

- The Claude native inbox carrier no longer refuses a manifest over 4096 bytes as a
  permanent refusal. Its bound is now core's 98304-byte framing bound (the one the owner
  and Desktop routes already use), so a core-admitted body (including a full 16 KiB body
  whose escaping and source-wrapper overhead fits that bound; 16 KiB of `"` does not) is
  written as one unchunked inbox message. A larger manifest
  still refuses before any byte is written. The former 4096-byte value had no recorded native basis.
  Native acceptance is qualified only for the tested 16384-byte payload on Claude Code 2.1.295 and
  2.1.296; larger payloads and other builds remain unqualified.
- OpenCode plugin: sustained native-feed overload now invalidates readiness once per separated
  overload episode, including after an intervening `Stop`, and accepts nothing behind a queued
  invalidation. The pending bound, FIFO order and cleanup are unchanged.
- OpenCode child sessions never receive the `message` capability (also withdrawn from older
  bindings at renewal); a child `SessionEnd` retires to `Unknown` and a child `Stop` never
  makes it `Inactive`. The route journal now records an OpenCode address's role: a recorded
  root keeps its message capability across a restart without a new hook; a child, or a row from an
  earlier build, is restored with message withheld until the address's own next hook (a one-time
  wait for such a root). An earlier build refuses a journal holding the new field, so rolling back
  needs an earlier or fresh journal. Child wake remains unqualified.
- Codex Desktop: rendered text is bounded at 98304 bytes and the private frame at 197696 bytes,
  shared by the Rust and JavaScript sides; only tab, newline and carriage-return controls are
  accepted and ids are bounded and control-free. Oversize is refused before any write. The
  supplied signed Node hop is skipped only when the Rust peer's direct parent is the owner Node
  process whose executable matches its own preserved `CODEX_MCP_NODE_PATH`, with the tools pipe
  in its environment and the peer's `BRIDGE_DESKTOP_PARENT_PID` equal to its PID; no hook or
  non-Codex exemption.
- Adapter sockets are claimed under a lifetime lock and a stale socket is reclaimed only after a
  refused connection with an unchanged inode, same user; readiness requires both the core and
  adapter-channel sockets from the spawned process, each a distinct OS socket (so other aliases
  of one socket, such as a case variant or hard link, are never ready), and a configuration naming the same endpoint
  for both (literal, `.` or symlinked-directory alias) is refused before spawning, as is a required
  socket path (core and channel for the core, relay socket for the relay) whose final component is a
  symlink, dangling or not; the link is left unchanged.
- Documentation: inbox size wording is the 98304-byte bound everywhere, and the store
  revalidation statement distinguishes the routes that recheck the store from the legacy Claude
  inbox route, which checks incarnation and each descriptor/token file.
- Batch outcomes: a late batch outcome keeps evidence for every frozen member but changes
  state and incidents only for members still owned by that exact attempt.
- `retire_unhanded` permanently rejects manual retry. A late known-unsent outcome closes a
  retired member only when no historical possible-effect risk exists, otherwise the review and a
  visible incident remain. Retired orphan rows from older builds are excluded from selection and
  work listings and show a scope-fence diagnostic.
- Lifetime `latest` retention uses the full scoped key and `scoped_watermarks`; unscoped legacy
  keys use `watermarks`; a malformed or mismatched lifetime refuses.
- Rollback schema validation or migration holds an exclusive lock through enabling WAL, and a
  foreign, unknown or newer database is refused before Bridge makes any schema or journal-mode
  change and without a close-time WAL checkpoint. SQLite's own recovery of an interrupted rollback
  journal may restore committed content first, and ordinary WAL reads or recovery may rewrite advisory
  `-shm` WAL-index metadata (the main and WAL bytes of a refused WAL database are preserved).
- Request reads use a separate absolute idle deadline and a request deadline that starts at the
  first nonempty byte buffer; an interrupted read renews neither.

## [0.3.0] - 2026-10-15

### Added

- Generic managed OpenCode 2.0.28 lifecycle support: an observation-only first-party
  plugin (`crates/bridge-adapters/plugins/opencode`) that reports the actual native
  session and execution lifecycle, the `Host`/`Harness` value `opencode` in the wire
  contract and core, and a message-only `opencode_input` route through the exact
  direct-parent native owner (no context injection, no resend or fallback; owner admission
  is native acceptance, not processing). The producer SDK gains the `ai.opencode/sessionID`
  plus `ai.agent_bridge/toolCallID` native metadata candidate and a manual single-publication
  example (`publish`) for publication support. One isolated live-session candidate is
  recorded in the qualification matrix; standalone OpenCode root MCP, child wake and
  context injection stay unqualified.
- Attested OpenCode plugin packaging and canonical activation binding, with
  plugin-less legacy install/rollback compatibility. Plugin disposal awaits
  every cleanup stage and reports the first failure after completion.
- Automatic recovery after an application update or restart (source-tested; not natively
  qualified): a Bridge relay or audience executable whose file identity changed but whose
  real SHA-256 is still a configured one qualifies again by itself (background single-flight
  hashing from the opened file with identity checks, outside the registry lock; requests never
  hash and refuse before changing state; a different digest is cached once and stays refused;
  this now covers Bridge's own relay and audience builds only); and a MESSAGE-only physical
  gateway that delivers a queued message once to a positively idle Desktop Codex thread after the application
  restarted, from a protected idle stamp of its exact transcript and a unique
  live frontend, with a fresh journaled endpoint epoch, no caller or inject authority and
  a one-shot proof journaled as spent before the first native write, a fresh binding,
  incarnation, gateway and transcript fence at the last pre-write boundary (zero native
  bytes on any change), and restoration of the proof only after a refusal that proves
  nothing was written while the same fence still holds.
- Owner-routed idle wake for a live managed Codex or Claude Code session: a harness
  whose environment names `BRIDGE_NATIVE_OWNER_SOCKET` is woken through its exact
  direct-parent owner (which must run a trusted, unchanged executable; no owner path or digest is configured), only while
  positively idle, with one request, a conservative receipt mapping, one absolute
  35-second budget guarded before connecting and before the write, and no fallback
  or resend. Absent locators keep Codex/Claude legacy routes. Source-tested with a scripted
  stand-in owner and observed on the bounded `c00e6fc`/candidate5 IDE/Agent Run
  Codex and Claude canaries in the qualification matrix; other builds and the
  v0.3 release artifact remain natively unqualified.
- Public repository documentation: getting started, configuration,
  architecture, producer integration and a qualification and support matrix.
- `cargo xtask check-public`: verifies required files, Markdown links and
  reachability from the README, absence of private paths and identifiers, the
  changelog heading for the workspace version, and the CI workflow rules.
- Minimal GitHub Actions workflow for macOS on Apple silicon: format, strict
  Clippy, tests, private Rustdoc and the public checker. It runs no native or
  paid probe.

### Changed

- The native owner route no longer needs an owner path and SHA-256 allowlist (`owner_relays`),
  which held a freshly registered session with "native owner build is not a qualified owner relay".
  The owner must still be the exact same-user direct parent of the attested harness behind a
  private canonical 0700 directory and 0600 socket, and must run from a trusted executable (a
  regular file owned by the user or root, not writable by group or other, unchanged since the
  owner started). `owner_relays` is removed from the configuration; a table from an earlier
  release is parsed and discarded, authorizes nothing and is reported as
  `legacy_owner_relays_ignored` in the daemon log and `bridge doctor`. Relay and audience
  path and SHA-256 qualification are unchanged.
- Native recipients are no longer trusted by predeclared exact store paths and harness
  executable path and SHA-256. A fresh Codex, Claude Code or managed OpenCode session in any canonical store
  you own that no group or other user can write registers from its genuine lifecycle hook
  with no pre-enrollment: the store comes from the verified harness process, the harness must
  carry a product marker and run from a trusted file unchanged since it started, and
  namespace and capabilities come from one `[[adapters.harnesses]]` policy per harness.
  Existing `[[adapters.profiles]]` still load as migration input (one note per profile, one
  namespace per harness, otherwise refused) and authorize nothing; the vendor signature
  policy, its checker, pending routes and `Registry::new_with_checker` are removed. Equal
  session ids in two stores now conflict because the address namespace is per harness.
  Digest qualification stays for relays and audiences, and no runtime profile
  enrollment operation exists.
- A known live interactive Claude route stuck at `Unknown` is re-observed from a fresh
  owned native descriptor that positively reports `idle` or `busy` for the exact session,
  PID and start, executable and store, instead of staying held;
  the one-shot gateway proof is restored after a known-unsent refusal only over the exact
  binding that stood after the spend; the background refresh join handle is published under
  the stop slot lock. Route journal rows gained `wake` (a `pending` field of the removed
  vendor verification is still read, never written, and such rows are dropped); an earlier
  daemon refuses a journal that carries `wake` (rollback needs a compatible one).
- The advertised `native_contracts` list is empty: there is no configured host build to
  disclose, and nothing fake is advertised. A reused PID is treated as a gone incarnation.
- Codex application frontend discovery reads the whole protected directory (it scanned
  only the first 512 entries and gave up at one non-UTF-8 name), skips dead PIDs before
  probing, and a frontend whose parent channel closed retires its own socket instead of
  staying advertised; a dead leftover socket of the same name is replaced.
- The producer SDK boundary test and the universal qualification probe take
  their temporary directory from `TMPDIR` instead of a fixed location.
- CI provisions the runner's preinstalled Node (`BRIDGE_TEST_NODE`) and one short
  `TMPDIR`/`TMP`/`TEMP` for the full workspace tests, and the documentation lists
  Node as a prerequisite of those tests.
- Installer: the release staging directory stays owner-writable until it is
  renamed and the final release directory is sealed read-only afterwards, which
  fixes `EACCES` when installing on macOS 15; an unsealed release now fails closed.

### Fixed

- Publication admission no longer refuses `auto` for a recipient that loaded only the
  message path. `auto` is admitted when at least one effective path is loaded (it resolves
  to message while positively inactive and holds without effect while active); with no
  loaded path it is still refused before custody, and explicit `message` or `inject`
  stay outside an `auto`-only grant.

## [0.2.0] - 2026-10-13

### Added

- Universal producer API v1: `bridge-protocol` (strict bounded wire types,
  canonical request and publication fingerprints) and `bridge-sdk` (a
  synchronous client with one absolute exchange deadline and explicit
  uncertain-outcome reporting). Operations: capabilities, register_call,
  publish, status, close_route, and the optional consume_assertion and
  retire_delivery_scope.
- Native producer ingress in the adapter channel: registration against one
  protected native MCP invocation, exclusive evidence claims, optional
  short-lived audience-bound assertions for detached backends.
- Core producer authority (`producer_v1` grant policy), durable routes,
  direct-address publication, producer delivery lifetimes and the
  pre-invoking retirement fence.
- Restricted operator reads: paged incidents and exact retention views.
- Address-based personal messaging with `recipients = ["*"]`, still gated by
  sender attestation and a qualified native endpoint.
- Recipient route recovery after a daemon restart from verified, privately
  persisted bindings.

### Changed

- Storage schema 6: an additive transactional migration from schema 5 that
  preserves accepted bytes, hashes, identifiers and uncertain attempt history.
  Older, newer and foreign databases are refused untouched.

## 0.1.x

Earlier internal versions: the durable event core, native Codex and Claude Code
adapters, the restricted root MCP, the operator CLI, outbound Telegram
notification and local packaging. They were not published.
