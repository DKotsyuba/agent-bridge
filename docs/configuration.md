# Configuration

In standalone mode Bridge reads two TOML files written by the operator. The
daemon file contains grant tokens and should be mode `0600` and owned by its
account (the daemon does not enforce this). Parse errors never quote token values.
Paths are absolute. A worked example is in
[Getting started](getting-started.md#5-configure).

| File | Read by | Contents |
|---|---|---|
| daemon configuration | `bridge-native-daemon` (and plain `bridge-daemon`) | database, socket, limits, grants, `[adapters]` |
| interfaces configuration | `bridge-root-relay` and `bridge` | core socket, operator, root relay, Telegram, notification ledger |

## Linux system service

`bridge-native-daemon --system <system.toml>` coordinates the existing account
configurations through one system service. The system file and its ancestors
must be root-owned and not writable by other users. Each configured non-root
account runs its own native worker and keeps its existing database, grants,
channel and relay sockets. The service never opens an account's database as
root. Namespaces must be unique across accounts; each worker verifies its
configured scopes before ingress is enabled.

```toml
version = 1

[[accounts]]
name = "agent-example"
uid = 1001
gid = 1001
home = "/home/agent-example"
daemon_config = "/home/agent-example/.agent-bridge/daemon.toml"
interfaces_config = "/home/agent-example/.agent-bridge/interfaces.toml"

[[accounts.scopes]]
host = "example-host"
harness = "codex"
namespace = "codex-example"
```

An account may explicitly set `new_database` to an absolute path inside its
private `.agent-bridge` directory when a fresh store is intended. Only that
configured path may be created; without it, a missing database refuses startup.

The system mode preserves the existing public SDK and root tools. A source's
accepted events and delivery reports remain in its own database, even when the
recipient belongs to another configured account. `observe_recipient` and
`resolve_recipient` remain local to the caller's account. A missing or
unverified native recipient is held rather than guessed; an uncertain hand-off
is not automatically repeated. Linux Codex `auto` cannot promise an atomic
idle-only native operation.

Accounts fail separately. A worker that dies, loses its connection or does not
answer in time is killed with its relay and started again after 0.5 seconds; the
delay doubles with each further failure up to 60 seconds and starts over once a
worker has served for a minute. The other accounts keep their workers. Messages
to the missing account wait with a visible hold. A hand-off that its worker had in
progress becomes a retained unknown outcome, never a repeat; one of which no byte
had left the coordinator stays queued. An account that cannot start at all is
tried at that rate without end. The whole service stops only on a stop signal or a
fault of the coordinator itself.

A new session is announced to every account in turn, so its `SessionStart` hook
can wait up to 20 seconds for each account that hangs without dying. The installed
hook client gives up after five seconds and lets the host continue. One account
has at most 12 requests in work: further new sessions wait, and a context hook
beyond that gets no Push, which stays queued for a later hook.

An account whose database or session reports an endpoint epoch more than a day
ahead of the clock is refused alone (`account epoch lies in the future` or
`invalid binding facts`). Correct the host clock before you look for another cause.

A start takes synced commits for every stored session in every account, so a
saturated disk can delay `ready` by minutes.

The coordinator logs each loss as `system_account_lost` with the `uid`, the first
known cause (`detail`) and the delay (`restart_ms`). A worker that loses the
coordinator logs `system_worker_failed` with `coordinator connection lost`: that
is the consequence, so look for the cause in the coordinator's own entries, which
only root and journal readers see. `/run/agent-bridge/status.json` reports
`ready` only while every configured account has passed every startup phase,
`starting` before that and `degraded` after a later loss, each with the state of
every account. `worker_pid` is 0 while an account is `restarting`.

Each account's own daemon configuration may optionally include `[pull]` with
`config = "/ABS/path/pull.toml"`. The account worker, running as the account
user after UID drop, loads and validates that file itself with the same
trusted-path, size, ownership, and executable checks as standalone Pull. Without
`[pull]`, system behavior is unchanged. Both `deliver_generations` and
`shadow_generations` may be configured, each account on its own. A refused file,
including one whose producer executable is no longer trusted, is logged as
`pull_config_invalid` and leaves Pull off for that account, so Push keeps running
for every account. The Linux `--system`
service continues to refuse `[[producer_ingress]]`.

System plans run only on an active account worker connected to the
coordinator at its current generation, and only for an authenticated, eligible
hook on that account's channel whose offered `--pull-gen <G>` matches a
configured generation. They reuse the existing Pull hook wire and coordinator
IPC, and otherwise follow the [Pull semantics](#opt-in-pull) of
the standalone daemon:

- Deliver cookies and the run counter live in the account's own database. The
  coordinator and the other accounts never see items or cookies.
- Items precede Push frames in one hook reply, also when a Push comes from
  another account. If the worker loses its coordinator link, is fenced for
  shutdown, or the session is bound again before the reply is assembled, the hook
  gets nothing and no cookie changes; the producers are asked again later. After
  the reply was written without a confirmation, items are asked for again while
  the Push it carried stays `outcome_unknown` and is not resent.
- Shadow plans write no Pull cookies and send no `last_delivered`.
- `PostToolUse` and `UserPromptSubmit` hooks of a root session may also drain
  Push through the coordinator, so their plans of either mode keep a further
  3250 ms of the host timeout besides the usual 1500 ms: a host timeout of
  8000 ms leaves producers at most 3250 ms, and one below 4850 ms yields no plan,
  only Push. `bridge doctor` shows this as `system_producer_ms`, lists the
  producers it cuts in `system_deadline_cut`, and warns about them when the
  running daemon reports that it serves a system account. A deliver reply
  that became too late for the coordinator still carries its items and leaves
  Push queued (`drain_deferred`).
- Producers of one event run side by side, so the longest `deadline_ms` sets the
  host timeout: with producers of 2500, 5000 and 3000 ms on `UserPromptSubmit`, a
  system account needs at least 5000 + 1500 + 3250 = 9750 ms. Use 10 s at the
  minimum and 11 s as the recommended value, since admission takes time too.
  Raise the host's native hook timeout and `host_timeout_ms` together: Bridge
  does not read the native one, and if it is the shorter, the host ends the
  hook before the reply.

For a staged rollout, configure a deliver and a shadow generation together and
move each host hook to the deliver one with its `--pull-gen`; moving it back
undoes the switch without a restart. Configuring `[pull]` neither installs nor
activates hooks.

## Daemon configuration

```toml
database = "/ABS/state/bridge.db"       # SQLite custody database
socket   = "/ABS/state/core.sock"       # created 0600; a live endpoint is refused
# recipient_note = "Respond concisely in plain text."

[limits]
max_admitted_events = 10000             # required
# optional, defaults shown:
# max_pending_per_publisher = 10000
# max_pending_latest_per_recipient = 128
# max_retained_events = 5000000          # hard cap on retained dedup history, never evicted
# max_connections = 64
# idle_timeout_ms = 60000
# request_timeout_ms = 10000
# write_timeout_ms = 10000

[universal_limits]                      # optional; v1 identities, never a job timeout
# max_open_routes = 10000
# max_retained_routes = 100000
# max_registration_requests = 1000000
# max_delivery_scopes = 100000
# max_lifecycle_requests = 1000000
```

The last `max_admitted_events / 4` slots (at least one) admit `keep_all` events
only. Every limit must be positive; `max_open_routes` may not exceed
`max_retained_routes`. Exhaustion refuses new admission; nothing is evicted.

The optional top-level `recipient_note` adds an owner-written line after the
provenance statement, outside any source or batch wrapper. The delivering
account's daemon uses its own setting for messages, delivery reports and service
notices. The text is preserved verbatim and followed by a newline. It must be
one nonblank UTF-8 line of at most 512 bytes, with no control characters.
Restart the daemon after changing it. Bridge budgets room for the note when
forming batches and omits it on a single frame if the full note would exceed the
frame limit. The note is presentation only and stays outside durable custody.

### Grants

Each `[[grant]]` (`[[grants]]` is accepted too) authenticates one identity.

```toml
[[grant]]                               # publisher realm
token = "<unguessable secret, at least 16 bytes, unique>"
publisher = "sample-producer"           # also the source tag in rendered events
recipients = ["host/codex/namespace/session"]   # canonical addresses, or "*"
kinds = ["worker.completed"]
modes = ["message", "auto"]             # message, inject, auto
policies = ["keep_all", "latest"]       # keep_all, latest, batch

[[grant]]                               # operator realm
token = "<a different secret>"
publisher = "bridge-ops"
admin = true                            # empty allowlists; cannot publish
recipients = []
kinds = []
modes = []
policies = []
```

- A canonical address has four slash-separated components,
  `host/harness/store-namespace/session`, where `harness` is `codex`,
  `claude-code` or `opencode`. A component containing `/` or `%` is percent-encoded
  losslessly (`%2F`, `%25`). `"*"` permits any well-formed address; delivery
  still requires a qualified native endpoint.
- The `publisher` is the stamped identity of every event. Rotate a token without
  changing it. A publisher used as a source tag must be a valid tag.
- Publisher allowlists are the constraints on any publication, including v1.
  An operator grant must have empty allowlists and cannot enable `producer_v1`.

### Bounded root messages

Set `[root].bounded_delivery = true` in the interfaces configuration and
`managed_feedback = true` on the relay's core publisher grant. Both default to
false so existing configurations retain their prior behavior. This capability
trusts the protected relay to supply the full authenticated caller address;
never enable it for an untrusted backend. The grant's recipient allowlist must
also permit that sender address. Original kinds/modes/policies remain checked;
the capability separately permits core-generated `bridge.delivery_report`
MESSAGE events back to that permitted address.

Managed root messages remain in custody while a recipient is unavailable;
they do not expire after five minutes. An explicitly supplied expiry still
applies. Known-unsent attempts are bounded per verified binding; after that
budget is exhausted the original remains held until a newer binding is observed.
An in-flight invocation at expiry is archived as unconfirmed while its native
attempt/fence remains intact for a later receipt; time never proves a possible
native effect absent. Only positive unsent outcomes retry. At completion the original leaves admission/delivery rotation
with its full payload, immutable hash, identity and evidence retained. Its
status includes a durable `report`: `failed` for a known no-effect history or
`unconfirmed` when any handoff may have occurred. Late positive evidence may
improve current native status; the report describes the outcome at completion.
The report's legacy `sends_made` field is capped at five for older relays;
when more calls occurred, its reason includes the recorded minimum.

One best-effort native MESSAGE reports the failure/unconfirmed outcome to the
attested sender. It contains identifiers and fixed wording, never the original
payload or arbitrary carrier diagnostics. That notice has the same bounded
policy and has no feedback origin, so it cannot create another notice. If
notice admission cannot proceed, its intent is retained for at most five
minutes; status then reports `unavailable`. A queued/accepted notice is never
proof of reading. An offline sender can miss this native notice; the original
`bridge_status(request_id)` remains authoritative across restarts.

Policy/origin associations use storage schema 7 outside immutable envelopes.
Pre-upgrade replays keep their original custody/hash without acquiring a policy
or guessed sender. Legacy and universal producer publications retain their
existing behavior; a v1 return destination is not treated as its sender.

### Producer v1 permissions

v1 mutations are opt-in per grant. Without `[grant.producer_v1]` a grant keeps
the legacy behavior and acquires no new permission.

```toml
[grant.producer_v1]                     # directly after the [[grant]] it extends
registration = true                     # fresh native call registration (default false)
reply_policies = ["self"]               # self; add shared_session only deliberately
native_scopes = ["*"]                   # or exact host/harness/store prefixes
direct_address = false                  # allow publishing to an explicit address
delivery_scopes = true                  # producer lifetime create/retire
assertion_audiences = []                # configured backend audience names
```

Use narrower prefixes, recipients, modes and kinds when the deployment allows.
`reply_policies = ["shared_session"]` lets a Claude child that shares its root's
session address receive replies there; it never grants root identity or any
product permission. See [Producer integration](producer-integration.md).

`direct_address = true` permits explicit-address publication, but when
`native_scopes` is nonempty the canonical destination's exact host/harness/store
prefix must match an entry (or `*`). Omitted and empty `native_scopes` lists
preserve the prior behavior: only `direct_address` and the recipient, kind, mode
and policy allowlists apply. Before upgrading, audit grants that combine
`direct_address = true` with a nonempty `native_scopes`; publications outside
those scopes are now refused. Exact accepted retries keep their original custody.
See the [core contract](../crates/bridge-core/docs/producer-core-v1.md#shared-per-boot-authority)
for the full rule.

For a managed OpenCode recipient, grant message publication explicitly; this
example uses a direct native address and does not enable standalone root MCP:

```toml
[[grant]]
token = "<a distinct unguessable secret, at least 16 bytes>"
publisher = "opencode-producer"
recipients = ["this-host/opencode/opencode-main/session"]
kinds = ["worker.completed"]
modes = ["message"]
policies = ["keep_all"]
[grant.producer_v1]
direct_address = true
```

### Producer ingress (opt-in)

Off by default. The core socket stays private to the daemon user. A producer
that runs as another local account can get its own socket, but only from the
standalone `bridge-native-daemon`. The Linux `--system` service refuses this
table.

```toml
[[producer_ingress]]
socket = "/run/producer-ingress/ingress.sock"  # absolute; inside a provisioned directory
peer_uid = 1601                                # the only kernel peer UID served; never 0
socket_gid = 1601                              # group shared with that account; never 0
publisher = "agent-space"                      # grant with [grant.producer_v1] that credentials must match
```

- **Directory.** Provision it yourself; Bridge does not create or change it.
  It must be owned by the daemon user and not writable by group or others.
  With group `socket_gid` and mode `2710`, the socket inherits that group.
  Otherwise the daemon user must be a member of that group.
- **Socket.** It is created with mode `0660`.
- **Served operations.** Each connection's kernel peer UID is checked before
  anything is read. Only narrowed `capabilities`, `status` of the publisher's
  own events, and `publish` are served. A publication must use one canonical
  address, `message`, `keep_all`, kind `space.message`, no urgency and no
  delivery scope. The grant must allow all of these, including
  `direct_address = true`.
- **Client binding.** Producers bind the daemon's UID with
  `Client::with_expected_server_uid`.

See the [cross-account ingress contract](../crates/bridge-adapters/docs/producer-ingress-v1.md).

## Native adapters

`bridge-native-daemon` adds an `[adapters]` table to the same file.

```toml
[adapters]
channel = "/ABS/state/ch/c.sock"        # socket inside a private 0700 directory; must not be the core socket's own endpoint
host_id = "this-host"                   # host component of every attested address
# sandbox = "/usr/bin/sandbox-exec"     # legacy Codex helper only; native owners do not use it
# intermediates = ["/bin/sh", "/bin/bash", "/bin/zsh", "/bin/dash", "/usr/bin/env"]
# native_discovery = false              # experimental replacement discovery, disabled by default
# max_call_age_ms = 600000              # age of a hook record a caller may join

[[adapters.harnesses]]                  # one policy per harness product; no store or executable
harness = "ClaudeCode"                  # or "Codex"; OpenCode example below
namespace = "claude-main"               # native_store_namespace of its addresses
inject = true                           # root hook context injection is supported
message = true                          # the message carrier is supported

[[adapters.harnesses]]
harness = "OpenCode"
namespace = "opencode-main"
inject = false                          # true: see "OpenCode context"
message = true                          # requires native owner + lifecycle plugin

[[adapters.harnesses]]                  # a harness Bridge ships no code for (a profile)
harness = "zcode"                       # canonical identifier: [a-z][a-z0-9-]{0,31}
namespace = "zcode-main"
inject = true                           # Claude-compatible hook context injection
message = true                          # delivered only through a native owner
store_home = ".zcode"                   # store under the harness process's $HOME ...
# store_env = "ZCODE_HOME"              # ... or named by its own environment (tried first)
# child_address = "shared"              # "own" when children have their own sessions
# executable_markers = ["zcode"]        # default: the harness identifier
# caller_proof = ["hook-token"]         # default for a profile-only harness

[[adapters.relays]]                     # optional: the root relay build
path = "/ABS/home/releases/<version>+<label>/bin/bridge-root-relay"
sha256 = "<64 hex>"

[[adapters.audiences]]                  # optional: detached backend assertions
name = "backend-a"                      # opaque name, also granted in assertion_audiences
producer = "sample-producer"            # authenticated producer identity
executable = { path = "/ABS/backend", sha256 = "<64 hex>" }

[[adapters.run_readers]]                # optional: attempt-binding Run reader
producer = "sample-producer"
reader = "sample-run-reader"            # distinct authenticated producer identity
executable = { path = "/ABS/run-reader", sha256 = "<distinct 64 hex>" }

[[adapters.managed_tools]]              # optional: qualified stdio frontend
producer = "sample-producer"
server = "pool"
commands = ["vote"]
frontend = { path = "/ABS/stdio-frontend", sha256 = "<64 hex>" }
```

With `[adapters].native_discovery` omitted or false, pending sweeps skip
experimental replacement-socket probes. An endpoint created by those probes
remains fenced after restart until its own verified hook renews the binding.
The Codex Desktop physical gateway operates with either setting: an eligible
idle thread can receive one MESSAGE through a verified Desktop frontend using
its existing unspent wake proof.

Setting `native_discovery = true` opts into **experimental** replacement probes.
The socket-birth check lacks kernel peer-lifetime proof: an inherited listener
and a backward wall-clock step can make the timestamp comparison unreliable.
Claude descriptor ownership can also change between the uniqueness scan and
handoff. Keep discovery off for production.

Commands are `[A-Za-z0-9_]` names that do not start with `_`. Codex presents a
server as its segment, every character outside `[A-Za-z0-9_]` replaced by `_`
(`agent-pool` becomes `mcp__agent_pool__vote`); Claude presents the raw server
(`mcp__agent-pool__vote`), and each harness matches only its own form. Bridge
refuses a server whose segment is empty, starts or ends with `_` or contains
`__`, two servers with the same segment, and names over 128 bytes, because Codex
would rewrite or hash them.

The managed frontend and backend audience may use the same path and build. The
Run reader and managed owner builds must remain distinct from both. The
frontend must be a verified stdio descendant of the managed harness; the
consumer must have a complete detached ancestry with no managed harness or
recorded frontend process. A managed producer requires all three roles. On
first managed enable, Bridge initializes a private frontend-role journal;
start or restart a shared-build Pool resident after that initialization.
Earlier or equal-tick residents receive `relaunch_required`. Normal Bridge
restarts retain the bootstrap point and do not require a resident restart; a
new boot/namespace or a missing role journal requires a new bootstrap. The
role journal lives beside the route journal and must be preserved with it;
corrupt or uncertain role state refuses managed frontend/consumer authority
without stopping legacy routes. Only
the configured reader may attest retirement of a fully settled old issuer
namespace. See the [attempt-binding wire](../crates/bridge-adapters/docs/attempt-binding-v1.md)
for its recovery, retention and transport boundaries.

On Linux every digest-pinned managed peer (the Run reader, the managed
frontend and the managed owner v2 `run_executable`) must, besides its pinned
build on a write-excluding mount, have started without any `LD_*` variable in
its initial environment and have no tracer (checked before and after the
proof), its configured path must not name a generic interpreter (`python3`,
`node`, `bash`, `env` and similar), and `/etc/ld.so.preload` must be absent or
blank. Launch these peers with a clean loader environment.

No store path and no harness executable is declared. A hook counts as a hook of a harness
only when its parent chain reaches a process of that harness product (through the
allowlisted `intermediates`, as the same user) for a harness kind that has a policy. That
process must be positively marked as the product (its resolved executable path names `codex`
or `claude` (or `opencode` for the plugin, or the identifier of a profile-only harness), or
matches an explicit `executable_markers` entry), run from a regular
file owned by you or root that no group or other user can write and that is the very file the
process loaded (on Linux kernel-proven through a descriptor opened on `/proc/<pid>/exe`: the same
device, inode, length and times as the path, on a mount, found by that descriptor's own `mnt_id`, of
ext2/3/4, xfs, btrfs or tmpfs, where the kernel denies writes to a running executable; overlay and any
other filesystem are refused. Off Linux the file must instead predate the process start second, a
residual a wall-clock step can defeat), and its own store, taken from its environment (`CODEX_HOME`,
`CLAUDE_CONFIG_DIR`, else `$HOME/.codex` or `$HOME/.claude`; OpenCode uses its private
`OPENCODE_DB` parent; a profile-only harness uses `store_env`, else `$HOME/<store_home>`),
must be a canonical directory
you own that no group or other user can write (a symlink or non-canonical spelling is
refused; message-candidate validation and journal restore check it again at use, while the
legacy Claude inbox route rechecks the incarnation and each descriptor and token file it reads).
A fresh session in any such store
registers from its own lifecycle hook: there is nothing to enroll and no runtime
operation to enroll with. Addresses use the policy's single namespace; an equal session id
from a second live incarnation is refused as a conflict. The marker is best-effort
identification, not authentication: same-user code that can fake the marker or the
hook is the documented excluded hostile same-user case. The [adapter
guide](../crates/bridge-adapters/README.md) explains the trust model, and [Harness
profiles](harness-profiles.md) explains how a harness without built-in code is connected.

Only Bridge's own privileged components keep digest qualification: the `relays` and
`audiences` builds are hashed at daemon start and again, in the background, whenever a
configured file's identity changes (an update that leaves the approved bytes identical
recovers by itself), and a *different* build is refused until you update its digest and
restart the daemon.

### Migrating a configuration written for store and build allowlists

Earlier releases declared `[[adapters.profiles]]` with a store, a harness executable path,
its SHA-256 and an optional vendor `signature`. Those entries still load, as migration
input only: they authorize nothing (no store or executable is allowed or refused because of
them, and `signature` is no longer checked). The daemon logs and `bridge doctor` reports one
note per legacy profile and derives one harness policy per harness from it: its single
namespace and the union of the `inject` and `message` flags of its executables. Two
different namespaces for one harness are ambiguous and the daemon refuses to start until
you configure `[[adapters.harnesses]]` explicitly; configuring both is refused too. A
`[[adapters.owner_relays]]` table from an earlier release is not an error and not a
setting: it is read and discarded, joins no digest cache, takes no part in owner admission
and authorizes nothing, and the daemon log and `bridge doctor` report it as
`legacy_owner_relays_ignored` (the owner route now trusts only the same-user direct-parent
owner running a trusted, unchanged executable) until you delete the table. Prefer
replacing the legacy entries with one `[[adapters.harnesses]]` entry per harness. Note that a
policy now applies to every build of the harness, not only to the digests you listed.

### Managed Linux Codex App Server

No new configuration field is needed for a managed live Codex daemon exposing
`<native-store>/app-server-control/app-server-control.sock`. Bridge verifies its
protected path and exact kernel peer PID/UID/process incarnation, reads metadata
for the exact recipient thread and delivers MESSAGE through one native
`turn/start`. The socket must be owned mode `0600` inside a private owned
canonical directory; the owned control-directory link is resolved and checked.
An unloaded retired thread can be resumed when the same live server confirms
that its latest turn is completed (or that there are no turns) and the exact
thread and retained transcript are verified. Before any resume, Bridge records
one durable claim for that recipient and completed-turn episode in the private
channel directory, shared across source accounts. The same episode is not
automatically resumed again after an unknown result; a new completed turn is a
new episode. Claims are never evicted automatically: the bounded claim store
holds further wakes if full. This applies even when a prior idle proof is absent
or invalid, so a previously uncertain native resume may cause session-start
hooks to run again. An uncertain message handoff is never automatically resent.
A confirmed resume may renew the binding; Bridge rechecks it before sending.
When the same retired thread is already loaded and idle, Bridge can deliver
MESSAGE without resuming. Active or input-waiting retired threads still hold.
For new Linux idle-end proofs, Bridge also hashes
the whole transcript up to 256 MiB, so metadata-only changes do not invalidate
unchanged content. A repeated end for the same process and transcript retains
an unspent proof but never creates a missing one. An existing full proof can also
survive a bounded suffix of native settings-only records, after the same live
server confirms that the latest native turn is still the completed turn in the
authenticated prefix. Older proofs and larger transcripts still require
unchanged metadata to use the proof; otherwise the separately checked one-shot
native episode path applies. Waiting or unobservable native states hold.
An explicit native owner locator still takes precedence and
cannot fall back if its proof fails. See the
[adapter contract](../crates/bridge-adapters/README.md#delivery-paths) for fences,
AUTO's non-atomic idle check and conservative uncertain-outcome handling.

### Native owner route

A supervisor that launched and owns a live Codex, Claude Code or OpenCode process may publish a
private socket for it and name the socket in that process's own environment as
`BRIDGE_NATIVE_OWNER_SOCKET`. Bridge then wakes the recipient through that owner, only
while the recipient is positively idle, instead of through a legacy route. An owner that
also sets `BRIDGE_NATIVE_OWNER_FEATURES=active_v1` there receives urgent messages during a
running turn as well, from the standalone daemon and the Linux system service alike.
The locator variable
is only a locator: Bridge connects only if the socket is a canonical absolute path
owned by the daemon's user with mode `0600` in a private `0700` directory, and the
connected process is the exact direct parent (PID, start time and user) of the
attested harness, and that owner runs from a trusted executable: a regular file owned by
you or root that no group or other user can write and that is the very file the owner process
loaded (on Linux the same identity through `/proc/<pid>/exe`, on a mount that denies writes to a
running executable; off Linux the earlier start-second comparison). No owner path or digest is configured, and no enrollment exists; an
`owner_relays` entry from an earlier release is ignored and authorizes nothing.

- An owner whose harness has no Bridge hooks and no locator in its environment can
  [register the session](linux-native-owner.md#supervised-sessions) on the native
  channel and name the only publishers it accepts. This needs no setting beyond a
  harness profile with `message = true` and a grant for each of these publishers.
- Codex and Claude without an owner keep their legacy routes. OpenCode has no
  legacy carrier: messages (`opencode_input`) require the owner and the first-party
  lifecycle plugin; context goes through that [plugin](#opencode-context). Configure
  the supervisor with the install activation's exact resolved `plugin_binding`
  path and SHA-256, not a source-tree file or the moving `current` symlink.
- A Codex binding that still shows active after a missed idle hook gets a
  wake-only handoff recheck at most once per minute per source store with
  queued work. The exact owner must still verify the thread, the live attempt,
  positive idle and that the session is open before any native input. Bridge
  keeps the recorded hook lifecycle and never wakes through this recheck from
  a binding that is retired, unknown or awaiting input. An authenticated
  busy, input-waiting or closing refusal leaves the message queued.
- A present locator that is malformed, not valid UTF-8, untrusted or unavailable
  holds the attempt. So does an environment that cannot be read. There is no fallback
  to a queue, application or inbox route.
- One request (`thread_id`, `call_id`, `text`, `native_pid`, `native_start_time`,
  `wake_only`) and one receipt (`call_id`, `state`, `protocol`, `native_id`, `reason`)
  are exchanged per attempt, framed by a four-byte little-endian length, at most 1 MiB
  encoded and 98304 bytes of manifest text. With `active_v1` the request may also carry
  `source`, and `wake_only: false` for an urgent message; see the
  [wire contract](linux-native-owner.md#active-input).
- The exchange has one absolute 35-second budget. Nothing is sent unless the core
  attempt still has at least 35 seconds left, checked before connecting and again
  immediately before the first byte. After the request is written only a correlated,
  exactly shaped receipt is anything but an unknown outcome, and an unknown outcome is
  retained and never resent. An accepted receipt means the native owner observed
  acceptance, not that the context was processed.

Do not share a backend credential or executable qualification with an untrusted
frontend: an audience entry is a deployment trust declaration, not a permission.

### Managed owner v2

Managed attempt-bound messages use a separate Linux-only owner route. Configure
each `[[adapters.owner_v2_routes]]` with `producer`, `audience`, and at least
one exact `producer_scopes` entry or slash-terminated
`producer_scope_prefixes` namespace owned only by that producer, an absolute
`run_home`, `run_route`, `pool_route`, `bridge_route` and
`run_executable = { path = "/ABS/run", sha256 = "<sha256>" }`. Each route is
an inline table with `component_store_id`, `route_id` and `worker_uid`. The
Bridge route names this store; the Run route names the pinned Run store; the
Pool route must match the Run receipt-reader grant configured for Bridge. All
worker UIDs must be the daemon's UID, and the producer must have a distinct
configured backend audience and a grant allowing delivery scopes, the target
recipient, message mode and keep-all policy. Ambiguous route configuration is
refused. The Run executable must be a different build from the producer's
frontend and audience. A prefix such as `pool/store/pool/` authorizes only
nonempty descendant segments, for example `pool/store/pool/member` and its
`/final-notice` descendant; empty path segments and cross-producer overlaps are
refused. Scope retirement closes the exact scope, not the prefix or its other
descendants.

Run separately configures the Bridge daemon executable as both a receipt
reader and a scoped owner-custody reader on its private `attempt-receipts.sock`
endpoint. Bridge checks that endpoint's
same-UID peer and pinned Run executable, reads the Run-owned receipt, and
compares the whole attempt, process incarnation, actor and lineage to the
frozen effect. The receipt read has a 15-second absolute budget and the owner
handoff a separate 35-second budget; clients must account for both and for
local peer verification. The harness must name a separately qualified
`BRIDGE_NATIVE_OWNER_SOCKET_V2` in its original environment. An absent or
unverifiable v2 locator is known unsent; no legacy owner or other carrier is
probed. An effect is persisted as invoking before possible native I/O, is never
coalesced with another, and an unknown or accepted result is never resent.
Scope retirement fences new dispatch while preserving historical outcomes.
An explicit abort durably fences local dispatch before asking Run to install a
permanent writer tombstone. A matching authenticated Run lookup can resolve an
unknown effect as accepted or aborted; unavailable Run recovery leaves it
unknown and never resent. After the producer has settled its effects and
retired its scope, it may request explicit compaction: known-unsent rows and
Run-confirmed accepted or aborted rows can be removed while the permanent
scope fence remains. Unknown and pending-abort rows stay. Doctor reports the
per-store and per-producer custody headroom. The owner ledger retains at most
65,536 rows per store, also bounded by `max_retained_events`, and 4,096 rows
per producer; neither limit causes an uncertain effect to be evicted.

The first root hook journals its original launch observation with the full
process identity and actor epoch. After a Bridge restart that observation
stays inert until a fresh root hook proves the same process, session and
epoch. A missing original observation requires a new launch; no later hook
can repair it. The authenticated Run reader can query whether a fresh hook or
relaunch is required. Every handoff still requires a current Run receipt.
Peer checks retain a narrow equal-tick PID reuse window until pidfd pinning is
available; Run's writer fence protects aborts racing the final Bridge check.
Native host qualification remains a separate manual process.

## Interfaces configuration

One closed file (unknown keys are refused) used by the relay and the CLI.

```toml
core_socket = "/ABS/state/core.sock"

[operator]                              # absent: operator commands are disabled
token_file = "/ABS/state/secrets/operator-token"     # holds an admin grant token

[observer]                              # optional; no operator/root fallback
token_file = "/ABS/state/secrets/observer-token"     # holds only a diagnostics grant token

[root]                                  # absent: the relay refuses to start
socket = "/ABS/state/rl/relay.sock"     # directory must be 0700 and yours
token_file = "/ABS/state/secrets/relay-token"        # holds the relay's publisher grant token
channel = "/ABS/state/ch/c.sock"        # adapter channel; absent: every request refuses
# max_caller_age_ms = 600000
# bounded_delivery = false             # set true with core grant managed_feedback=true
# max_body_bytes = 16384                # at most the core payload bound

[[root.callers]]                        # at least one
host_id = "this-host"
harness = "claude-code"                 # codex or claude-code; standalone OpenCode root MCP is unqualified
native_store_namespace = "claude-main"
# native_session_id = "..."             # exact session; absent matches any root session of the store
recipients = ["*"]                      # canonical addresses or "*"
modes = ["message", "inject", "auto"]
kinds = ["bridge.message"]

[telegram]                              # optional outbound-only owner notification
token_file = "/ABS/secrets/telegram-bot-token"       # 0600, owned by you
chat_id = "123456789"                   # numeric id or @username
# api_base = "https://api.telegram.org" # the only accepted value
# timeout_ms = 15000                    # 1..=120000

[notify]
ledger = "/ABS/state/notify-ledger.json"             # one per core, 0600
# max_attempts = 3                      # 1..=10
```

Secret files are regular files you own, at most 4096 bytes, with no group or other
access; links are refused. Only attested *root* actors acting as their own session
match a caller policy; exact-session entries take precedence over whole-store ones.
Without `[telegram]` an owner notification reports `known_unsent: owner not
notified` and the incident stays open and visible.

`bridge observe [--config ABS_PATH]` requires an explicit absolute config path;
omitting it or `[observer]` returns a structured blocked result. It never borrows
`[operator]` or `[root]` credentials. The corresponding daemon grant is a separate
`[[grant]]` with `diagnostics = true`, `admin = false`, empty `recipients`, `kinds`,
`modes` and `policies`, no `producer_v1`, and `managed_feedback = false`. The flag defaults false for existing
configs. Do not combine diagnostics with any publisher or operator permission.
This describes configuration only; the helper provisions no token or grant.
See the [helper contract](../crates/bridge-interfaces/README.md#diagnostics-observer).

## Environment

- `TMPDIR`: where tests and the installer create temporary files; keep it short.
- `AGENT_BRIDGE_HOME`: default install home for `install.sh` (otherwise
  `~/.agent-bridge`).
- `BRIDGE_TEST_NODE`: absolute path of a Node.js executable, required by the full
  workspace tests (the deterministic Desktop regressions); nothing is downloaded. Not needed to run Bridge or the SDK.
- Probe variables (`BRIDGE_BIN_DIR`, `BRIDGE_Q4_PAID`, `CODEX_EXE`, `CLAUDE_EXE`)
  belong to the manual [qualification probes](../crates/bridge-adapters/README.md).

## Opt-in Pull

Pull lets a hook ask local producer commands for context at a native hook event; Bridge delivers their items ahead of push frames in the same hook reply. It only adds bounded context text to that existing reply; it is not a tool interface and offers no tool parity. It is off unless the daemon configuration names a pull configuration:

```toml
[pull]
config = "/absolute/canonical/path/pull.toml"
```

- The standalone daemon reads `[pull]` for deliver and shadow plans. Linux `--system` account workers read it too, after UID drop and for their own account, as described under [Linux system service](#linux-system-service); they keep `[[producer_ingress]]` refused.
- The file (at most 256 KiB), every enabled producer's `argv[0]` (a regular executable, and the hook additionally refuses setuid or setgid files before starting it) and every ancestor directory of both must be owned by the daemon user or root and must not be group- or world-writable. Paths must be absolute and canonical (no symbolic links). An invalid or untrusted file stops the standalone daemon before anything is served (`pull_config_invalid`); a system account logs the same and runs with Pull off.
- A hook keeps its current behavior unless its command is `bridge-hook <channel> <harness> --pull-gen <G>` with a decimal `u64` generation `G` listed in `deliver_generations` or `shadow_generations`. Claude Code, Codex and OpenCode offer Pull (OpenCode through the [plugin option](#opencode-context)); a missing or malformed `--pull-gen` value offers nothing (with a stderr notice). Configuring `[pull]` or adding `--pull-gen <G>` neither installs nor activates hooks in working applications; installation remains an explicit separate operator step. See the [Pull v1 contract](../crates/bridge-protocol/docs/pull-v1.md).

```toml
version = 1
deliver_generations = [2]
shadow_generations = [1]
budget_bytes = 24576

[harness.claude-code]
events = ["SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse"]
host_timeout_ms = { SessionStart = 8000, UserPromptSubmit = 8000, PreToolUse = 5000, PostToolUse = 30000 }

[[producer]]
name = "example-context"
order = 10
events = ["SessionStart", "UserPromptSubmit"]
fields = ["session_id", "hook_event_name", "source", "cwd"]
deadline_ms = 2500
max_bytes = 4096
argv.claude-code = ["/usr/local/bin/example-producer", "pull"]
```

| Key | Contract |
|---|---|
| `version` | Exactly 1. Unknown keys are refused in every table. |
| `deliver_generations`, `shadow_generations` | Distinct, disjoint sets of at most 16 hook-set generations. Deliver plans deliver items; shadow plans only validate and log replies, deliver no Pull items and write no Pull cookies, while retaining bounded in-memory context generation and deduplication state. |
| `budget_bytes` | Total item text of one event, 1–24576 (default 24576). One reply also stays within the [hook context limit](#hook-context-limit), which is lower for Claude Code and Codex: 10,000 bytes for items, Push and separators together. |
| `[harness.<name>]` | `claude-code`, `codex` or `opencode` (only `UserPromptSubmit` and `PostToolUse`). `events` lists pull events (`SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse`); `host_timeout_ms` gives each listed event's native hook timeout, 1600–600000. The host timeout starts before the daemon accepts the connection: the event ceiling is that timeout minus 1500 ms and at most 60000 ms (for a [system account](#linux-system-service), a root `UserPromptSubmit` or `PostToolUse` keeps a further 3250 ms), and a plan gets only what remains after admission and planning (less than 100 ms of the event ceiling left yields no plan). |
| `[[producer]]` | `name` (`[a-z][a-z0-9-]{0,63}`, unique); `order` (delivery order, ties by name); `events`; `roles` (default `["root"]`; `"child"` is an explicit opt-in); `fields`; `deadline_ms` (1–60000); `max_bytes` (1–`budget_bytes`); `enabled` (default `true`); `argv.<harness>` (1–32 entries of at most 1024 bytes, run directly by the hook as the hook's own user, never through a shell); `tools.<harness>` (required for tool events, refused otherwise: exact native tool names or `"*"`); `repeats` (optional; see [Push turn](#push-turn)): whether the producer offers text that was not delivered again at a later event. Absent means yes at `UserPromptSubmit` and no at `PostToolUse`; `true` is refused with `tool_projection`. |

For each harness and event at most five enabled producers may be configured, and their `max_bytes` may sum to at most `budget_bytes`. At most 16 producers are allowed in total, and at most 64 plans may wait at once per mode (beyond that, hooks are served without Pull for that mode).

Projected fields are a closed set of string selectors: `session_id`, `hook_event_name`, `source`, `cwd`, `transcript_path`, `turn_id`, `tool_name`, `tool_use_id`, `agent_id`, `agent_transcript_path` and `agent_type`; a selector is copied only when its native value is a string. Generic producers never receive `prompt`, `tool_input`, `tool_response` or any other native field; the opt-in `search_v1` and `run_bind_v1` exceptions below project bounded `tool_input` or a compact Run receipt locally. The current hook sends only registry selectors in its initial hook frame: `hook_event_name`, `session_id`, `agent_id`, `tool_use_id`, `tool_name`, `notification_type`, `transcript_path` and `source` with their original JSON values (a malformed known value still fails admission), plus `agent_transcript_path: true` when that native field is present and non-null. Prompts, `cwd`, `turn_id`, `agent_type`, `tool_input`, `tool_response` and the agent transcript path stay local. New plain hooks, plain fallbacks without a Pull offer and Pull offers all send this reduced payload; plain busy retries repeat the frame byte for byte, while Pull busy retries add `spent_ms` to their offer. Earlier hook clients may still send the full parsed native payload; the daemon parses only its bounded `HookPayload` fields and does not retain or log other native values. A hook-token reply carries only the token: the hook builds `updatedInput` from its own local `tool_input` plus that token, so the daemon neither receives nor echoes tool input. For producer projection the daemon sends only selector names—no projected native, tool-input or receipt values—and never stores or logs item text.

Semantics:

- A plan exists only for an admitted hook whose binding grants inject; a `PreToolUse` that receives a Bridge hook token gets none. A payload carrying a non-null `agent_id` or `agent_transcript_path` (either alone, whatever its value) is a child context: it never reaches a root-only producer, and if admission named its actor root it gets no plan at all. Tool events need a native `tool_use_id` and are planned at most once per call per mode while remembered; other events have at most one waiting plan per actor and event per mode. Identical repeated prompts are never treated as duplicates.
- Items follow producer order, then push frames follow. A producer's items are delivered whole or not at all.
- Deliver and shadow keep separate bounded in-memory histories: each mode has its own 64 waiting-plan, 1024-address and 4096 remembered-call caps and counters, so a tool call can be planned once per mode, counters can differ between modes, and restart forgets both histories and counters. Deliver cookies are stored in the daemon's database (table `pull_cookies`, schema unchanged) keyed by address, actor and producer: at most 64 per address and 4096 in total, cleared ones included. An address over its bound evicts the oldest child-actor rows before any root row; beyond the overall bound the oldest rows go first. Nothing removes the cookies of an ended session: they stay until a bound evicts them. Context generations are kept in memory for at most 1024 addresses (the least-recently-used one is evicted when exceeded, so its cookies report `same_context: false`). Each start of a daemon with a deliver generation durably opens a new run, so after a restart every stored cookie reports `same_context: false` until a new commit. A start that cannot record the run still serves Push, but with all Pull (deliver and shadow) off until the next restart, and logs `pull_store_unavailable` with code `run`; an invalid Pull configuration still refuses to start, or turns Pull off for that one account of the system service. A system account keeps the table and the run counter in its own database. A daemon without a deliver generation writes neither. A cookie that cannot be read plans as absent and one that cannot be written stays unchanged (logged as `pull_store_unavailable`); a reply carrying Pull items without a matching `flushed` is logged as `pull_unconfirmed`. A producer's cookie is the only producer text stored; producers must not put prompt, path or tool content into it. `same_context` is true only while the stored cookie's binding epoch and context generation are current; a root `SessionStart` of any source starts a new generation in each mode. An `ok` reply's cookie is stored only after the hook confirms the flush of the reply that carried all its items, with the reply's digest checked on the authenticated channel, and only while the binding epoch, context generation and stored cookie version still match what the plan read; `Flushed` is only hook submission and never establishes host context observation or processing. An `empty` reply's cookie is stored at once at assembly while those values are unchanged; it remains even if the later reply fails or is unconfirmed. A producer failure or shadow plan stores no cookie for that producer, and an unconfirmed `ok` reply stores no `ok` cookie. Shadow requests omit `last_delivered` and shadow validation writes no cookies, though it keeps its bounded in-memory context generation and deduplication state; ordinary hook admission and Push can still write their usual state. Eviction forgets a cookie and a restart only withdraws `same_context`, so producers deliver again. Downgrading to an earlier schema 11 binary leaves the table unused.
- Each producer gets one request line and end of input, must write exactly one LF-terminated reply line (no trailing bytes) and exit 0 within its deadline, and has stderr discarded. `serve_stdio` enforces the deadline by exiting with status `124` when it passes.
- On a retry after a typed busy refusal, a hook adds optional `spent_ms` to its Pull offer: milliseconds on its own monotonic clock from the start of its first attempt to just before the new connection (saturating), retried only while one client operation timeout still permits the backoff. The daemon counts the plan from this connection's accept time plus `spent_ms`, subtracting that sum once from the event ceiling so it can only shrink the plan. An absent value is zero; a malformed or non-`u64` value invalidates the offer, so the hook is served without Pull. The first offer omits `spent_ms`, and older hooks are unchanged.
- A daemon that does not understand `spent_ms` treats the retry offer as invalid and serves that hook without Pull. Plain hooks—earlier clients sending the full native payload and current reduced-payload hooks alike, including non-Pull fallbacks—repeat their request byte for byte with no `spent_ms`, so earlier refused-attempt time is not subtracted for them; their other behavior is unchanged.
- A producer's request budget is its configured `deadline_ms` capped by what remains of the event ceiling after admission and planning; the daemon plans nothing with less than 100 ms left. On the hook, the plan's run deadline is counted from where unreported time begins—the first attempt's start, or the end of a retried offer's reported `spent_ms`—not from receipt of the plan. This clamps the runs for time spent connecting and waiting in the kernel listen queue before accept, which the daemon cannot see, without charging `spent_ms` twice; it also conservatively charges the daemon's own accept-to-plan time a second time (usually a few milliseconds, up to the busy grace while connections wait for a slot). At start each producer child's request `deadline_ms` is cut to the whole milliseconds left; the hook runs any plan with at least one whole millisecond left (even a configured plan shorter than the daemon's 100 ms floor), and only when no whole millisecond remains does no child start and every one report timed out at once with zero elapsed, so no cookie is written and the ordinary reply (including queued push frames) still follows. `pull_complete` is due `min(sent + plan deadline, adjusted budget end) + 250 ms`, where `sent` is when the daemon writes the plan and the adjusted budget end is this connection's accept time plus the event ceiling minus `spent_ms` (saturating at the accept time). A completion that arrives later is stale: the daemon may still read it within a further 1000 ms grace period, but it delivers nothing, writes no cookie and gets an ordinary empty `ok` reply. Before any reply is sent, a missing, malformed or foreign completion, or a hook that has already closed its connection, is abandoned the same way. Late or abandoned plans reserve no push frame, so queued push frames wait for a later hook; producer failures never hold back push frames.
- A reserved push frame whose handoff deadline (`deadline_ms`, the attempt handoff TTL) has already passed when the reply is assembled is deferred as known_unsent with the local reason that the deadline elapsed before reply; the rest of the reply proceeds. Core records known_unsent and applies its ordinary settlement: the owned event generally returns to `unhanded` delivery with the retry delay, subject to existing newer-snapshot, retirement, refund and attempt-budget rules. Event custody expiry is separate: an event past `expires_at_ms` is not made eligible again; maintenance marks provably unsent expired events `expired` and moves possible-effect ones to review, so expiry never permits redelivery.
- If the hook disconnects after push frames were reserved but before any reply byte is written, every remaining reserved frame is deferred as known_unsent with the local disconnect reason and nothing is written; the reply's `ok` pull cookies are not committed. The final reply is rendered before the last disconnect and `reply_by` checks, then written with counted progress: a write that accepts zero bytes before failing is the same no-progress case—no `inject` payload reaches the peer, remaining reserved frames are deferred known_unsent with the local no-byte reason, and `ok` pull cookies are not committed. Once any reply byte is accepted, a failed, partial or ambiguous write, or a missing or mismatched flush confirmation, is an unknown outcome: frames stay retained and are never resent automatically.
- Distinct from individual frame deadlines and event expiry, a Pull plan's reply must start by `reply_by` (`budget_end + 250 ms`, plus 3250 ms for a system plan that may drain Push through the coordinator). After the completion's epoch read, the daemon checks `reply_by` and abandons the plan before reserving push frames if it has passed; this is before assembly, so no pull cookie is committed. After push reservation it checks again before sending any delivery bytes. If that post-reservation check fails, reserved push frames are deferred known_unsent, `ok` pull cookies are not committed, and an `empty` cookie already committed at assembly remains. In both cases no `inject` payload is sent; only an empty `ok` control reply is attempted, so this is distinct from the ambiguous-write outcome above.
- After replying `inject`, while waiting for `Flushed`, the daemon consumes at most two byte-identical repeats of the accepted `pull_complete` line including its trailing LF on the same connection. Repeats produce no output, no second drain, no cookie change and no confirmation-deadline reset; all share the original absolute confirmation deadline. A third repeat, a foreign or conflicting completion, a mismatched `Flushed`, EOF or timeout leaves submitted frames unconfirmed (`OutcomeUnknown`) and commits no delivered-item cookie; an `empty` update already committed at assembly remains. There is no confirmation slot after `ok`, and a `pull_complete` on a fresh connection with no plan is refused. Wire shapes are unchanged; this is not retry advice or a durable replay path.

### Hook context limit

Claude Code and Codex hand the model only a limited `additionalContext` from one
hook command. They store longer text in a file and show its beginning and path
instead, so the agent may never read the rest. Measured with the real CLIs
against a local stand-in API, for all four Pull events:

| Harness | Whole up to | Unit |
|---|---|---|
| Claude Code 2.1.332, 2.1.345, 2.1.354 | 10,000 | UTF-16 units (1 per Latin or Cyrillic letter, 2 per emoji) |
| Codex 0.179.0 | 10,000 | UTF-8 bytes: the default `additionalContextLimit` of 2,500 tokens, 4 bytes each |

The limit holds for each hook command on its own, so other hooks of the same
event do not use it up. Bridge sends everything from one hook command, so it keeps
each reply of these harnesses within 10,000 UTF-8 bytes, which fits both units.
Other harnesses keep only the general reply bound.

- Items come first, in producer order. A producer whose items do not fit whole
  is dropped with code `dropped_budget`, and its cookie stays unchanged. Keep the
  `max_bytes` of the producers of one event, plus 2 bytes per separator, within
  10,000 to rule this out. `bridge doctor` warns (`pull.budget`) when producers
  with one item each can exceed it; every further item needs 2 more bytes.
- Push frames, with the recipient note, take what is left. A backlog is split
  into frames of that size, and events that do not fit stay queued for the next
  hook. When items alone leave no room for the next event, Bridge logs
  `push_deferred` with code `beside_items`.
- One event that is above the limit by itself is still delivered, but only in a
  reply without anything else. The host then shows its beginning and the path of
  the full text, and Bridge logs `hook_reply_oversized` with the size. While a
  reply carries items, such an event waits and is logged as `push_deferred` with
  code `larger_than_hook_reply`.
- An event that does not fit beside the items waits for the next
  [Push turn](#push-turn). Messages taken by an idle or running-turn owner route
  do not use the hook reply.

A Codex hook whose own `additionalContextLimit` is set below 2,500 cuts replies
that Bridge considers whole. Leave it unset for the Bridge hook.

#### Push turn

Items go first, so for Claude Code and Codex Bridge bounds how long they can hold
a message back. The bound is a count of hooks, not a time: without a hook nothing
can be delivered, and with one the count is reached.

- **When.** Bridge counts, per session, the deliver plans it sent to hooks that
  may carry Push (`UserPromptSubmit` and `PostToolUse` of the root) since Push
  last had a whole reply. After three, the next suitable hook is a Push turn:
  Bridge drains Push before it plans. If a message is eligible, the reply carries
  Push alone, up to the limit or one longer event, and no producer runs
  (`pull_skipped` with code `push_turn`). If none is, the hook is planned as
  usual, so an empty queue costs one more drain in four hooks and no item.
- **Suitable** is a hook whose producers all offer their text again later. At
  `UserPromptSubmit` Bridge assumes that, because a request never carries the
  prompt; set `repeats = false` for a producer that cannot. The text of a
  `PostToolUse` producer may be the result of that one call, so there every
  producer of the call must set `repeats = true`. A producer with a
  `tool_projection` never repeats. A tool call without a matching producer always
  gives Push the whole reply. `SessionStart` and `PreToolUse` carry no Push, so
  their items never give way.
- **What producers see.** Nothing: they are not started, no cookie changes, and
  the next request names the same `last_delivered` as before. After a Push turn
  the producers get the next plan at that event, so waiting messages cannot shut
  them out either.
- **Urgent messages** follow the same rule. They are first in the queue, but only
  `PostToolUse` takes them, so a Push turn at a prompt does not restart the count
  for `PostToolUse`.
- **Exactly once.** A Push turn reserves, sends and confirms like a hook without
  Pull. If the hook leaves before a reply byte is written, the message stays
  queued and the turn stays due. A hook within the message's retry delay finds
  nothing eligible and restarts the count.
- **Shadow plans** deliver nothing and leave Push the whole reply. They do not
  count and never give way.
- **Restart and older hooks.** The count is in memory: a restart begins it again,
  which adds at most three plans. The hook sees an ordinary reply to its offer, so
  earlier `bridge-hook` builds need no change. An earlier daemon refuses a file
  with `repeats`; remove the key before a rollback.

One turn carries one reply, so a backlog of long messages takes one turn each, in
queue order.

**Known limit:** a producer that answers every `PostToolUse` without
`repeats = true` holds a message that does not fit back until a Push turn at a
prompt, and an urgent message for as long as it answers. A producer with
`repeats = false` does the same at `UserPromptSubmit`. Repeated `push_deferred`
lines show this. Set `repeats = true` if it holds, or lower the `max_bytes` of
these producers; the latter does not help an event above 10,000 bytes.

### OpenCode context

Bridge's plugin can add Push and Pull context to completed tool results and to
prompts of OpenCode 2.3.0 and 2.6.6, for root and child sessions. Three settings
belong together:

```toml
# daemon configuration
[[adapters.harnesses]]
harness = "OpenCode"
namespace = "opencode-main"
inject = true
message = true
```

```toml
# pull configuration
deliver_generations = [2]

[harness.opencode]
events = ["PostToolUse"]
host_timeout_ms = { PostToolUse = 15000 }

[[producer]]
name = "agent-lsp"
order = 50
events = ["PostToolUse"]
roles = ["root", "child"]
tools.opencode = ["*"]
fields = ["session_id", "tool_name", "tool_use_id"]
deadline_ms = 11500
max_bytes = 8192
argv.opencode = ["/ABS/bin/agent-lsp", "hook", "bridge-pull"]
```

```json
"options": {
  "channel": "/ABS/state/native/c.sock",
  "hookCommand": "/ABS/bridge/bin/bridge-hook",
  "inject": { "timeoutMs": 15000, "pullGeneration": 2 }
}
```

- `inject.timeoutMs` (1600–600000) is the native hook timeout: the plugin holds the
  tool result or prompt at most that long, then kills the hook and changes nothing.
  Set `host_timeout_ms` to the same value.
- Keep the `UserPromptSubmit` budget well below 35 seconds, at 20000 ms or less.
  A message that a native owner delivers becomes a prompt, and the owner can
  answer only after that prompt's context point. Bridge gives the owner 35 seconds
  for the whole exchange; a later answer leaves a delivered message as
  `outcome_unknown`. `bridge doctor` warns (`pull.budget`,
  `prompt_over_owner_exchange`) from the Pull file's `host_timeout_ms`; it cannot
  read the plugin's `inject.timeoutMs`.
- Upgrade in this order: first install the `bridge-hook` that `hookCommand` names,
  then add `inject`. An older hook waits for the end of its input, which the plugin
  keeps open for the confirmation, so every completed tool call and prompt would
  wait for the full `timeoutMs`. To go back, remove `inject` first.
- An interrupted or failed execution takes no more context: the plugin kills the
  hooks of its pending tool results and changes nothing. A message whose reply had
  not left Bridge stays queued; otherwise its outcome is unknown and it is not
  sent again.
- `inject.pullGeneration` is the hook-set generation; without it only Push context
  is delivered. Without `inject` the plugin only observes, as before.
- The plugin refuses `inject` on any other OpenCode version and with invalid values.
- The OpenCode process needs an absolute `OPENCODE_DB`; without it Bridge does not
  know the session's store and delivers nothing.
- Session start, resume and compaction have no writable point in OpenCode and are
  not supported. See [OpenCode context hooks](../crates/bridge-adapters/docs/producer-native-v1.md#opencode-context-hooks).

### Pull result log lines

The daemon writes one `pull_result` line per planned producer with `producer`,
`hook_event`, `harness`, `mode`, `code`, `ms`, `bytes` and three SHA-256 hex
fields, so that shadow results can be compared with the context the direct hooks
injected (see [the shadow report](qualification.md#pull-shadow-comparison-report)):

- `session_digest`: the native root session (Claude Code), thread (Codex) or own session (OpenCode) id;
- `tool_use_digest`: the call id of a `PreToolUse` or `PostToolUse` event, else `none`;
- `item_digests`: one digest per reply item text without its trailing
  whitespace, comma-separated in item order, or `none` without items.

The lines never carry item text, ids or paths. A digest of a short or guessable
text can be confirmed by someone who already has a candidate.

### Opt-in search_v1 tool projection

A producer opts in with `tool_projection = "search_v1"` to receive bounded `tool_input` for exact search calls of Claude Code (`Bash`, `Grep`) and Codex (its shell, `Bash`). It has no live native-host qualification; verification is synthetic only. In particular, that Codex hooks name the shell tool `Bash` and report `tool_input.command` as one string has not been observed on a real Codex build here: a call with another tool name is not planned, and another `command` shape is not projected. These constraints apply together:

- `tools.<harness>` and `argv.<harness>` name the same harnesses, `claude-code`, `codex` or both.
- `tools.claude-code` is a nonempty, distinct subset of `["Bash", "Grep"]` and `tools.codex` is exactly `["Bash"]`; `"*"` and other tools are refused.
- `events = ["PreToolUse"]` exactly. `roles` is `["root"]` (the default), `["child"]` or both.
- `fields` accepts only the closed generic selector set above (for example `["session_id", "hook_event_name", "cwd", "tool_name", "agent_id", "agent_transcript_path"]`). Reserved tool selectors (`tool_match:*`, `tool_input.*`, `tool_response.*`, bare `tool_input` or `tool_response`) are refused in `fields` for every producer, whatever its kind. The daemon adds `tool_name` to the plan fields when a `search_v1` producer's `fields` omits it.
- For each harness and search tool at most one enabled `search_v1` producer may cover it, whatever the two producers' `roles`; a second one is refused. Disabled producers are dropped as usual.

```toml
[[producer]]
name = "search-context"
order = 10
events = ["PreToolUse"]
roles = ["root", "child"]
tool_projection = "search_v1"
tools.claude-code = ["Bash", "Grep"]
tools.codex = ["Bash"]
fields = ["session_id", "hook_event_name", "cwd", "tool_name", "agent_id", "agent_transcript_path"]
deadline_ms = 1500
max_bytes = 4096
argv.claude-code = ["/usr/local/bin/example-search-producer"]
argv.codex = ["/usr/local/bin/example-search-producer"]
```

`tool_projection` is explicitly opt-in. When it is absent, the producer keeps the existing generic path above unchanged. When it is present, only the exact values `"search_v1"` or `"run_bind_v1"` are valid, each with its own constraints; any other value or invalid combination refuses the pull configuration (`pull_config_invalid`) and never falls back to the generic path.

At plan time the daemon adds the reserved selectors for the payload's current tool only. For a Claude Code root they are `tool_match:Bash` and `tool_input.command`, or `tool_match:Grep`, `tool_input.pattern` and `tool_input.path`; for a Codex actor and for any child they are the same names spelled `search_match:` and `search_input.`. They are daemon-generated and never come from producer configuration. Projection adds no authority: the hook must still be admitted and its binding must grant inject (a `PreToolUse` that receives a Bridge hook token gets no plan). A projection plan also needs a nonblank string `tool_use_id` and a `tool_name` that is one of that harness's tools; missing or blank call ids and other tools get no plan. A root plan additionally needs no child marker (non-null `agent_id` or `agent_transcript_path`). A child is planned only for a producer whose `roles` include `child`, and under the child's own actor, so its cookie is separate from the root's and from other children's. One producer cookie per actor covers both Bash and Grep (cookies are keyed by address, actor and producer, not by tool).

The hook implements projection as follows. It accepts only the exact selector set for the matched tool, requires `tool_name` in the plan fields, and projects `tool_input` locally from its own payload without logging it. The initial hook frame carries only the registry selectors above, not the parsed native payload: `tool_name` and `tool_use_id` reach the daemon, while `tool_input`, `cwd`, `turn_id`, `agent_type` and the agent transcript path stay local; earlier hook clients may still send the full native payload, parsed only into bounded `HookPayload` fields with nothing else retained or logged. The `pull_plan` carries the native projection only as selector names (with each request's `native` empty), and `pull_complete` carries only producer names, timing and each producer's reply or failure—no original native values or projected tool-input values appear in those extra fields; the daemon never stores or logs projected values or item text. Bash projects only a nonblank string `command`; Grep projects a nonblank string `pattern` and, when present, a nonblank string `path`. Each projected value is at most 4096 UTF-8 bytes; the bound is inclusive. Projection is all-or-nothing: a missing, blank, non-string or oversized required value, or any present but invalid `path` for Grep, omits the whole `tool_input` object while the producer still runs with its ordinary selectors, and `pattern` is never projected without a valid `path` when one was given. No other `tool_input` key, whole `tool_input`, `tool_response` or `prompt` is ever projected for `search_v1`; `run_bind_v1` below is the only response projection.

Hooks may be older than the daemon. A hook older than projection support ignores the reserved selectors, and one that knows only the Claude Code root `tool_` spelling ignores the `search_` one. Either runs the producer with its ordinary selectors and no `tool_input`, so a producer must tolerate that absence.

### Opt-in run_bind_v1 receipt projection

A producer opts in with `tool_projection = "run_bind_v1"` to receive one compact Agent Run admission receipt at a root Claude Code or Codex `PostToolUse` of an exact Run start tool. Bridge only projects and delivers context; Run owns binding and confirmation. These constraints apply together:

- `events = ["PostToolUse"]` and `roles = ["root"]` exactly. `tools.<harness>` and `argv.<harness>` must name the same `claude-code` and/or `codex` harnesses (no OpenCode); each `tools` list is a nonempty, distinct subset of `mcp__agent-run__start`, `mcp__agent-run__resume`, `mcp__agent-run__start_batch`, `mcp__agent_run__start`, `mcp__agent_run__resume` and `mcp__agent_run__start_batch` (no `"*"`). Each configured harness must list `PostToolUse` with its `host_timeout_ms` under the limits above (1600–600000 ms; ceiling is timeout minus 1500 ms, at most 60000 ms), and the daemon needs at least 100 ms of ceiling to plan.
- `fields` is exactly `session_id`, `hook_event_name`, `tool_name`, `tool_use_id` and optionally `turn_id`, each once; no other or reserved field is accepted. At most one enabled projecting (`search_v1` or `run_bind_v1`) producer may cover a harness, event and tool; disabled producers are dropped, and the global producer and budget limits still apply. Any other `tool_projection` value or invalid combination refuses the pull configuration (`pull_config_invalid`) and never falls back to the generic path.

```toml
version = 1
deliver_generations = [2]

[harness.codex]
events = ["PostToolUse"]
host_timeout_ms = { PostToolUse = 30000 }

[[producer]]
name = "run-bind"
order = 10
events = ["PostToolUse"]
roles = ["root"]
tool_projection = "run_bind_v1"
tools.codex = ["mcp__agent_run__start"]
fields = ["session_id", "hook_event_name", "tool_name", "tool_use_id", "turn_id"]
deadline_ms = 1500
max_bytes = 4096
argv.codex = ["/usr/local/bin/agent-run", "hook", "bridge-pull", "--transport", "codex_queue"]
```

The initial hook frame still sends only the registry selectors above—never raw `tool_input`, `tool_response`, MCP text or receipt values. The hook fills the plan's reserved selectors (`tool_match:<tool>` and `tool_response.run_bind_v1`; plan requests start with empty `native`), giving only the one matched producer a compact receipt as `native.tool_response`; other producers receive none of it, and the daemon sends only selector names and never parses, stores or logs the receipt. The hook accepts the plan only for a root admission of that harness and exact tool, with the payload's nonblank `session_id` matching the actor address, no child marker, a nonblank `tool_use_id`, and a `turn_id` that is a string when non-null; otherwise it refuses the plan whole, runs nothing and leaves queued push for a later hook. A hook predating this projection refuses such a plan too, so enable it only for generations that implement it.

Current hook-local recognition accepts these compact shapes:

- `start`/`resume` structured content holding exactly `{agent_id, sequence}`: a valid 29-byte `ag-YYYYMMDD-HHMMSS-<10 lowercase hex>` id and positive `u32` sequence, from structured content or a raw response object or its JSON string only (a text block alone is not accepted).
- `start` blocked start `{accepted: false, agent_run_restart_id}`: positive `i64` id, optional string `message`, nothing else.
- `start_batch` `{jobs: [...]}` in order from structured `receipt.jobs` (each entry's `index` matches its position) or an exact JSON text mirror; 1–20 jobs, with each inexact entry replaced by `{"invalid_agent_id": true}` at its position.

A machine success result may be a content-block array, an MCP result object (`content`, `structuredContent`, `isError`/`is_error` and optional `_meta` only; unknown envelope keys are refused), or a raw structured object. A string that decodes as one strict JSON object is also accepted: Codex encodes the complete MCP result, and Claude Code (observed with 2.1.354) passes the structured content itself. Human text is not. Structured and text mirrors must agree (identical duplicates are accepted); text blocks starting `{` must decode as one strict JSON object of at most 4096 bytes and can supply a batch or blocked-start marker, not a single admission, which requires structured content. Other human text is ignored, and a text JSON object carrying receipt or error fields must match an allowed shape.

MCP results with `isError` or `is_error` present and not literally `false` are failed. Conflicting mirrors and duplicate JSON keys fail closed: within the 64 KiB ordinary input limit, duplicate native hook keys suppress only the projected receipt while the event still proceeds; above 64 KiB, strict decoding rejects the whole event before exchange. Strict text and serialized-envelope decoding also rejects duplicate keys. A failed, uncertain, missing, malformed or conflicting receipt, another tool's shape, or an empty/oversized batch gives no receipt whole (an inexact batch entry is marked at its position); the producer still runs with its ordinary call selectors. The normalized receipt is at most 2048 bytes. Human text, `tool_input`, unrelated response fields and raw MCP content are never projected or logged.

For Codex, with or without Pull, a duplicate-free `PreToolUse` object
containing `tool_input` or `PostToolUse` object containing `tool_response` can
be up to 4 MiB locally (with Pull, a primary Run receipt event keeps the 1 MiB
limit below). The input or result stays local and the reduced frame including
its newline must fit 64 KiB for expanded inputs. An expanded call is never
rewritten: should the daemon answer it with a hook token (a Bridge root tool of
a profile accepting `hook_token`), the hook prints no `updatedInput` or token,
only a warning, and the token stays unused.
A Codex child uses only a matching rollout from `agent_transcript_path` or
`transcript_path`. Its own `SubagentStop` marks only that child idle.
A restored binding with a foreign rollout loses that path and its active
or idle status until fresh evidence arrives.

For Pull, input limits are layered. Every ordinary hook input is capped at 64 KiB. Apart from the Codex tool events above, an input over 64 KiB needs Claude Code or Codex invoked with a valid `--pull-gen <G>` and is accepted only up to 1 MiB, as a strict JSON object with no duplicate keys, for a primary Run receipt event: `PostToolUse` of one exact Run start tool with a nonblank string `tool_use_id` and absent or null `agent_id` and `agent_transcript_path`. Inputs over 64 KiB that are ineligible, contain duplicate keys, or exceed their limit fail locally before exchange. Expanded events also preflight the serialized registry-only admission frame, using the largest possible retry `spent_ms` metadata and trailing LF, to at most 64 KiB; ordinary events keep only the 64 KiB input cap and may exceed 64 KiB on the wire when registry fields alone fill the input. Normalization stays bounded: Codex serialized result strings decode up to 1 MiB, JSON text mirrors up to 4096 bytes, batches hold 1–20 jobs, and the normalized receipt is at most 2048 bytes. The provider receives only the unchanged bounded Pull request frame (at most 512 KiB; reply frame at most 256 KiB), and the channel request-line bound remains 128 KiB. Verification is synthetic only: an 80 KiB eligible Run input passed the hook binary and a contradictory batch result was refused; no live host qualification, activation, or full parity is claimed.

The paired `agent-run hook bridge-pull` producer supports only `--transport codex_queue` (default) and `claude_uds`, matching the request harness, and refuses OpenCode and `--quiet`; it answers `empty` for non-root, other events or non-Run tools and `unavailable` for transport, harness, native-field or session mismatch, never falls back to legacy hooks, and keeps its existing status rules (0 after a reply line, 1 when no valid reply could be written with payload-free stderr, 124 missed deadline, 2 usage or local precondition); `shadow` makes no durable writes. The existing `agent-run hook bind --quiet` remains an independent binding-only fallback: it performs the same bindings (including per-job batch outcomes), prints `{}` instead of host context, always exits 0, records failures in the Agent Run log, is refused on `hook context` and `hook bridge-pull`, and shares one binding with Pull in either order; it is not a context route.

### Checking Pull before adding `--pull-gen`

`bridge doctor --daemon-config <FILE>` adds `pull.*` checks. They only read and
connect: no producer is started and nothing is written. Run doctor as the daemon
user with `--home`, `--state`, `--config` (with `[operator]`, over the same core
socket) and `--daemon-config`.

| Check | Meaning and action |
| --- | --- |
| `pull.config` | `not_configured`: no `[pull]`, Pull is off. `fail`: the daemon's own loader refuses the file (`reason` quotes no value), so a standalone daemon would not start and a system account would run with Pull off; fix the file. `warn`: valid, but no generation, event or producer can produce a plan. |
| `pull.producer.<name>` | Events, deadline, byte limit, cookie use and, per harness, whether the command passes the daemon's and the hook's trust rules. `fail`: install it at a canonical path, owned by the daemon user or root, not group- or world-writable and not setuid or setgid. |
| `pull.budget` | Per harness event: the host timeout, the 1500 ms Bridge reserves and the rest for producers (`producer_ms`; `system_producer_ms` for an account of the Linux system service). `deadline_cut` and `system_deadline_cut` list the producers whose `deadline_ms` exceeds each rest, so their run is cut short. `warn` for a `deadline_cut`, for a `system_deadline_cut` when the running daemon reports a system account (`system_account`), or when `producer_ms` is smaller than the reserve. Raise the host hook timeout together with `host_timeout_ms`, or lower `deadline_ms`. Also per harness event: the producers' `max_bytes` with one separator between them (`item_bytes`) and the [hook context limit](#hook-context-limit) (`context_bytes`, `null` without one). `warn` when the items exceed it (`items_over_context`): lower `max_bytes`. `warn` too when an OpenCode `UserPromptSubmit` timeout is above 20000 ms (`prompt_over_owner_exchange`): see [OpenCode context](#opencode-context). |
| `pull.build` | `fail`: `bridge-hook` of the active release and the running daemon are different builds, an unsupported pair; restart the daemon from the active release. `not_verified`: one of them cannot be read, or both are unlabelled `dev` builds. |
| `pull.state` | What the running daemon reports: `off`, `shadow`, `deliver` or `store_unavailable`. `store_unavailable` is `fail`: repair the store and restart. A state that differs from the file is `warn`: restart the daemon. An older or unreachable daemon is `not_verified`. |

Doctor does not read the host hook configuration, so neither `--pull-gen` nor
the real host timeouts are checked, and no `ok` establishes live host behavior.
For an account of the Linux system service, pass that account's own
configurations; its worker answers `pull.state`.

## Environment
