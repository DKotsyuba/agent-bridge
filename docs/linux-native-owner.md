# Linux native-owner integration (development candidate)

This guide covers Linux native-owner setup against current `main` source; it is
**not** a native wake qualification. Linux process fixtures prove the protected
MCP transport and owner boundary; a real Codex 0.164.0 or OpenCode 2.2.5 session
must still produce the receipts below. No provider credential, previous session
store or model response belongs in this bundle. The
[configuration reference](configuration.md) defines all TOML fields.

Linux x86_64 and ARM64 are source candidates. The x86_64 candidate has separate
Ubuntu 24.04 synthetic process/IPC checks and 30 isolated install, upgrade,
rollback and service-lifecycle checks. These observations do not reuse the
historical ARM64 executable or qualify real native model delivery. The
`linux-arm64` host labels below are one internally consistent example, not OS
authority; choose the actual deployment's labels consistently in every scope.

The signed-parent frontend adopts its private FD3 socket on Linux through pinned
`listenfd` 1.0.2 at single-threaded startup, before workers exist. The wrapper
validates socket family/type and sets CLOEXEC; Bridge still verifies the actual
kernel parent PID and UID. Descriptor selectors inherited from unrelated services
are removed by the Node parent and rejected by the Rust child. This avoids Linux's
unsupported `/dev/fd` socket reopening without adding an unauthenticated endpoint.

## Executables and private paths

The release build produces `bridge`, `bridge-hook`, `bridge-native-daemon`,
`bridge-root-mcp`, `bridge-root-relay` and `bridge-daemon`. Use
`bridge-native-daemon` for native delivery: it contains core custody plus the
native adapter channel/carriers. Plain `bridge-daemon` has no native adapter; do
not run both against one database/socket. Root MCP/relay are optional for a
producer's direct path and do not substitute for a native owner.

Build from current source with the pinned toolchain and committed lockfile:

```sh
cargo +1.101.0 build --offline --locked --release \
  -p bridge-core -p bridge-adapters -p bridge-interfaces \
  --bin bridge --bin bridge-hook --bin bridge-native-daemon \
  --bin bridge-root-mcp --bin bridge-root-relay --bin bridge-daemon
```

Choose an immutable bundle directory as `BRIDGE` and a short, canonical,
operator-owned directory as `STATE`. The examples use `/ABS/bridge` and
`/ABS/state`; replace them consistently. Prepare directories before launch:

```sh
BRIDGE=/ABS/bridge
STATE=/ABS/state
umask 077
mkdir -p "$STATE/native" "$STATE/secrets" "$STATE/tmp" "$STATE/home" \
  "$STATE/codex" "$STATE/opencode" "$STATE/mcp-context" "$STATE/owners"
chmod 700 "$STATE" "$STATE/native" "$STATE/secrets" "$STATE/tmp" \
  "$STATE/home" "$STATE/codex" "$STATE/opencode" "$STATE/mcp-context" "$STATE/owners"
export TMPDIR="$STATE/tmp" TMP="$STATE/tmp" TEMP="$STATE/tmp"
```

Private provisioning creates `secrets/producer.token`,
`secrets/operator.token` and, only if root tools are enabled,
`secrets/root-relay.token`. Each is a real owner-only `0600` file. The daemon's
`0600` TOML holds the corresponding grant values; it does not expand environment
variables or read a grant `token_file`. Materialize that private file at runtime
from the operator's secret provisioning, never inside an image/public artifact.
The producer receives only the credential file path, never a model argument.

## Daemon and producer configuration

The following is a template, not a file containing usable credentials:

```toml
database = "/ABS/state/bridge.db"
socket = "/ABS/state/core.sock"
[limits]
max_admitted_events = 10000

[[grant]]
token = "<runtime value from private producer.token>"
publisher = "example-producer"
recipients = ["*"]
kinds = ["example.job.finished", "example.job.lost"]
modes = ["message"]
policies = ["keep_all"]
[grant.producer_v1]
direct_address = true
delivery_scopes = true
native_scopes = ["linux-arm64/codex/codex-linux", "linux-arm64/opencode/opencode-linux"]

[[grant]]
token = "<runtime value from private operator.token>"
publisher = "bridge-ops"
admin = true
recipients = []
kinds = []
modes = []
policies = []

[adapters]
channel = "/ABS/state/native/c.sock"
host_id = "linux-arm64"
[[adapters.harnesses]]
harness = "Codex"
namespace = "codex-linux"
inject = false
message = true
[[adapters.harnesses]]
harness = "OpenCode"
namespace = "opencode-linux"
inject = false
message = true
```

The example permits dynamic session addresses only within the two exact
`native_scopes`; narrow `recipients` to exact native session addresses when they
are known. Recipient grants support exact addresses or `"*"`, not glob prefixes.
The namespace is a logical policy label;
`CODEX_HOME` and the parent of `OPENCODE_DB` must independently be real canonical
private native stores. Never derive either store or actor from the worktree.

A producer needs four values: the native registration socket, the core socket,
the path of its credential file and the native stores it may address. The
`host` and `store` values must match the daemon policy and grant scopes literally
(here `linux-arm64` with `codex-linux` or `opencode-linux`). The actual actor
comes only from a validated native binding. Direct address delivery requires no
fabricated `DirectMcp` capability or caller registration, and grants no
workspace, source-read, edit or execution authority.

Run and stop the actual foreground daemon with an owned PID:

```sh
"$BRIDGE/bin/bridge" version
"$BRIDGE/bin/bridge-native-daemon" "$STATE/daemon.toml" &
bridge_pid=$!
# Native channel: $STATE/native/c.sock; producer custody: $STATE/core.sock.
# Run the authorized native canaries, then drain and reap this exact child.
kill -TERM "$bridge_pid"
wait "$bridge_pid"
```

For optional root tools, provision a separate root publisher grant, its relay
build digest and the [interfaces configuration](configuration.md#interfaces-configuration).
Then run `bridge-root-relay /ABS/state/interfaces.toml` and configure the native
stdio command `bridge-root-mcp /ABS/state/native/c.sock /ABS/state/relay.sock`.
These tools require actual protected caller metadata/hooks. Standalone OpenCode
root-tool qualification remains separate from the producer path.

## Native hosts, plugin and protected MCP proxy

The deployment's native owner owns the real harness adapter/supervisor. It must
be the native process's actual direct parent, retain the live native input
channel and create a canonical private owner socket before launching that
process. There is no `owner-supervisor` executable or invented owner CLI in this
Bridge bundle. A shell setting a locator does not implement the owner protocol.

For Codex, the adapter sets `CODEX_HOME=/ABS/state/codex` and
`BRIDGE_NATIVE_OWNER_SOCKET=/ABS/state/owners/codex.sock` in the actual Codex
0.164.0 process, retains its `app-server --listen stdio://` connection and
executes only real native input operations. Install genuine Bridge hook commands
`bridge-hook /ABS/state/native/c.sock codex` for the supported SessionStart,
PreToolUse, PostToolUse, Stop and SessionEnd events. Compose them with any hooks
the producer generates; do not fabricate hook payloads, call IDs or idle events.

For OpenCode, the adapter sets `OPENCODE_DB=/ABS/state/opencode/opencode.db` and
`BRIDGE_NATIVE_OWNER_SOCKET=/ABS/state/owners/opencode.sock` on the actual native
2.2.5 server process and retains its real session input API. Configure the plugin
with the directory containing the verified immutable `index.js` and
`package.json`, using the actual 2.2.5 `plugins` form:

```json
{
  "plugins": [{
    "package": "/ABS/bridge/plugins/opencode",
    "options": {
      "channel": "/ABS/state/native/c.sock",
      "hookCommand": "/ABS/bridge/bin/bridge-hook",
      "contextDirectory": "/ABS/state/mcp-context",
      "mcpServers": ["producer_mcp"]
    }
  }]
}
```

An individual configured JavaScript file is ignored by the 2.2.5 loader. Native
plugins initialize lazily: on the same live server/location initialize the agent
catalog, then inspect `plugin.list`; require `agent-bridge` with
`features.server=true` and `state.status=active`. This proves setup, not a model
call or wake. The plugin supports the exact inspected 2.0.28, 2.2.5, 2.3.0 and 2.6.6
contracts; unknown versions refuse. Its optional `inject` option is described in
[OpenCode context](configuration.md#opencode-context).

Set the `producer_mcp` native stdio server's command/arguments to:

```text
/ABS/bridge/bin/bridge-hook mcp-proxy /ABS/state/mcp-context producer_mcp /ABS/producer/bin/producer-mcp
```

The proxy preserves the MCP backend's direct native parent. Only that native
PID/UID/birth can submit protected ToolContext. Exact native session, tool name
and arguments must match; then the proxy supplies one
`ai.agent_bridge/toolCallID` alongside native `ai.opencode/sessionID`. Session-only,
mixed-host, conflicting, missing or reused context refuses without forwarding.
The plugin leaves original permission checks, arguments, output and errors intact.
Bridge's lifecycle observations are not a post-hook delivery claim.

## Owner wire contract and required receipts

The socket is `0600` inside a canonical same-user `0700` directory. A read-only
probe must accept connection/EOF without starting native input. A delivery has
one four-byte little-endian length plus one strict JSON object, at most 1 MiB.
The six request keys are `thread_id`, `call_id`, `text`, `native_pid`,
`native_start_time`, `wake_only:true`; text is the immutable manifest, at most
98304 bytes. Verify the exact native actor/incarnation and positive idleness
before one native effect. Do not answer permission requests for the agent.

The five required receipt keys are `call_id`, `state`, `protocol`, `native_id`,
`reason`. `accepted` requires the same call ID, protocol `codex_turn` or
`opencode_input`, a genuine native turn/input ID and `reason:null`.
`known_unsent` requires null protocol/native ID and an agreed bounded reason;
`unknown` retains possible effects and must never trigger an automatic replay.
See [the native owner contract](../crates/bridge-adapters/src/owner.rs) for exact
reason sets. One absolute 35-second exchange budget is not renewed by partial I/O.

### Active input

An owner that can also deliver into a running session sets
`BRIDGE_NATIVE_OWNER_FEATURES=active_v1` in the native process environment, beside
the locator. The value must be exactly `active_v1`; any other value counts as
absent, and an unreadable environment holds.

In the Linux system service only the worker of the recipient's account contacts
the owner. The contract is the same, with one difference in names: `source.producer`
is unique only within the publishing account. There `call_id` also holds that
account's UID: `agent-bridge-<uid>-<attempt>-<hash>`.

Two things change for such an owner:

- `wake_only:false` asks it to deliver now, whether the session is active or idle.
  Bridge sends it only for an urgent message. All other work keeps `wake_only:true`.
- `source` is added to both kinds of request:
  `{"producer":"...","event_id":"...","scope":"..."}`. `scope` is the event's
  delivery scope key, or `null` when it has none. A request that carries a batch of
  several events has no `source`. The values are correlation, not authority.

```json
{"thread_id":"s-1","call_id":"agent-bridge-7-0123456789abcdef","text":"...","native_pid":4242,"native_start_time":1760000000,"wake_only":false,"source":{"producer":"example-producer","event_id":"job-1/steer-1","scope":"job-1"}}
```

`accepted`, `known_unsent` and `unknown` keep their meaning; an accepted active
input may name the running turn. A Claude Code owner may answer `wake_only:false`
with the additional state `written`: it wrote the complete stdin frame and has no
native reply yet.

```json
{"call_id":"agent-bridge-7-0123456789abcdef","state":"written","protocol":"claude_input","native_id":null,"reason":null}
```

`reason` must be null; `protocol` and `native_id` may be null. Bridge stores
`written` in the existing `hook_emitted` tier with evidence that says "stdin frame
written". It proves neither acceptance nor context. The same state in reply to
`wake_only:true` or from another harness is an unusable receipt, so the outcome is
unknown.

While the session stays active, any `known_unsent` result of `wake_only:false`,
whatever its reason and including an unreachable owner socket, makes Bridge ask
again after 1 second, then after twice as long each time, up to 60 seconds. It
uses none of the event's retry budget, so `PostToolUse` or idle delivery can
still take the message.

### Supervised sessions

A harness that runs without Bridge hooks and without an owner locator in its
environment can still receive messages through its owner. The owner registers
the session itself, on the native channel. Nothing enters the harness: no hook,
tool, file or environment variable.

All messages are one JSON line. The owner first asks, before it starts a harness,
whether this Bridge can serve such a session:

```json
{"op":"session_offer","v":1,"harness":"Codex","producer_uid":1000,"producers":["example-producer"]}
```

`{"result":"ok"}` means yes. Every other answer means no; an earlier release
answers `refused` with `malformed channel request`. When the harness runs and its
session is known, the owner opens a connection and registers:

```json
{"op":"session_register","v":1,"harness":"Codex","session_id":"s-1","store":"/abs/codex-home","native_pid":4242,"native_start_time":1760000000,"owner_socket":"/abs/private/o.sock","features":["active_v1"],"producer_uid":1000,"producers":["example-producer"],"turn":"running"}
```

`harness` is `Codex`, `ClaudeCode` or `OpenCode`, or the id of a harness profile.
`features` holds the values of `BRIDGE_NATIVE_OWNER_FEATURES`. `turn` is `running`
or `idle`. After `{"result":"ok"}` the connection stays open and carries only
changes, which get no answer:

```json
{"op":"session_turn","turn":"idle"}
```

**Checks.** Registration needs what the owner route needs, taken from the
connected peer: the same user, the exact direct parent of the harness, a trusted
loaded executable. The harness must match an enabled profile with message
delivery, run its current executable and use the named private store. The socket
must be private and served by the same owner. Bridge repeats all of it before each
attempt and at each hand-off, so a registration is never authority by itself. A
session that belongs to another live harness, or to another store, is refused.

**Producers.** `producers` names the 1 to 8 publishers the session accepts, all of
the account `producer_uid`; the standalone daemon accepts only its own account.
Bridge refuses a new event of any other publisher before acceptance, as
`forbidden` with the reason `recipient_restricted`. It also
leaves other publishers out of every selection for the session, on the message
and on the hook path, which covers an event accepted while no registration
existed. Such an event stays queued under the address's ordinary rules: it can be
selected later if the session has Bridge hooks and no registration at that moment.

**State.** A registration lives in memory and belongs to its connection. End of
file, a malformed line or a Bridge restart removes it. While it exists it decides
the lifecycle, socket and features of the address; hooks of the same harness do
not change them. The inject capability is that of the harness's own hooks. Hook
bindings and their route journal stay as they are.

**Races.**

- *Turn state is late.* The owner checks its own state again before the native
  write and answers `not_idle` or `finished`. An urgent message is accepted in both
  states, so a late change only delays other work.
- *The owner reconnects before Bridge saw the old connection end.* The newer
  registration of the same harness replaces the older one, whose end then removes
  nothing.
- *A hook of the same harness renews the endpoint epoch.* The registration
  follows the new epoch, and a registration takes over the epoch of a live
  binding of its harness, so neither fences the other.
- *The registration ends or changes during an attempt.* The snapshot is compared
  again immediately before the first byte; a change is known-unsent.
- *Bridge restarts.* The owner registers again. Until then the session is
  unknown, or has only the binding of its own hooks. Events wait in custody.
- *A producer publishes before the registration or while Bridge restarts.* The
  event is accepted for an unknown recipient. Selection leaves an event of another
  producer out as long as a registration exists; see **Producers**.

Registrations do not use the serving slots of the channel. At most 256 exist at
once; a further one gets the typed `capacity_exhausted` refusal. In the Linux
system service the owner registers with the worker of its own account, and the
coordinator carries the producer list to every account's store.

### Owner identity

The current owner peer must be the native process's exact direct parent with
matching UID, birth and trusted loaded executable: the file at the owner's executable path
must be the very inode the process runs (a replaced file is refused until the owner is restarted),
owned by the registry user or root, not group- or other-writable, on a filesystem where the kernel
denies writes to a running executable (ext2/3/4, xfs, btrfs, tmpfs; judged by the mount of the
descriptor opened on `/proc/<pid>/exe`, so an overlay is refused). File timestamps and the wall
clock are not consulted. A socket bound by the
OpenCode plugin itself has the same PID as the native process and fails that
parent check. Although the actual SDK has `ctx.session.prompt`, this bundle does
not treat a same-process socket as a parent or claim a built-in OpenCode owner.
Without a real native owner, automatic wake is unavailable.

On Linux a missing confinement launcher disables only Codex's legacy queue helper.
A positively verified owner remains eligible. Managed Codex can also use its
protected live App Server control socket as described in the
[adapter delivery paths](../crates/bridge-adapters/README.md#delivery-paths).
Its kernel peer must be the exact attested harness, not an invented parent.
The ordinary route sends one native `turn/start`. An unloaded thread may first
be resumed only through the separately verified idle-end proof described above;
waiting, unknown and unproven states hold. Acceptance remains separate from model processing. Explicit MESSAGE
uses native idle or active input semantics; it does not claim an atomic idle-only
owner receipt. No qualified route holds before any native attempt. A present
malformed or stale owner locator never falls back. Do not create a fake
`sandbox-exec` or substitute an unconfining executable.

A qualification run must retain, for each real host, the exact bundle/source/config hashes,
genuine MCP metadata and corresponding lifecycle identity, one accepted producer event,
Bridge custody/attempt/owner receipt with its real native ID, and evidence that
the same native session made a new step and consumed the event marker. Collect a
missing-context/foreign-owner denial, replay denial and cleanup confirmation.
`native_accepted`, an active plugin, fixture receipt or successful build alone is
not context observation, model processing or an end-to-end PASS.
