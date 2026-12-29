# Native producer ingress v1

Contract ID: `bridge-producer-native-v1`, revision 3. Provider: the native
adapters. Consumers: the protocol/SDK and the core. Status: implemented, with
owned process and SQLite boundary controls. Native host qualification is recorded
separately in the [qualification matrix](../../../docs/qualification.md) and is not
claimed here. Related boundaries are the [wire contract](../../bridge-protocol/docs/wire-v1.md)
(`bridge-producer-wire-v1`) and the [core contract](../../bridge-core/docs/producer-core-v1.md)
(`bridge-producer-core-v1`). This document refines the producer onboarding sequence
in [Producer integration](../../../docs/producer-integration.md) and its detached
invocation transfer.

## Ownership and ingress

The adapter's existing private Unix channel accepts additive versioned producer
requests alongside unchanged hook/legacy attestation requests. Kernel peer PID
and UID are read before request processing. The protocol owns strict bounded
v1 decoding and response types; the adapter owns native verification, ephemeral
claims and audience assertions. The authoritative core owns authentication,
semantic fingerprints, stable scope IDs, routes, receipts and evidence-use
commit/reconciliation. The producer SDK parses native metadata into unverified
candidates only; it contains no registry/core/native dependency.

No producer names, tool-specific business handlers, operation types, argument
parsers or result schemas enter this boundary. The only tool-name classification
is supported native host MCP-call grammar. Payload meaning and local admission,
sandbox/access/source/generation checks remain with the producer.

The registry and custody locks never overlap; neither spans socket I/O. Serving
reuses warmed digest checks of the configured relay and audience
executables and current kernel process facts (harness executables get no digest
check: they are checked for owner, mode and unchanged-since-start process facts); it never hashes executable bytes under an
admission lock.

## Verified origin and claim

New registration requires one exact native MCP invocation or a registry-issued
sealed transfer of it. Direct metadata joins one protected fresh PreToolUse
record belonging to the same verified harness incarnation and binding epoch.
Mixed, ambiguous, foreign, stale, malformed and previously consumed evidence
refuse. Root and child remain distinct even when they share a session address.
An address, operation key, PID, cwd, environment, display name or model-authored
actor field is never evidence.

V1 additionally requires positive supported host MCP-call classification from
the protected hook's bounded tool_name. Known outer functions.exec, non-MCP and
missing/unqualified classifications refuse unsupported_host_path. Classification
recognizes native MCP grammar without a producer/server/tool allowlist. It does
not infer argument integrity or product permission. Legacy attest/seal behavior
is retained. Nested inner-call capability stays unsupported until a genuine
independent protected inner-call correlation has been qualified; an outer proof
cannot register several inner operations, nor even substitute for one inner call.

A reservation freezes the verified caller and its exact source observation into
an exclusive, non-clone claim. The source has one boot-qualified globally unique
evidence_use_key, carried unchanged through direct/sealed derivation. Existing
attest, seal and redemption operations respect the claim fence. Reserved records
and proofs cannot be evicted or reused; exhaustion refuses admission. A claim
is an internal verification fact, never a public bearer route or mutation right.

The core-owned trusted fact has these semantic fields:

| Field | Meaning |
| --- | --- |
| caller_address | Actual qualified canonical native address |
| native_actor_id, actor_role | Actual native root/child actor, independent of destination |
| destination | Frozen self/shared-session return address derived by adapter policy |
| observed_at_ms | Protected source observation, Unix milliseconds |
| endpoint_epoch | Exact native binding epoch at verification |
| harness_pid, harness_start_time | Exact verified kernel process incarnation |
| evidence_use_key | Unique identity of the source use, not a secret or native actor ID |
| evidence_expires_at_ms | Finite absolute source validity bound checked at durable commit |

For self policy a caller must be independently addressable. A shared-address
Claude child requires explicit granted shared_session policy; returning there
never grants root identity, root reads or product mutation permission. A Codex
child's own qualified thread remains its own address. Logical caller scope does
not contain PID, endpoint epoch, native call ID or daemon boot. Destination scope
may be equal for different callers without collapsing their authority.

## Registration coordinator

### OpenCode managed lifecycle

The first-party [lifecycle plugin](../plugins/opencode/index.js) targets OpenCode
2.0.28, 2.2.5, 2.3.0 and 2.6.6. Its native prompt and tool hooks observe actual session/call IDs; its
execution event subscription reports activity, terminal execution and deletion.
Session discovery starts `Unknown`; only a genuine terminal execution becomes
`Inactive`. Lost subscriptions and disposal invalidate readiness. Parent facts
come from `session.get`, never display labels or model arguments. The actual
process's absolute `OPENCODE_DB` parent identifies its private store.

With `inject = true` in the policy and the plugin's `inject` option, OpenCode
sessions receive context as described in [OpenCode context hooks](#opencode-context-hooks). A child
session never has the `message` capability, including a binding renewed from an
older one that had it (the capability is withdrawn at renewal). A child's own
`SessionEnd` retires its binding to `Unknown`, and a child `Stop` never makes it
`Inactive`; child wake stays unqualified. Root attestation is unchanged. The route journal records whether an OpenCode address
is a root or a child: a recorded root keeps `message` across a restart with no new
hook, while a recorded child, or a row written by an earlier build without that fact, is
restored with `message` withheld until the address's own next hook (a root then regains
it; a child does not). An earlier build refuses a journal that holds the new field. Under
sustained native-feed overload the plugin drops observations, queues one
invalidation that makes every retained session `Unknown`, and accepts nothing
until it has run, so a later `Stop` cannot restore readiness it invalidated.
A message
uses the existing live launcher's exact direct-parent owner route with protocol
`opencode_input`. Bridge neither guesses an HTTP endpoint nor starts a second
scheduler. Correlated owner admission is native acceptance, not processing;
uncertain outcomes retain their original identity without resend or fallback.

The optional SDK metadata candidate requires both `ai.opencode/sessionID` and
`ai.agent_bridge/toolCallID`. The second field belongs to the trusted first-party
plugin contract: stock OpenCode MCP metadata supplies only the session ID and
is insufficient. Managed component ABI 2 (`native-context`) wraps the original
permission-checked MCP executor and keeps its backend persistent. A private stdio
transport worker accepts actual ToolContext from only the frontend's kernel-verified
direct native parent PID, user and process incarnation. The bootstrap waits for a
private socket-pair readiness handshake and execs the original backend in place,
so the frontend remains the native harness's direct child. The worker validates
its private transport peer against that frontend parent; it neither adds an
ancestor nor needs a new registry intermediate allowlist. Per-server admission is bounded and
serialized; exactly matching session, method and arguments receive the call ID
once, before a possible backend write. Discovery and original results pass through.
Missing or mismatched context is not forwarded; an already forwarded invocation
remains uncertain and must never be replayed. Failed cleanup blocks further calls.
Neither model arguments nor sibling processes can supply this context. The SDK
parser, protected hook join and actor/audience checks are unchanged; no new caller
authority is minted. A launcher must seal the matching component and proxy binary.
OpenCode exposes MCP tool IDs as `<namespace>_<name>`. The component maps only
actual configured native MCP definitions to Bridge's normalized `mcp__server__tool`
hook classification; it never guesses MCP origin from an arbitrary name prefix.
Actual native session and call IDs stay unchanged.
Parsing these fields grants no authority. Standalone OpenCode
root MCP registration and child message wake are unqualified.

Synthetic plugin checks run with `node --expose-gc --test
crates/bridge-adapters/plugins/opencode/index.test.js`; they use no native host.
Native wake qualification remains a separate manual check.

1. Decode/validate v1 and authenticate via core's shared ProducerAuthorizer.
   Core/adapters use one immutable per-boot policy; no second credential or grant
   store lives in the registry.
2. Ask core registration_replay for the authenticated request identity and
   normalized intent before spending or claiming native evidence.
3. An exact committed request recovers its historical receipt even if supplied
   evidence is consumed, expired or lost. It never fabricates current authority
   or refreshes an assertion. If available nonconsuming evidence positively
   proves a different current origin, return conflict. Missing evidence does
   not become either freshness or proof of a different origin.
4. A new request always requires fresh evidence, including a request addressing
   an existing operation. Preflight constraints and optional assertion-capacity
   reservations occur before claiming evidence.
5. Reserve evidence under the registry lock, release that lock, then submit the
   trusted fact to core register_call under custody. Core authenticates again
   and atomically commits route, registration receipt and unique source-use fact.
   Commit-time clock capture occurs inside the custody transaction, not before
   waiting for its lock; an expired proof cannot gain validity while queued.
6. A proven committed result finalizes the claim. A proven not_committed result
   releases it. Unknown commit outcome pins the claim until authoritative
   receipt/use reconciliation; absence of a visible record is not proof that an
   in-flight operation cannot still commit.
7. Produce RegistrationResult from the durable receipt and actual evidence/cache
   state. A route commit remains committed even if requested assertion issuance
   subsequently loses freshness or capacity; assertion may be absent. Only an
   actually active issued assertion permits fresh_assertion_available. Detached
   consumers must require it before their own admission.

Core's agreed internal calls are authenticate, registration_replay,
register_call and registration_evidence_committed. Reconciliation returns
receipt and claim status NotVisible, CommittedToRequest or CommittedElsewhere.
The last is converted to a non-disclosing duplicate-evidence conflict on wire;
NotVisible never authorizes claim release by itself. Method/type spelling is
owned by the related canonical protocol/core definitions, not a parallel schema.

## Detached backend assertion

An optional generic audience configuration maps opaque audience name to an
authenticated producer identity and exact qualified backend executable path/SHA.
It is deployment configuration, never a producer-specific implementation branch.
The adapter verifies kernel UID, loaded executable identity and process incarnation
using existing warmed verification. Credentials authenticate through core first.
A copied model assertion reference without matching authenticated audience/peer
cannot consume or disclose invocation facts.

The bounded ephemeral cache binds producer, audience, invocation_key, original
native call/actor/caller and destination scopes, observation/expiry, issuer boot,
and endpoint/incarnation revocation fence. The trusted frontend supplies one
opaque invocation_key and forwards it with its exact RPC. The backend validates
that linkage locally; Bridge does not parse RPC arguments or claim their integrity.
Expiry is at most 30 seconds from issuance and never extends the source validity.

ConsumeAssertionParams requires the assertion key and the exact forwarded invocation_key.
The service matches invocation_key before spending; a mismatch refuses.
Consumption spends the separate assertion once. Exact same consumer, request
identity and intention recover only the original result/expiry; they never admit
a second job or renew authority. Expired, revoked, wrong-audience/invocation and
new-consumer attempts explicitly refuse. Current/historical consumption outcomes
are distinguished. The issuer keeps a consumed assertion for ten minutes after its
expiry and then reuses its slot; a later retry is refused as `needs_new_attestation`. Historical receipt recovery is not fresh admission authority.
The producer remains responsible for domain idempotency and its local admission.

Bridge restart loses all ephemeral assertions and uncommitted source evidence;
committed route receipts survive but cannot reconstruct fresh assertions. Binding
renewal, retirement or incarnation loss revokes affected unconsumed assertions.
No credentials, raw proof strings or assertion keys enter ordinary Debug/log output.

## Capabilities and acceptance controls

Authenticated capabilities disclose only the producer's permitted boundary.
Native host/build/digest facts are not advertised (the list is empty: no harness
build is predeclared), so a consumer never reads a fake build. Harness-policy
support is distinct from recorded native qualification. `host_observations` is
advertised only for an explicitly enabled producer grant on this adapter endpoint.

`observe_recipient` and `resolve_recipient` implement the
[exact native reads](../../bridge-protocol/docs/wire-v1.md#exact-native-reads).
Both require recipient and native namespace permission before binding or process
lookup. The latter derives the one address from configured host id, harness policy
namespace and requested native session, then compares expected store/PID/start
seconds with the existing protected nonretired binding. Both check current UID,
executable, private canonical store and actual process environment outside the
registry lock, then compare the entire binding and policy under the lock last.
No lookup starts executable digest refresh, spends a proof, writes a journal or
custody, creates a binding or invokes a carrier. Missing or changed facts return
unavailable without private expected facts in errors or results. This seconds-based
process check is not caller authentication or a stronger birth/ownership proof.

Decisive owned-process controls: direct/sealed reservation exclusivity versus
legacy consumers; exact registration replay before evidence; same operation/new
request needs fresh same-origin; precommit and postcommit restart; commit/ack loss
and global evidence-use conflict; root/child/shared-address isolation; wrong
backend audience/invocation; consumption expiry/retry/issuer boot/endpoint renewal;
outer-wrapper/missing native MCP classification refusal; frame limits/redaction;
and unchanged existing native message/inject behavior. Controls include a meaningful
ownership/fence mutation that fails, restoration and successful control rerun.
Actual native host qualification is separate, observed evidence (see the qualification matrix), not inferred
from a fixture, cache or queue acceptance.

## Consumer integration and owned probe

Registration and consumption use the existing configured adapter channel;
publication/status/close/retirement use the core socket. Native capabilities are
queried on the adapter endpoint and augment the same shared core policy. The
standalone SDK/protocol contain no adapter dependency. NDJSON framing appends
one LF around codec bodies; codec bodies themselves contain no delimiter.

Optional TOML `adapters.audiences` entries have opaque `name`, authenticated
`producer`, and `executable = { path = <absolute backend>, sha256 = <64 hex> }`.
The corresponding core producer policy explicitly grants the audience name.
Do not share a backend credential or executable qualification with an untrusted
frontend; this deployment trust declaration is not product permission. Missing
configuration, wrong peer/executable/producer/invocation or expired/revoked assertion
refuses before a new consume effect. Consumed receipts remain bounded per boot;
exhaustion refuses new assertion capacity rather than dropping their identities.

The Bridge-owned qualification binary supports:
`bridge-fixture universal-mcp <adapter> <core> <token-file> <evidence-file> <config-file>`.
Runtime configuration contains only `tool_name`, `request_id`, `operation_key`,
`event_id`, `kind`, `payload_file`, and `mode`. Choose opaque names independently of
the build under test. The probe preserves actual framework `_meta`, registers using
the public wire, publishes the hidden payload through its route and returns
receipt facts only. It reuses the existing MCP loop, bounded sender and private
credential reader; there is no producer-specific transport or framework.

Owned public controls cover direct/sealed registration, immutable replay and
fresh same-origin reuse, child/shared-address isolation, old attestor exclusion
while an actual commit is paused, deliberately lost response acknowledgment,
nonconsuming foreign-origin refusal, wrapper/missing/mixed host evidence,
unsupported operation/version refusal, original assertion expiry, audience/RPC
linkage, endpoint renewal and issuer boot loss. Existing native message/inject
regression remains covered. Controlled implementation mutations must fail these
public checks and restoration must pass again.

## OpenCode context hooks

OpenCode has no hook commands. Bridge's plugin starts `bridge-hook <channel>
opencode [--pull-gen <G>]` at two native points, waits for it, and is the only code
that writes the reply into the session:

| Native point | Bridge event | Where the context goes |
|---|---|---|
| `ctx.tool.hook('execute.after')`, completed calls | `PostToolUse` | after the call's own result, in its last text part |
| `ctx.session.hook('prompt')` | `UserPromptSubmit` | an inline text file attached to the prompt; the prompt text stays byte-identical |

The reply has the form of the other harnesses (`hookSpecificOutput.additionalContext`).
Printing it proves nothing here, so the exchange has one more step. The hook reads
one line of JSON from stdin, prints and flushes a context reply, and reads the next
line. Only the exact line `applied`, which the plugin writes after it changed the
result or prompt, makes the hook send `flushed`. Any other line, end of input, or a
hook killed at the plugin's `timeoutMs` leaves the outcome unknown, and the context
is not repeated. A plugin that ignores replies therefore never confirms one.

`timeoutMs` is a hard bound: the plugin releases the call at that moment and kills the
hook with `SIGKILL`, also when the hook ignores signals or its output stays open. A
hook that cannot be started at all counts as no context. A producer may outlive a
killed hook; what it had already taken from its own store for that call is lost.
An older `bridge-hook` reads its input to the end and so runs into the bound on every
call: install the new hook before enabling `inject`.

Not supported, because OpenCode 2.3.0 and 2.6.6 only announce them and offer nothing
a plugin can change: session start, resume and the time after a compaction. A pull
configuration that names `SessionStart` or `PreToolUse` for `opencode` is refused.
Bridge never replaces them with a separate message. A finished compaction of a root
session still starts a new context generation, so producers can repeat their context
at the next prompt or tool.

Failed calls get no context. Calls nested in OpenCode's code mode return to a
program, not to the model, so they are skipped; the outer `execute` call is served.

## Opt-in Pull hook exchange

`bridge-hook <channel> <harness> --pull-gen <G>` offers [Pull v1](../../bridge-protocol/docs/pull-v1.md)
with the decimal hook-set generation `G`; without the flag, or with a missing or
malformed value, the hook line and every reply are handled exactly as before. Claude
Code, Codex and OpenCode offer Pull; profile-only harnesses do not. The hook first verifies the channel as for every
hook (private directory, listener of the same user). A daemon without Pull, or
without a plan for the event, answers the offer like any hook, also when a waiting
message takes a [Push turn](../../../docs/configuration.md#push-turn); a hook token still
answers an unplanned `PreToolUse` only. Daemon configuration is described in
[Opt-in Pull](../../../docs/configuration.md#opt-in-pull).

When the daemon answers with a `pull_plan`, the hook checks it against its own
event before it starts anything and refuses the whole plan (nothing runs, nothing
is sent, the connection closes) unless: it names one to five distinct producers
within the plan deadline (1–60000 ms); each request is valid, carries an empty
`native`, the `request_id` `<event_key>:<producer>`, the payload's own pull event
(`SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse`; tool events
need their `tool_use_id`) and source, this harness, and the same mode and actor
as the others; a child-marked payload is planned only for the `child` role; search
tool selectors (`tool_match:`/`tool_input.` for a Claude Code root,
`search_match:`/`search_input.` for Codex and children) match this harness,
role, tool and call, as described in
[the search projection rules](../../../docs/configuration.md#opt-in-search_v1-tool-projection); and
each command has 1–32 arguments of at most 1024 bytes. A plan the hook did not
offer for is never run. The hook then copies only the planned string selectors
from its own payload into each request; `prompt` and raw `tool_input` or
`tool_response` are never copied. The only additions are the opt-in reserved
projections below, each for one matched producer.

Producers run in parallel, at most five, directly (never through a shell), as the
hook's user with its environment and working directory, each in its own process
group with stderr discarded. `argv[0]` must again pass the daemon's trust check
(absolute, canonical, owned by the user or root, not group- or world-writable,
neither setuid nor setgid) immediately before it starts. Each producer gets one
request line and end of input and must write one reply line and exit
successfully within its request deadline; the hook counts the plan deadline
from the unreported start of its offer—the first attempt's start, or the end of
a retried offer's reported `spent_ms`—cuts each request deadline to the whole
milliseconds left, and starts no producer only when no whole millisecond
remains, reporting every producer timed out at once with zero elapsed; the
daemon's 100 ms floor bounds planning, not the plan. A run whose reply is not
complete and whose producer has
not exited by then, or whose output is oversized, is killed with its whole process
group and reaped; only a reply valid for its own request from a successful exit is
reported, every other run as a closed failure class. The hook then sends its `pull_complete` with one result per planned
producer on the same connection and handles the following `ok`, `inject` (print,
flush, `flushed`) or refusal exactly as an ordinary hook reply. A plan is never
retried, and one producer's request or reply never reaches another producer.

After replying `inject`, while waiting for `Flushed`, the daemon consumes at
most two byte-identical repeats of the accepted `pull_complete` line including
its trailing LF on the same connection. Repeats produce no output, no second
drain, no cookie change and no confirmation-deadline reset; all share the
original absolute confirmation deadline. A third repeat, a foreign or
conflicting completion, a mismatched `Flushed`, EOF or timeout leaves submitted
frames unconfirmed (`OutcomeUnknown`) and commits no delivered-item cookie; an
`empty` update already committed at assembly remains. There is no confirmation
slot after `ok`, and a `pull_complete` on a fresh connection with no plan is
refused. Wire shapes are unchanged; this is not retry advice or a durable replay
path.

### Run receipt projection (`run_bind_v1`)

A root Claude Code or Codex `PostToolUse` producer configured with
`tool_projection = "run_bind_v1"` receives one compact Agent Run admission
receipt as `native.tool_response`; the exact opt-in tools, fields, TOML and
currently recognized receipt shapes are in
[the configuration rules](../../../docs/configuration.md#opt-in-run_bind_v1-receipt-projection).
The initial hook frame carries only registry selectors and never raw
`tool_input`, `tool_response`, MCP text or receipt values. The hook alone
projects the receipt from its own payload and sends it only to the one matched
producer; the plan names only `tool_match:<tool>` and
`tool_response.run_bind_v1`, the daemon never parses, stores or logs the
receipt, and other producers receive none of it. Machine success wrappers
include direct content-block arrays, MCP result objects, raw structured
objects, and Codex JSON-encoded complete MCP result strings with `content` or
`structuredContent`; human text is ignored and agreeing mirrors are accepted.
Conflicting mirrors, failed or uncertain envelopes, and malformed, empty or
oversized batches give no receipt whole while the event proceeds and the
matched producer runs with its ordinary call selectors (an inexact
`start_batch` entry is marked at its position). Duplicate handling differs by
size: within the ordinary 64 KiB input limit, duplicate native hook keys
suppress only the projected receipt and the matched producer still runs with
its ordinary call selectors; above 64 KiB, duplicate native keys are rejected
by strict decoding before exchange, so the event is refused and nothing runs.
A plan with wrong fields, tool, host, role, child marker, session or call id
is refused whole, and a hook predating the projection refuses it too, so
nothing runs and queued push waits.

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

For Pull, input limits are layered: ordinary native hook input is capped at 64 KiB.
Apart from the Codex tool events above, only an opted-in Claude Code or Codex
hook with a valid `--pull-gen <G>` accepts input over 64 KiB, up to 1 MiB, as a
strict duplicate-free JSON object for a primary Run receipt event (`PostToolUse`, one
exact Run start tool, nonblank string `tool_use_id`, absent/null child
markers). Expanded events additionally preflight their serialized
registry-only admission frame, with the largest retry `spent_ms` metadata and
trailing LF, to at most 64 KiB; ordinary events keep only the 64 KiB input cap
and may exceed 64 KiB on the wire when registry fields alone fill the input.
Codex serialized result strings decode up to 1 MiB, text mirrors parse up to
4096 bytes, batches hold 1–20 jobs, and the normalized receipt is at most 2048
bytes; provider Pull request/reply bounds are unchanged (request at most
512 KiB, reply at most 256 KiB). Bridge alone delivers proactive context; Run
owns binding and confirmation. The existing `agent-run hook bind --quiet`
remains an independent binding-only fallback (no context output, `{}` on
stdout, existing failure status) and shares one binding with Pull in either
order; `agent-run hook bridge-pull` refuses OpenCode and `--quiet`. Synthetic
checks passed for an 80 KiB eligible Run input and contradictory batch refusal;
no live qualification, activation, or full parity is claimed.

## Native-owner busy delivery fences

The owner-routed Codex, Claude Code and OpenCode message carriers hold a
positively non-idle recipient before reserving work. An owner endpoint or idle
state change proven before native input is a deferred known-unsent outcome.
After writing the owner request, only a correlated strictly closed receipt with
state `known_unsent`, null protocol/native-id and reason `not_idle`,
`awaiting_input` or `capacity` permits this zero-effect deferral. Other valid
known-unsent reasons keep ordinary bounded retries. Missing, malformed,
uncorrelated and unknown receipts remain outcome-unknown, with no resend and no
alternate route. These delivery outcomes grant no producer caller authority and
never answer native permission or input requests.

## Linux candidate route availability

The Linux ARM64 candidate resolves existing configured intermediate executable
aliases before comparing them with kernel process paths (for example Debian's
`/bin/sh` resolves to `/usr/bin/dash`). This preserves the operator's selected
executable; it adds no inferred ancestor, UID, store or harness permission.
A missing Codex confinement launcher disables only the legacy helper selection.
Native owners still require exact direct-parent kernel identity, trusted unchanged
executable, canonical private socket and positively idle recipient. An absent or
unprovable owner cannot activate that path or fall back through an unavailable
helper. Source/process fixtures and real native-model qualification remain distinct.

### Process replacement

A verified hook can renew an address in its original private store after the old
process exits. On Linux a zombie leader proves exit only when its task
directory contains that leader alone. An unreadable identity keeps the ownership fence.
New ordinary Linux bindings record the boot UUID and birth tick. Restored
seconds-only rows stay fenced until a verified same-session hook establishes continuity.
An ended Codex or Claude row is retained after restart as a fenced candidate.
Renewing ordinary authority requires a verified hook. A managed predecessor still requires managed ancestry on renewal.
Older binaries reject
journal rows containing the new birth tick or discovery marker.

With experimental `[adapters].native_discovery = true`, the Linux pending-message
sweep also probes an ended binding's native route.
Failed probes for the same address and epoch are limited to one per 30 seconds.
A verified live replacement is rechecked at intervals of at least 10 seconds.
Native writes still require fresh peer and route verification. Linux opens the
socket inode with `O_PATH` and connects through that descriptor. Its immutable
filesystem birth time must follow the verified peer’s kernel birth tick, which
must precede the connection. Missing birth time, incomplete clock history
(including a peer that predates Bridge) or an ambiguous ordering holds the
socket route with `native socket birth or peer continuity unverified`. A
verified hook can still renew the session through the hook channel.
Codex requires a verified control-socket peer in the original store that
reports the exact thread loaded. Claude requires one fresh interactive session
descriptor and its matching private inbox peer. A successful probe journals a
new MESSAGE-only epoch. Caller and inject authority require the successor's
own verified hook. The existing one-shot Desktop gateway operates with either
setting and requires its own unspent transcript proof. An inherited listener across a backward clock step cannot be
qualified by socket birth alone. The Claude uniqueness scan can race with handoff.
Ordinary expiry and uncertain-attempt fences continue to apply during recovery.
