# Pull v1 — producer context exchange

Contract: `bridge.pull.v1`, revision 1, opt-in. Provider: `bridge-protocol` (DTOs, strict codec and the std-only `serve_once`/`serve_stdio` helpers in `bridge_protocol::pull`), re-exported by `bridge-sdk` as `bridge_sdk::pull`. Consumers: producers that answer one native hook event with context items, and the Bridge hook that asks them for one on `bridge-hook <channel> <harness> --pull-gen <G>` (Claude Code, Codex and OpenCode only). The standalone `bridge-native-daemon` plans Pull when its trusted `[pull]` configuration exists and the hook offers a listed deliver or shadow generation; Linux `--system` account workers load the same optional `[pull]` configuration, in both modes, after UID drop, and plan only while the worker is active and connected and for an authenticated eligible hook with a listed generation, over the existing wire and coordinator IPC. See [Opt-in Pull configuration](../../../docs/configuration.md#opt-in-pull), [Linux system service](../../../docs/configuration.md#linux-system-service), and the [native pull hook exchange](../../bridge-adapters/docs/producer-native-v1.md#opt-in-pull-hook-exchange). Pull is not a tool interface and claims no parity with native tools or MCP; it only adds bounded text items to an existing hook reply. The push API of the [wire v1 contract](wire-v1.md) is unchanged and independent.

Bridge alone delivers context. A pull producer only answers the request it receives on stdin; it never writes into a native session itself and has no fallback route.

## Deployment

- Pull is implemented by the standalone daemon and by Linux `--system` account workers, in both modes and off by default. `[pull]` accepts only `config = "<absolute canonical path>"`; the file, every enabled producer `argv[0]` and their ancestor directories must be owned by the daemon or account user or root and not group- or world-writable, the file is at most 256 KiB, and an invalid or untrusted file stops the standalone daemon before serving (`pull_config_invalid`) or turns Pull off for that system account while Push keeps running. System mode loads the file after UID drop; absent `[pull]` leaves system behavior unchanged, and `[[producer_ingress]]` remains refused. The hook also refuses a setuid or setgid producer executable immediately before starting it.
- A hook opts in per command with `--pull-gen <G>`. `G` is a decimal `u64`; a missing or malformed value is ignored with a stderr notice and runs the plain hook. Only Claude Code, Codex and OpenCode offer Pull; without a plan or without `--pull-gen` the hook behaves exactly as before.
- Limits: `version = 1`; at most 16 distinct, disjoint deliver generations and 16 shadow generations; `budget_bytes` 1–24576 (default 24576); at most 16 producers; at most 5 enabled producers configured for one harness/event with `max_bytes` summing to at most `budget_bytes`; producer `deadline_ms` 1–60000, capped by the host hook timeout minus 1500 ms and by 60000 ms; for a system account, a root `UserPromptSubmit` or `PostToolUse` leaves a further 3250 ms for the coordinator's Push drain. One reply to Claude Code or Codex holds at most 10,000 bytes of items, separators and Push together; a producer that does not fit is dropped whole (see [Hook context limit](../../../docs/configuration.md#hook-context-limit)). So that items cannot hold Push back for good, one hook in four can go to a waiting message without starting any producer; it is chosen only where every producer offers undelivered text again (see [Push turn](../../../docs/configuration.md#push-turn)). Deliver and shadow keep separate bounded in-memory histories: each mode has at most 64 waiting plans, 1024 addresses and 4096 remembered tool calls, with its own counters. Deliver cookies are stored in the daemon's database, at most 64 per address (actors times producers, cleared ones included) and 4096 in total; child-actor rows of an address are evicted before its root's, and the cookies of an ended session stay until a bound evicts them.
- Configuring `[pull]` or adding `--pull-gen <G>` neither installs nor activates hooks in working applications, and Bridge performs no producer activation or enrollment. Installation remains an explicit separate operator step. The full configuration table and option bounds are in [Opt-in Pull configuration](../../../docs/configuration.md#opt-in-pull).

## Authority and side effects

- The request carries no credential, grant or caller authority. Decoding a request never creates authority, and a producer must not derive permissions from any request field. `actor` identifies the recipient session; it does not authenticate it.
- `mode` is `deliver` or `shadow`. In `shadow` the producer answers exactly as it would for `deliver` but performs no side effect: no writes, binds, notifications or state changes.
- `native` contains only the fields Bridge projects from the producer's configured allowlist; every other native field is withheld. The top-level `prompt` field is never projected, and the codec rejects a request that carries it. Nested values (for example inside `tool_input`) are opaque native JSON that the producer parses with its own existing parsers.

## Exchange

1. The hook starts the producer, writes exactly one request line (frame plus one LF) to its stdin and then **closes stdin**. `serve_once` reads until EOF and would otherwise wait.
2. The producer writes exactly one reply line to stdout and exits. The reply must end with exactly one LF and have no bytes after it; a missing final LF, trailing bytes or a second line is an invalid reply. `deadline_ms` is its time budget, and the producer must exit with status 0 within it; stderr is discarded, never captured.
3. Frames are single UTF-8 JSON objects without raw CR or LF, without trailing data, and without duplicate keys at any depth (the same strict framing as wire v1). Errors carry only static field names and reasons, never input text.
4. No line, an invalid line, a mismatched `request_id`, a nonzero exit or signal, or a missed deadline is a failed pull: nothing is delivered and the stored cookie is unchanged. The hook kills the timed-out producer's whole process group and reaps it; no producer run is retried. A producer that cannot answer writes `status: "unavailable"` instead.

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

## Request

| Field | Contract |
|---|---|
| `protocol` | Exactly `"bridge.pull.v1"`. |
| `request_id` | Correlation identity echoed by the reply; 1–256 bytes, no control characters. |
| `mode` | `"deliver"` or `"shadow"`. |
| `deadline_ms` | Integer 1–60000. |
| `max_bytes` | Integer 1–65536; ceiling on the total UTF-8 bytes of all reply item texts. |
| `event` | `{name, source?}`: native hook event name and optional source, each 1–64 bytes without control characters. |
| `actor` | `{address, harness, role, context_gen}`: canonical four-component native address as in [wire v1](wire-v1.md#scalar-values-canonicalization-and-secrets) (uppercase escapes, re-encoding unchanged); `harness` equals the address harness component; `role` 1–64 bytes without control characters; `context_gen` integer 0–i64::MAX. |
| `last_delivered` | Optional `{cookie?, same_context}`; omitted for `shadow` mode. `cookie` is the producer's stored cookie (absent or `null`: none stored). `same_context` is true iff Bridge holds a stored cookie committed in the actor's current epoch and `context_gen`; false when no cookie is stored or the last committed cookie belongs to an earlier epoch or generation. |
| `native` | Object of at most 32 projected keys, each 1–64 bytes without control characters; values are opaque JSON. |

Unknown request fields are ignored at every object level, so Bridge can extend the request additively. Missing required fields and invalid known fields are rejected. The request frame is at most 524288 bytes.

## Reply

| Field | Contract |
|---|---|
| `protocol` | Exactly `"bridge.pull.v1"`. |
| `request_id` | Exactly the request's `request_id`. |
| `status` | `"ok"`, `"empty"` or `"unavailable"`. |
| `items` | Optional array (absent means none) of `{kind, text}`. `kind` is 1–64 bytes of `[a-z0-9._-]` starting with a letter. `text` is nonempty, permits tab, LF and CR, and rejects every other control character (C0, DEL, C1). |
| `cookie` | Optional: absent keeps, a string replaces, `null` clears the stored cookie. A string is 1–2048 bytes without control characters. |
| `diag` | Required `{code, ms, <counter>...}`: `code` matches `[a-z_]{1,32}`, `ms` is the producer's handling time, and at most 4 further keys matching `[a-z_]{1,32}` carry integer counters 0–i64::MAX. |

Status combinations:

| `status` | `items` | `cookie` |
|---|---|---|
| `ok` | 1–4 | absent, string or `null` |
| `empty` | none | absent, string or `null` |
| `unavailable` | none | absent only |

The total item text is at most the request's `max_bytes` (and never more than 65536 bytes); oversize is refused, never truncated. Unknown fields in the reply, its items or with a non-integer value in `diag` are rejected. The reply frame is at most 262144 bytes.

## Cookie commit, epoch and context generation

Cookie persistence is Bridge's decision, not the producer's; the standalone daemon and every system account worker, over its own account database, implement these rules. Deliver cookies survive a daemon restart, but `same_context` is `false` for each of them until a new commit: every start of a deliver-enabled daemon opens a new run, and each context generation carries it, so `context_gen` never repeats across restarts (a database restored from a backup can repeat older values). Bridge does not persist the context generation itself, because a compaction while the daemon is down leaves no trace. Deliver and shadow keep separate bounded in-memory histories, so context generations, deduplication, waiting plans and counters can differ between modes and are forgotten on restart; shadow requests omit `last_delivered`, deliver no Pull items and write no Pull cookies, also in the Linux system service. Ordinary hook admission and Push can still write their usual state.

- Bridge commits a cookie update only when the producer exits with status 0 within `deadline_ms` and the reply is valid. Producer stderr is discarded.
- For `ok`, a producer's items are delivered whole or dropped whole if they do not fit the event budget, and the commit happens only after the authenticated hook reports `Flushed` on the channel for the exact reply envelope that carried all of that producer's items. `Flushed` is the hook's confirmation that it wrote the matching stdout envelope, flushed it and sent its digest, which the daemon compares with the reply envelope it generated. It is hook submission only and never establishes host context observation, model visibility or application processing.
- For `empty`, there are no items and the commit happens immediately once the reply is valid and the exit requirement above holds, while the binding epoch is unchanged.
- `unavailable`, `shadow` mode, a missing, stale, revoked or late reply, a nonzero exit or signal, a killed or timed-out producer, an oversized reply, a producer dropped by the budget or any error never commits a cookie update.
- The commit is a compare-and-swap on the binding epoch, the address's context generation and the stored cookie version read at planning; it applies only while all three still match. A cookie that cannot be read plans as absent and one that cannot be written stays as it was, so the producer answers again later.
- A producer's cookie is the only producer text Bridge stores. Bridge stores no prompt, item text, working directory or tool input; content a producer puts into its own cookie is outside Bridge's control, so producers must not. A root `SessionStart` of any source starts a new context generation for its address, so earlier cookies report `same_context: false`.
- `cookie` absent retains the stored cookie without refreshing its epoch or generation; `null` clears it; a string replaces it, recorded in the current actor epoch and generation.

## Normative examples

Request after a compaction (Session start with source `compact`):

```json
{"protocol":"bridge.pull.v1","request_id":"ev-0001:producer-a","mode":"deliver","deadline_ms":2500,"max_bytes":16384,"event":{"name":"SessionStart","source":"compact"},"actor":{"address":"local/codex/store-a/session-1","harness":"codex","role":"root","context_gen":7},"last_delivered":{"cookie":"{\"producer-a\":\"3c3013bc\"}","same_context":false},"native":{"session_id":"session-1","hook_event_name":"SessionStart","source":"compact","cwd":"/work/project","transcript_path":"/work/native/rollout-1.jsonl"}}
```

Replies:

```json
{"protocol":"bridge.pull.v1","request_id":"ev-0001:producer-a","status":"ok","items":[{"kind":"memory.brief","text":"Project brief ..."},{"kind":"memory.restore","text":"Restore evidence: ..."}],"cookie":"{\"producer-a\":\"3c3013bc\"}","diag":{"code":"ok","ms":412}}
{"protocol":"bridge.pull.v1","request_id":"ev-0002:producer-b","status":"empty","diag":{"code":"unchanged","ms":31}}
{"protocol":"bridge.pull.v1","request_id":"ev-0002:producer-b","status":"ok","items":[{"kind":"quota.unavailable","text":"Quota unavailable since 14:05Z"}],"cookie":"u","diag":{"code":"ok","ms":12}}
{"protocol":"bridge.pull.v1","request_id":"ev-0003:producer-c","status":"ok","items":[{"kind":"run.bind","text":"producer-c: agent ag-1 is bound"}],"diag":{"code":"bound","ms":840,"bound":1,"errors":0}}
{"protocol":"bridge.pull.v1","request_id":"ev-0001:producer-a","status":"unavailable","diag":{"code":"service_down","ms":2400}}
```

The second reply keeps the stored cookie (key absent). The third reply follows a request whose `last_delivered` was `{"cookie":"q:9f2a","same_context":false}`: the producer re-delivers after the context epoch or generation changed and replaces the cookie.

## Rust API

`bridge_protocol::pull` exports the DTOs `PullRequestV1`, `PullReplyV1`, `PullProtocol`, `PullMode`, `PullEvent`, `PullActor`, `PullLastDelivered`, `PullCookie`, `PullCookieUpdate` (`Keep`, `Replace`, `Clear`), `PullStatus`, `PullItem` and `PullDiag`; the bounds as `MAX_PULL_*` constants plus `PULL_DEADLINE_EXIT_CODE` (`124`); and `decode_pull_request`, `encode_pull_request`, `decode_pull_reply` (validates the binding to the request) and `encode_pull_reply`. Frames passed to and returned by the codec exclude the final LF. `Debug` output of requests, replies, items and cookies redacts item text, cookies, `native` and the actor address.

A producer serves one event with std I/O only:

```rust,no_run
use bridge_protocol::pull::{PullAnswer, PullItem, PullMode, serve_stdio};

let result = serve_stdio(|request| {
    if request.mode == PullMode::Shadow {
        // Compute the same answer without any side effect.
    }
    match PullItem::new("example.note", "synthetic context") {
        Ok(item) => PullAnswer::ok(vec![item], "ok"),
        Err(_) => PullAnswer::unavailable("invalid_item"),
    }
});
std::process::exit(if result.is_ok() { 0 } else { 1 });
```

A producer must keep its own deadline, as `serve_stdio` does, and must not start background children: if the host kills the hook, or a child outlives a producer that answered, Bridge does not stop them.

`serve_once(input, output, handler)` is the same helper over any `Read`/`Write` pair for tests. It reads to EOF (one frame plus one optional LF; reading stops once the input exceeds the frame bound), calls the handler once, sets `diag.ms` to the elapsed time, validates the reply against the request and writes one LF-terminated line. It never enforces `deadline_ms` and never terminates the process. `serve_stdio(handler)` is the dedicated-process form over locked stdin/stdout: a watchdog holds a wall-clock deadline of `MAX_PULL_DEADLINE_MS` while the request is read and then the request's `deadline_ms`. If the deadline passes before the reply write starts, the process exits immediately with `PULL_DEADLINE_EXIT_CODE` (`124`) and writes nothing; if it passes during a started write, it exits the same way and stdout may hold a truncated line without its final LF, which is not a valid reply. Both helpers neither commit cookies nor talk to a daemon. On `PullServeError::Read` or `InvalidRequest` the handler did not run; on `InvalidRequest` and `InvalidReply` nothing is written. Errors carry I/O kinds or static protocol errors only.

## Executable fixture

`crates/bridge-protocol/tests/pull-v1.json` holds synthetic `requests`, valid `replies` (each names its request index and expected `cookie_update`: `keep`, `replace` or `clear`), `invalid_requests` and `invalid_replies` with the expected static error `field`. An invalid case is either a literal `frame`, or a shallow mutation (`set` replaces top-level keys, `remove` drops one key) of request 0 or of `base_reply`; replies are checked against request 0 unless the case names `request`. `duplicate_native_key` and `second_frame` request cases are built from request 0 by the test. The fixture is the conformance input for external consumers.
