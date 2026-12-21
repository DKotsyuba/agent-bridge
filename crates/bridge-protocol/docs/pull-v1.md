# Pull v1 — producer context exchange

Contract: `bridge.pull.v1`, revision 1, opt-in. Provider: `bridge-protocol` (DTOs, strict codec and the std-only `serve_once` helper in `bridge_protocol::pull`), re-exported by `bridge-sdk` as `bridge_sdk::pull`. Consumers: producers that answer one native hook event with context items, and the Bridge hook that asks them. Bridge daemon and hook integration is pending: the repository currently provides the protocol, codec and producer-side helper only. The push API of the [wire v1 contract](wire-v1.md) is unchanged and independent.

Bridge alone delivers context. A pull producer only answers the request it receives on stdin; it never writes into a native session itself and has no fallback route.

## Authority and side effects

- The request carries no credential, grant or caller authority. Decoding a request never creates authority, and a producer must not derive permissions from any request field. `actor` identifies the recipient session; it does not authenticate it.
- `mode` is `deliver` or `shadow`. In `shadow` the producer answers exactly as it would for `deliver` but performs no side effect: no writes, binds, notifications or state changes.
- `native` contains only the fields Bridge projects from the producer's configured allowlist; every other native field is withheld. The top-level `prompt` field is never projected, and the codec rejects a request that carries it. Nested values (for example inside `tool_input`) are opaque native JSON that the producer parses with its own existing parsers.

## Exchange

1. Bridge starts the producer, writes exactly one request line (frame plus one LF) to its stdin and then **closes stdin**. The bridge hook must close the child's stdin after writing; `serve_once` reads until EOF and would otherwise wait.
2. The producer writes exactly one reply line (frame plus one LF) to stdout and exits. `deadline_ms` is its time budget.
3. Frames are single UTF-8 JSON objects without raw CR or LF, without trailing data, and without duplicate keys at any depth (the same strict framing as wire v1). Errors carry only static field names and reasons, never input text.
4. No line, an invalid line, a mismatched `request_id`, a nonzero exit or a missed deadline is a failed pull: nothing is delivered and the stored cookie is unchanged. A producer that cannot answer writes `status: "unavailable"` instead.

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
| `last_delivered` | Optional `{cookie?, same_context}`. `cookie` is the producer's stored cookie (absent or `null`: none stored). `same_context` is true iff Bridge holds a stored cookie committed in the actor's current epoch and `context_gen`; false when no cookie is stored or the last committed cookie belongs to an earlier epoch or generation. |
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

Cookie persistence is Bridge's decision, not the producer's. These rules are normative for the future Bridge daemon and hook consumer; daemon and hook integration is pending, so they are protocol-only today.

- Bridge commits a cookie update only when the producer exits with status 0 within `deadline_ms` and the reply is valid. Producer stderr is discarded.
- For `ok`, the commit happens only after the authenticated hook reports `Flushed` for an acknowledged stdout envelope that contains all of that producer's items. `Flushed` means the matching stdout envelope was written and flushed and its digest checked; it is only hook submission and never establishes host context observation or processing. A budget drop, a missing item in the acknowledged envelope or an unverified flush commits nothing.
- For `empty`, there are no items and the commit happens immediately once the reply is valid and the exit requirement above holds.
- `unavailable`, `shadow` mode, a missing, stale, revoked or late reply, a nonzero exit or any error never commits a cookie update.
- The commit is a compare-and-swap on the actor's epoch and context generation: it applies only while both the actor's current epoch and its current context generation still match the epoch and the request's `actor.context_gen` under which the request was issued.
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

`bridge_protocol::pull` exports the DTOs `PullRequestV1`, `PullReplyV1`, `PullProtocol`, `PullMode`, `PullEvent`, `PullActor`, `PullLastDelivered`, `PullCookie`, `PullCookieUpdate` (`Keep`, `Replace`, `Clear`), `PullStatus`, `PullItem` and `PullDiag`; the bounds as `MAX_PULL_*` constants; and `decode_pull_request`, `encode_pull_request`, `decode_pull_reply` (validates the binding to the request) and `encode_pull_reply`. Frames passed to and returned by the codec exclude the final LF. `Debug` output of requests, replies, items and cookies redacts item text, cookies and `native`.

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

`serve_once(input, output, handler)` is the same helper over any `Read`/`Write` pair for tests. It reads to EOF (one frame plus one optional LF; reading stops once the input exceeds the frame bound), calls the handler once, sets `diag.ms` to the elapsed time, validates the reply against the request and writes one LF-terminated line. It neither commits cookies nor talks to a daemon. On `PullServeError::Read` or `InvalidRequest` the handler did not run; on `InvalidRequest` and `InvalidReply` nothing is written. Errors carry I/O kinds or static protocol errors only.

## Executable fixture

`crates/bridge-protocol/tests/pull-v1.json` holds synthetic `requests`, valid `replies` (each names its request index and expected `cookie_update`: `keep`, `replace` or `clear`), `invalid_requests` and `invalid_replies` with the expected static error `field`. An invalid case is either a literal `frame`, or a shallow mutation (`set` replaces top-level keys, `remove` drops one key) of request 0 or of `base_reply`; replies are checked against request 0 unless the case names `request`. `duplicate_native_key` and `second_frame` request cases are built from request 0 by the test. The fixture is the conformance input for external consumers.
