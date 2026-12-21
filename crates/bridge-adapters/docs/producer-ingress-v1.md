# Cross-account producer ingress v1

Contract ID: `bridge-producer-ingress-v1`, revision 1.

- **Provider:** the standalone `bridge-native-daemon`.
- **Consumer:** one producer that runs as another local account and uses the
  [producer SDK](../../bridge-sdk/README.md).
- **Status:** implemented and off by default.
- **Qualification:**
  - Tests model the other account by configuring a different peer UID only.
  - A deployment with two real accounts is a separate qualification.
  - macOS is not qualified.

Related boundaries are the [wire contract](../../bridge-protocol/docs/wire-v1.md)
(`bridge-producer-wire-v1`) and the [core contract](../../bridge-core/docs/producer-core-v1.md)
(`bridge-producer-core-v1`).

## Purpose and boundary

The core socket stays private to the daemon user (mode 0600). The SDK by default
accepts only a server of the caller's own UID. A producer under another local
account therefore has no route unless an operator opts in. A
`[[producer_ingress]]` entry opens one extra socket for exactly one other
account and one publisher identity. That socket serves:

- narrowed `capabilities`;
- one exact `publish` shape;
- `status` of the producer's own events.

Nothing else is served on it. Bridge owns messaging, credentials and producer
authentication. The producer owns its transport client, credential storage and
payload meaning.

Default behavior is unchanged without the table. This covers the core socket,
the adapter channel, legacy requests, grants, carriers and native provider
rules. The Linux `--system` service refuses a non-empty table. A core-only
`bridge-daemon` or an earlier release ignores the table and opens no socket, so
check for the `producer_ingress_started` log line.

## Configuration

```toml
[[producer_ingress]]
socket = "/run/producer-ingress/ingress.sock"  # absolute, inside a provisioned directory
peer_uid = 1601                                # the only kernel peer UID served; never 0
socket_gid = 1601                              # group shared with that account; never 0
publisher = "agent-space"                      # publisher grant every credential must match
```

Unknown keys in an entry are configuration errors. Before anything starts, the
daemon checks each entry:

- `socket` is absolute, without `..`, and differs from the core socket, the
  channel and every other entry.
- `peer_uid` and `socket_gid` are non-zero.
- `publisher` names a non-operator, non-diagnostics grant that has
  `[grant.producer_v1]`.

A violation stops the daemon with `producer_ingress_invalid` before it binds
anything. A start failure stops it with `producer_ingress_start_failed`. For
the publication shape below to pass the core checks, the grant itself must
allow:

- `direct_address = true`;
- the recipient addresses;
- the destination address within `native_scopes` when that list is nonempty;
- kind `space.message`, mode `message` and policy `keep_all`.

## Socket, directory and group

**Directory.** The operator provisions the socket directory; Bridge never
creates it or changes its mode. It must be an existing real directory owned by
the daemon user that no group or other user can write. Mode `2710` owned by
`daemon-user:peer-group` is the intended layout: the peer account can traverse
it but not create files.

**Bind sequence.** Each endpoint is prepared as follows:

1. Takes the exclusive `<socket>.lock` (0600). The lock file stays after a stop.
2. Removes only a positively stale socket of the daemon user: one that is
   refused on connect and is still the inspected inode.
3. Binds the socket.
4. Gives the socket `socket_gid`. The group is inherited from a set-group-ID
   directory, or assigned when the daemon user is a member of that group;
   otherwise the start is refused.
5. Sets mode 0660.
6. Verifies the owner, group, mode and inode of the bound socket.

A live listener, a symlink, another file type or another user's file at the
path is left untouched and refused.

**Start.** The daemon prepares every entry, in order, before its service
starts. A prepared endpoint accepts no connection. A peer may connect, but it
is not read until every entry is prepared and the service and channel run.
Then all endpoints start serving together and each logs
`producer_ingress_started`.

If any entry cannot be prepared, the daemon stops with
`producer_ingress_start_failed`:

- It has not started its service or channel and has served nothing.
- It has removed every ingress socket it bound and kept the lock files.
- A peer that connected meanwhile gets no answer.

A later start failure, for example the channel, goes through the stop path
below.

**Authorization.** Mode and group only make the socket reachable. The
authorization is the kernel peer UID together with the credential. Avoid
default ACLs on the directory.

**Stop.** On SIGTERM or SIGINT, and on a failure after the service started:

1. The daemon fences new service work.
2. It signals every ingress before waiting for any. Each ingress stops
   accepting and releases its service reference. It closes, without an
   answer, every connection still waiting for or reading its request.
3. The daemon stops the channel without waiting for the ingresses.
4. Requests already being answered get one shared five-second budget,
   counted from the signal. A request read after the signal is refused as
   `unavailable`/`service_stopping`. Only a request being processed holds the
   service, so an idle, partial or slow client cannot delay the service drain
   or cause it to be skipped.
5. Each socket is removed only if it is still the bound inode.

## Admission order

1. **Kernel peer UID.** Each accepted connection's kernel peer UID is compared
   with `peer_uid` before any byte is read.
   - Any other user is closed without an answer.
   - Refusals are counted in a `producer_ingress_peer_refused` log line,
     written at most once a second.
   - No peer PID is required, so a peer in another PID namespace works.
2. **One request.** Each connection carries one strict v1 request line: at most
   512 KiB, with five seconds for the first byte and for the whole line.
   - An idle, oversized or truncated line closes without an answer.
   - Legacy, operator and malformed lines get only a v1 `invalid_v1_request`
     refusal.
3. **Stopping service.** A stopping service refuses with
   `unavailable`/`service_stopping`, under the same storage lock that fences
   the core socket.
4. **Credential.** The credential must authenticate a publisher grant whose
   identity is exactly `publisher`. This is checked before custody is read or
   written. Any other publisher, operator, diagnostics or unknown credential
   gets `auth`/`invalid_producer_credential`.
5. **Dispatch.** Only the operations below are dispatched.

At most 16 connections are served at once. Further peers wait in the kernel
listen queue within their own client deadline. Request text, credentials and
payloads are never logged.

## Served operations

**`capabilities`** returns the core capabilities narrowed to this surface:

- operations: a subset of `capabilities`, `status`, `publish`,
  `terminal_custody_states` and `publication_ttl`, never registration or
  other operations;
- modes: `[message]`;
- policies: `[keep_all]`;
- grant kinds: `[space.message]` when the grant allows that kind or `*`,
  otherwise empty;
- empty reply policies, evidence variants and native contracts;
- the grant's `native_scopes` list unchanged;
- all optional features false and `open_routes = 0`.

Other limits, the versions, retention and the grant's `direct_address` fact are
unchanged.

**`publish`** accepts only this shape:

- one explicit address already in canonical form;
- `mode = message`, `policy = keep_all` and not urgent;
- `kind = space.message`;
- no delivery scope.

Absolute or relative expiry stays a core choice. The core grant, replay, intent
conflict, expiry and capacity rules then apply unchanged. When the grant
declares a nonempty `native_scopes` list, the core refuses a canonical
destination outside those exact host/harness/store prefixes with
`forbidden`/`publication_not_allowed` and `not_committed`. Omitted and empty
lists keep the legacy direct-address behavior. An identical retry returns the
original receipt with `replayed = true`.

**`status`** accepts the `event` and `event_with_terminal_states` selectors for
the producer's own events.

Refusals:

| request | class / reason | effect |
| --- | --- | --- |
| any other publication shape, including an urgent `publish` | `forbidden` / `ingress_publication_not_allowed` | `not_committed` with the event key |
| `publish_urgent`, `register_call`, `close_route`, `retire_delivery_scope`, `consume_assertion` | `forbidden` / `ingress_operation_not_allowed` | `not_committed` with the operation's reconciliation key |
| `observe_recipient`, `resolve_recipient` | `forbidden` / `ingress_operation_not_allowed` | none (read) |
| `status` of a registration or route | `forbidden` / `ingress_status_not_allowed` | none (read) |

A refused shape stays refused even when the same publisher committed that event
through the core socket, so the ingress never discloses such a replay.

## SDK binding

The producer binds the Bridge server's UID explicitly and points both endpoints
at the ingress socket. The SDK sends `capabilities` to the registration
endpoint and `publish` and `status` to the core endpoint.

```rust
let socket = Path::new("/run/producer-ingress/ingress.sock");
let config = Config::new(socket, socket, Secret::new(token), Duration::from_secs(10))?;
let client = Client::with_expected_server_uid(config, bridge_daemon_uid)?;
```

On every connection the server's kernel peer UID is checked before a byte is
written. A mismatch, or a peer UID the kernel cannot report, returns
`ClientError::Transport` with outcome `NotSent` (reason `peer user mismatch` or
`peer user unavailable`). The check is OS user identity only, not process
attestation. `Client::new` keeps binding the caller's own UID. Managed-attempt
methods ignore this binding and keep their own same-UID and executable checks.

Errors for the producer:

- `NotSent` on connect means nothing reached Bridge; retry with the same
  `event_id`.
- A refusal from the table above means the request is outside this surface.
  Retrying the same request does not help.
- After an unknown outcome, repeat the identical publication with the same
  `event_id`. It returns the original receipt with `replayed = true` when the
  first attempt was committed, and commits once otherwise.
