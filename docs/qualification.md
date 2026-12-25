# Qualification and support matrix

What is supported, what was actually observed, and on which exact builds. Read
this before relying on Bridge with a native host.

**How to read it.** *Qualified* means the behavior was observed by running an
owned test fixture or probe against the exact build and platform named in the row,
with the evidence checked by its own required checks. Historical rows without a
separate platform name describe macOS with Apple silicon. It is a result
about that build and that scope at the time it was run, not a property of "Codex" or
"Claude Code" or "OpenCode" in general and not a release guarantee. A harness policy you configure
(`[[adapters.harnesses]]` with a namespace and the capabilities you assert; no store path or
executable is declared) enables a harness; that policy is *configuration*, not
qualification, and `bridge doctor` reports adapter capabilities and Telegram as
`not_verified` for exactly this reason. Any build of the harness product can register, so
the build named in a row records what was observed; Bridge does not enforce it, and no
harness executable digest is checked. A different harness build, a changed source revision
or a different configuration is unqualified until its probes are run again.

| | |
|---|---|
| Source | `main` (Cargo version `0.13.0`, distinct from published `v0.13.0` release archives), producer API v1 (wire contract revision 4, core and native contracts revision 3), storage schema 11 |
| Platforms | macOS Apple silicon (`aarch64-apple-darwin`, supported release target); Linux x86_64 and ARM64 (source and local-bundle candidates) |
| Toolchain | Rust 1.101.0 |

The historical native observations below were recorded on earlier named builds
and source revisions (`0.2.0` through `0.5.1` candidates). Native host
qualification has **not** been re-run for later features (`bounded_delivery`,
urgent `PostToolUse` delivery, multi-event `keep_all` batching, managed
attempt-binding / owner v2, storage schemas 7–11, or current `main`), and those
earlier observations do not qualify published `v0.13.0` or `main`.

## Platform

| Platform | Status |
|---|---|
| macOS Apple silicon | Supported release target. Source checks and the isolated package lifecycle (`cargo xtask qualify`) run here. |
| macOS Intel | Not a target and not tested. |
| Linux ARM64 | Development candidate: offline release build, protected native MCP process/IPC and synthetic owner-boundary checks are exercised. OpenCode 2.2.5 native plugin setup is separate evidence. The legacy Codex helper is unavailable; native-owner and protected live App Server routes require their own platform qualification. Real host attribution, native wake and processing remain unqualified (manual real-host qualification has not passed). See [Linux native-owner integration](linux-native-owner.md). |
| Linux x86_64 | Development candidate: local source checks, protected native IPC fixtures and 30 isolated package/install/lifecycle checks are exercised on Ubuntu 24.04 with Rust 1.101.0. Install, upgrade, rollback, database preservation and final socket cleanup passed. The managed Codex live App Server observation below additionally qualifies its stated local route. This does not qualify native-owner wake or other Linux harness builds; ARM64 receipts are separate. |
| Windows | Not supported. |

## Source checks (no host, no model)

These need no native harness and are configured in CI for macOS and Linux (see
[Contributing](../CONTRIBUTING.md#build-and-check)): formatting, strict Clippy over all
targets, the workspace tests, private-item Rustdoc, `cargo xtask check-public` and `cargo xtask check-daemons` (no test daemon survives). The
tests exercise real service, adapter-channel, hook, relay and CLI executables with
labeled stand-in harnesses (`bridge-fixture`) and scripted carriers. A stand-in harness is
**not** native Claude Code, Codex or OpenCode evidence.

`cargo xtask qualify --prefix DIR` additionally runs the packaged release in one new
isolated prefix: tamper refusal, install, version and hash, start, doctor, operator read,
upgrade, rollback, restart and stop. It touches no installation, harness store or session
and uses no network or model. It is package and lifecycle evidence only.

## Native host matrix

### Managed Linux Codex live App Server

A local Bridge 0.5.1 candidate with the protected live App Server carrier was
exercised on Linux x86_64 with Codex 0.166.0 on 2026-11-02. Both services ran as
ordinary user systemd services. The native root caller was attested through the
real harness connection. Active INJECT was handed out by the real hook, appeared
in the sender's context and recorded `hook_emitted` with one attempt.

The MESSAGE recipient was positively `idle` in its exact live native server
before publication. One native `turn/start` accepted the frozen manifest and
made that same thread active without a new human prompt. Its persisted native
input carried the exact client correlation ID and matched the manifest SHA-256;
the native turn completed. The recipient then returned the requested test
acknowledgement through Bridge to the active sender. Relay audit metadata matched
the recipient session, and the acknowledgement appeared in the sender's context.
MESSAGE's custody evidence recorded `native_accepted` with one attempt and no
uncertainty. INJECT was repeated successfully after the candidate activation.
Existing custody identifiers and hashes survived activation and the database
integrity check passed.

This observes the loaded managed App Server path and actual two-way exchange,
not an arbitrary standalone CLI, unloaded thread, cross-account transport,
ARM64 host or the owner protocol's atomic `wake_only` contract. The route reads
native thread metadata and holds on unknown or waiting states. Core context and
processing tiers remain separate: this manual native observation does not mint
`context_observed` or `processed` receipts in the producer protocol. The local
candidate is distinct from the previously published 0.5.1 release archives.

### Managed OpenCode owner wake

A private local candidate was exercised with OpenCode 2.0.28 and Agent Run on
2026-10-15. The first-party lifecycle plugin registered the actual native
session from its private store and observed its first completed idle turn.
One SDK publication then carried a newly generated marker, absent from the
initial task, through Bridge's `opencode_input` owner route. The same session,
PID and full process-birth identity executed turn two and called its real
private `finish` tool once with that marker. The native transcript contains one
matching input whose native message ID equals Bridge's acceptance receipt.
There was one delivery attempt and no uncertain result. The completion notice
arrived automatically in the bound Codex chat; supervisor process-group and
descendant cleanup, private broker shutdown and socket retirement were verified.

Exact executed SHA-256 values: Bridge daemon
`41acb1c2e1c249686223596ee81eab1888460029e65c75d5ec83a0c593086433`,
hook `eab945eae5ede7bb3da1ddc0214c4dbf1dedf83755b42d4df5d65fdec6655a08`,
Agent Run `dc02e15291bdd36726777fc0d4dd5047f05e515c599a4820be3ba56cae7395d9`.
This qualifies that managed live-session route on those local candidates.
It does not qualify standalone OpenCode root MCP return delivery, child wake,
context injection, an idle application, installation or publication.

That native proof used a source-tree plugin on the earlier local candidate.
The v0.3 bundle now carries exactly `plugins/opencode/index.js` and
`plugins/opencode/package.json`, attested and sealed with the release. Activation
reports the exact resolved plugin entrypoint path and SHA-256 as `plugin_binding`;
supervisors must use that binding. Package lifecycle checks are separate evidence
and do not promote this installed plugin to native qualification.

### OpenCode context delivery

Observed on 2026-12-22 on Linux x86_64 with the real OpenCode 2.3.0 and 2.6.6
executables, a debug build of this source, Bridge's plugin, a protected MCP server
and Agent LSP with a scripted language server. The model was a local stub; no
account or provider was used. On both versions:

- the diagnostics of two parallel edits, and of an edit in a child session, were in
  the tool results of the model's next request, each once and with its own call;
- the daemon logged no `pull_unconfirmed`;
- calls to the MCP server, which both versions make from code mode, carried the
  native session and call id through the protected transport.

Reading the plugin interface of both versions and a run with a probe plugin found
no writable point at session start, resume or after a compaction. Not covered: a real model, Push context
in a real OpenCode process (the stand-in host test covers it), and macOS.

### Pull context in Claude Code and Codex

Observed on 2026-12-23 on Linux x86_64 with the real Claude Code 2.1.354 and Codex
0.179.0 executables, a debug build of this source, a private daemon with a deliver
generation, a marker producer and a local stand-in model API, in a sandbox without a
network or a real home directory. No account or model was used. Claude Code ran
headless with stream-json input, Codex through `codex app-server`; three runs of each
scenario agreed.

| | Claude Code | Codex |
|---|---|---|
| `SessionStart` context in the first model request | yes | yes |
| `UserPromptSubmit` context in the request of its turn | yes | yes |
| `PreToolUse` and `PostToolUse` context in the request after the call | yes | yes, through code mode and as a direct call |
| `SessionStart` context in the next request after a manual and an automatic compaction | yes | yes |
| Hook over the host timeout, before or after it printed | host continues without the text | host continues without the text |
| Changed hook commands under a running session | applied to the next turn | old commands keep running until the server reloads its configuration |
| Each marker once in any model request | yes | yes |

- A shell call reaches the Codex `PreToolUse` hook as `tool_name` `Bash` with
  `tool_input.command` as one string, in both call forms.
- Codex hook trust covers the command line and the timeout: a changed `--pull-gen`
  number, channel path, extra argument or timeout makes the hook `modified`, and it
  is skipped until trusted again. A changed program behind an unchanged command
  stays trusted. In the running server, writing the trust to `config.toml` changed
  nothing; `config/batchWrite` with `reloadUserConfig` applied the new hooks.
- A compaction that the host starts between a tool call and its answer can remove
  context that Bridge already counts as submitted. In the next request Claude Code
  no longer had that turn's `UserPromptSubmit` context; Codex had none of its
  `UserPromptSubmit`, `PreToolUse` or `PostToolUse` context. In Codex only the
  summarizing request ever had the two tool contexts.
- A hook that printed its context and then exceeded the timeout had already
  confirmed the flush to the daemon: the host dropped text that Bridge counts as
  submitted.

To repeat (Linux, unprivileged `bwrap`, native `claude` and `codex` executables,
about ten minutes), set `TMPDIR` to a short owned directory on disk and run:

```sh
cargo +1.101.0 build --offline --locked -p bridge-adapters --bins
python3 -I crates/bridge-adapters/qualification/host-context-probe.py \
  --bin-dir target/debug --claude "$(command -v claude)" --codex "$(command -v codex)"
```

`--host`, `--scenario` and `--runs` narrow a run. The exit status is 0 only when
every check of every run passed and the runs agree on every observation. Not covered:
a real model, the interactive terminal interfaces, resume, child agents, Push
context, a Codex code-mode call that yields or runs several commands, and macOS.

### ZCode connected by a profile only

An owner-operated ZCode 3.16.3 session was connected to the installed local
0.4.0 candidate `fe97a22eef8d` on 2026-10-24 with configuration only: a `zcode`
harness profile (`store_home = ".zcode"`, default `hook-token` caller proof), a
`zcode` root caller and `bridge-hook <channel> zcode` for ZCode's seven hook
events. ZCode's CLI processes rename themselves, which had hidden `HOME` from the
plain environment read; with the shifted-environment fix its hooks were admitted
and its sessions bound. From the live session, `bridge_send` carried the hook
token through ZCode's `updatedInput` to the restricted frontend, the registry
attested the ZCode root caller (`sender_harness = zcode`), and one `keep_all`
message reached a Claude Code session with `native_accepted` and
`context_observed` evidence.

This observes caller attestation and sending from that ZCode build. It does not
qualify inject into a ZCode session, MESSAGE to an idle ZCode session (the profile
declares no message carrier), ZCode subagent attestation, `bridge_status` from
ZCode, other ZCode builds, or installation of the published artifact.

### Owner-routed wake canaries

Two isolated canaries ran on 2026-10-15 against the delivery path of source
revision `c00e6fc` ("wake managed sessions without static enrollment"), one with
Agent Run on Claude and one on Codex. Each observed: a
naturally ended turn one; an `Auto` publication that resolved to `MESSAGE`; one
delivery attempt with native acceptance; the same session executing turn two,
which ran a bounded task; exactly one `stop` and one
`finish`; and complete cleanup.

| Canary | Run proof SHA-256 | Bridge receipt SHA-256 |
|---|---|---|
| Claude | `fa8e81cca87013189693c42aa6841ef379834323d0a5848e095881bf684b7ea3` | `bf96211e55216cfb6f37f4912e5fc4003070916e6f0a007be3f24156ddfeafa6` |
| Codex | `b70e54ee94c48f8495c195ed0ca08161a200a4017d013e26eff4ca9c2a02e892` | `a2da9c53d445116bf5d48a49be4ae6b2b3e7004f731fb99b9e9c10697184f036` |

This qualifies only the tested `c00e6fc` delivery path with Agent Run. It does
not qualify every host build, and it does not qualify the v0.3.0 release
artifact, which had not been built when these canaries ran.

| Capability | Codex (legacy probes: 0.162.0-alpha.17.2, SHA-256 `0d5ac7aae20c4eda6242428d5e218c55ba96d8763fda2a271088ff37104b9d28`; owner canary scope above is separate) | Claude Code |
|---|---|---|
| Protected hook caller binding, root and child attestation | Observed on owned sessions | Observed on owned sessions of the older builds below |
| `inject` through the recipient's own hook | Observed on owned sessions | Observed on the older builds below |
| `message` carrier | Queue acceptance with native readback observed on owned sessions. **Application native message delivery observed once in an owner-operated session on the installed 0.2.0 service:** the signed Codex application frontend accepted a v1 direct-address message exactly once and the recipient chat returned a hidden acknowledgement, with no receiver `bridge_me` or manual enrollment; the root caller attestation worked after a final service restart and all earlier events and attempts stayed immutable. This is not consumer cutover, GUI clear, unload or restart qualification | Peer `later` message answered in a distinct turn observed on the older builds below |
| Producer v1 direct-MCP registration and publication | Qualified: an unknown raw producer and a portable-SDK producer registered and published through the public protocol; two concurrent callers each received only their own message; restart recovered identical historical registration and custody; close and exact replay added no delivery attempts | **Not qualified** |
| Owner-routed idle wake of a supervisor-owned live session (`BRIDGE_NATIVE_OWNER_SOCKET`) | Observed for the tested `c00e6fc` delivery path with Agent Run in the [owner-routed wake canaries](#owner-routed-wake-canaries): one MESSAGE attempt, native acceptance and real turn two. This is a separate candidate result, not qualification of every Codex build or the v0.3 artifact | Observed in the matching Claude `c00e6fc`/Agent Run canary with the same bounded MESSAGE wake and turn-two evidence; other builds and global applications remain unqualified |
| Automatic recovery after an application update or restart: digest refresh for Bridge's own relay and audience builds, MESSAGE-only gateway to an idle Desktop thread, frontend discovery among thousands of stale entries | Source-tested with synthetic native-owner input only. **Not natively qualified:** no real Codex application update/restart wake through the Desktop gateway was observed; the separate live-session owner canary above does not qualify that gateway. Whether a resumed turn can exist before its transcript append, and the exact transcript flush order after `Stop`, need a manual native check (a fixed read-only native thread-state query if they differ). Registration no longer distinguishes a downgrade or a different build of the harness from the build you tested | Not applicable (no gateway); arbitrary-store recovery beyond the named live-session canary is source-tested only |
| Nested inner-call MCP | Unsupported | Unsupported |
| Host observations (`host_observations`) | Absent: no operation and no capability | Absent |
| Detached backend assertions (`consume_assertion`) and delivery-scope retirement | Implemented and fixture-tested; the native runs used a harness policy with these features off, so they are **not** qualified in a native deployment | Not qualified |
| Generic detached consumer | Not claimed | Not claimed |
| Working applications, chats and global hooks | Only the single owner-operated delivery above; hook coexistence, GUI clear, unload and full application restart are not qualified | Not touched, not qualified |

Claude Code builds 2.1.294 and 2.1.296 are legacy-version qualifiers. The Claude hook,
caller, inject, `later` message, pause and lifecycle probes were run against 2.1.296
(and an earlier `[[adapters.profiles]]` example referenced 2.1.294) at earlier source revisions. Those results
are separate from the Codex qualification and from this source revision: re-run the
probes against your exact Claude Code build and Bridge revision before relying on them.

The Claude native probe was also run on builds 2.1.295 and 2.1.296 against the source candidate that
removed the 4096-byte inbox cap, with the first message event carrying exactly 16384 UTF-8 payload
bytes of multibyte text plus a marker (`message_payload_exact_16384_utf8_bytes`). On each build one
delivery attempt was made, the native transcript recorded `context_observed` (and `native_accepted`)
for it, the marker was quoted in a distinct unprompted turn, the native tool inventory stayed closed,
the pause/no-wake window held with no turn and the resume answered, and the receiver and daemon exited
with code 0 with no orphan processes. That result covers only those two builds and that payload size;
other builds and larger payloads stay unqualified.

## What is explicitly not established

- Native acceptance of a legacy-inbox message above 16384 UTF-8 payload bytes, or on a Claude build
  other than 2.1.295 and 2.1.296. Bridge's 98304-byte rendered-manifest bound is a source
  limit, not a measured native one; the former 4096-byte inbox cap had no recorded native
  basis. This is a source-candidate result, not a claim about any released artifact.
- Any native result for a harness build other than the ones named above.
- Native semantics of negative receipt statuses and of an early `held` followed by a
  terminal receipt on the Claude inbox: negatives and contradictions are treated as
  unknown outcomes, never as known-unsent.
- `approval_mode = "approve"` semantics for the Codex MCP frontend: the probes show the
  parsed value and the host refusing an unlisted tool, not that this value is what permits
  the listed tools. The `_meta.callId` equals `tool_use_id` observation holds on the named
  Codex build only; on another build a mismatch finds no record and refuses.
- Owner-routed wake outside the tested `c00e6fc`/Agent Run Codex and Claude
  sessions and the earlier OpenCode candidate above. Those real supervisor canaries
  establish their observed MESSAGE wake and turn two, not all host builds, global
  applications, arbitrary context injection or native qualification of the v0.3 bundle.
- Unqualified Linux routes (outside the single local x86_64 Codex 0.166.0 live App
  Server observation above), Windows (unsupported), and any installation into a
  working application without a deliberate local test.
- Live Telegram delivery. The notifier is exercised against a local HTTP stub only.
- Wall-clock regressions, which are not modeled (leases and deadlines use the service clock as given).
- Receiver-side manual enrollment is **not** required for any of this: a recipient needs
  no `bridge_me` call. Permission-waiting, unknown and dead recipients are visible holds
  and an uncertain delivery is never resent automatically.

## Reproduce or extend qualification

The probes live in `crates/bridge-adapters/qualification/` and are described in the
[adapter guide](../crates/bridge-adapters/README.md#manual-native-qualification-probes).
They are manual, need the exact harness build and explicit operator provisioning, can
spend model budget and read host state, and never run in CI or `cargo test`. Each uses a
fresh owned Bridge state, a new session and a daemon grant naming only it, writes a
`checks.json` where every required check must be exactly `true`, redacts synthetic
credentials, and confines its processes with a paired network-denial control where
no network is intended. Keep the resulting logs and session identifiers private; publish
only the build identity, the scope and the pass or fail result, as this page does.

## Joint Pull test with the real producers

[`pull_joint.rs`](../crates/bridge-adapters/tests/pull_joint.rs) runs a Bridge daemon and
`bridge-hook` with the real `agent-memory`, `agent-run` and `agent-quota` programs on
synthetic private state, with a stand-in host and without a model or network. It is ignored
by default, and prints `SKIPPED` unless all three paths are set:

```sh
umask 022
BRIDGE_TEST_NODE=/path/to/node \
BRIDGE_JOINT_MEMORY=/path/to/agent-memory \
BRIDGE_JOINT_RUN=/path/to/agent-run \
BRIDGE_JOINT_QUOTA=/path/to/agent-quota \
cargo nextest run -p bridge-adapters --offline --locked --test it \
  --run-ignored only --no-capture -E 'test(pull_joint)'
```

It needs Linux, `git`, `mkfifo`, a private (`0700`) `TMPDIR` short enough for Unix socket
paths, and a target directory outside group-writable parents (inherited ACLs count too),
or the daemon does not admit the hook. The report lists what each scenario delivered,
and `bridge-hook` wall times with the load average.

In shadow no producer state may change. The only exceptions are SQLite side files, which
hold no data: an empty new `-wal` and a 32 KiB `-shm` next to the Memory and Run stores,
and changes to Run's existing `state.db-shm`.

The grep nudge scenarios cover Claude Code and Codex, roots and children. The Codex
payloads are synthetic: the shell tool name `Bash` and a string `tool_input.command`
have not been observed on a real Codex build.

### OpenCode with the real Agent LSP

`tests/opencode_inject.rs` contains one more ignored test. It needs a debug build
of an Agent LSP checkout and covers both settings of its delivery switch, both
plugin orders, parallel edits, a child session, a stopped Bridge and a producer
that misses its deadline:

```sh
BRIDGE_JOINT_LSP_ROOT=/ABS/agent-lsp BRIDGE_TEST_NODE=/ABS/node \
  cargo +1.101.0 test --offline -p bridge-adapters --test it -- --ignored opencode_joint
```

## Pull shadow comparison report

While Pull runs in shadow beside the direct context hooks,
`scripts/pull-shadow-report.py` (Python standard library, read-only) compares
each `pull_result` digest with the text the direct hooks recorded in the hosts'
session logs. It needs a daemon that logs the digest fields.

```bash
journalctl -u <bridge-unit> --since <date> -o cat |
  python3 scripts/pull-shadow-report.py \
    --claude ~/.claude/projects --codex ~/.codex/sessions   # add --json for data
python3 scripts/test_pull_shadow_report.py                  # synthetic tests
```

Log files can be named instead of stdin. `--window` (default 15 seconds) bounds
how far apart the two records of one event may be. A producer whose name does not
contain `memory`, `nudge`, `quota` or `run` needs `--producer NAME=SERVICE`. Pass
the session directories of every account whose hooks the log covers.

A verdict is `go` only with 7 distinct UTC days, 500 shadow results, at least 20
matching texts, a match rate of at least 99.5%, no unexplained mismatch and at most 0.5% pull errors. The match
rate is matches over matches plus unexplained mismatches; events where neither
side delivered are counted apart. Unexplained classes are `only_direct`,
`only_shadow`, `different_text` and `no_session_log`. Explained classes are
excluded from the rate: `direct_dedup` and `counts_partial_dedup` (the direct
hook left out what it had already shown, which shadow cannot know because it gets
no cookie), `only_direct_pull_error` (counted in the error rate instead) and
`only_direct_daemon_restart` (within 60 seconds after a daemon start).

Limits: the Codex rollout format was taken from one sample, so check the
recognized context counts the report prints. Codex records name no hook event and
pair by session, service and time only. Direct texts are recognized by how the
producers' texts begin; unrecognized ones are counted as ignored. Text that
depends on the moment of rendering (quota reset countdowns, outage timestamps)
can show as `different_text`. The report does not measure `bridge-hook` wall time
against the legacy hook, admission refusals, duplicate side effects or the real
host gates.

## Linux two-account system Pull lab

Run this opt-in acceptance fixture in a fresh, disposable Linux VM with its
network disconnected and no host directories mounted. The guest needs systemd
as PID 1 on unified cgroup v2, normal procfs access between same-UID processes,
systemd's `systemctl`, `systemd-run` and `systemd-detect-virt`, glibc's
`getent`, util-linux's `setpriv`, coreutils' `/usr/bin/printenv`, Python
3.10+ at `/usr/bin/python3`, and `/bin/sh`. Copy the candidate's Linux `bridge-native-daemon`,
`bridge-root-relay`, `bridge-hook`, and `bridge-fixture` into the guest.
Their architecture, ELF interpreter and runtime libraries must match the guest.

Start with these user names, UIDs, GIDs and paths unused. Leave
`agent-bridge.service` and `/run/agent-bridge` absent. As root in the guest,
create two locked synthetic users with private groups and no existing homes.
Place the empty lab root on an executable, root-owned tmpfs such as an exec
`/run`, with protected ancestors and no inherited default ACL.

```sh
groupadd -g 31001 bridge-lab-a
groupadd -g 31002 bridge-lab-b
useradd -M -u 31001 -g 31001 -d /run/bridge-shadow/a -s /usr/sbin/nologin bridge-lab-a
useradd -M -u 31002 -g 31002 -d /run/bridge-shadow/b -s /usr/sbin/nologin bridge-lab-b
install -d -o root -g root -m 0700 /run/bridge-shadow
BRIDGE_SYSTEM_SHADOW_LAB=1 /usr/bin/python3 scripts/test-system-shadow.py /path/to/bin-dir
```

The default `--push-profile=prequeued` publishes both accounts' Push events
before either matching hook. On a fresh lab, add `--push-profile=immediate`
after the binary directory to publish each event immediately before its hook.
Either profile requires each first matching hook to emit its own Push exactly
once. A missing first reply still fails if a later diagnostic hook emits the
event. The fixture runs that later hook only when status shows unhanded custody
with zero attempts. Use optimized candidate binaries for slow emulated guests.

The [fixture](../scripts/test-system-shadow.py) starts and stops its own transient
`agent-bridge.service`. Systemd supplies the real cgroup, invocation identity
and protected status directory. `KillMode=mixed` gives the coordinator the
first shutdown signal so it can quiesce and stop its workers. The fixture
requires systemd to report a successful positive shutdown and checks that
the coordinator, both workers, and both relays from its ready snapshot have
exited. The script permits traversal of the lab root while keeping each
account's state private. It uses distinct account-local
generations, rejects foreign channel access and generation offers, and checks
validated shadow replies and ordinary Push output. A second startup switches one
account to deliver while the other stays on shadow: the first gets its item once,
ahead of Push, and its cookie appears only in its own database. A third
startup gives the other account an unusable Pull file: that account keeps Push,
and the first one is offered its stored cookie as another context. A fourth
startup turns on messages: an urgent message of the second account enters a running
turn of the first one once, through a scripted native owner that the second account
cannot open. Logs stay in the lab root. Discard the VM after collecting the result. The harness is the
repository's synthetic Claude stand-in.
