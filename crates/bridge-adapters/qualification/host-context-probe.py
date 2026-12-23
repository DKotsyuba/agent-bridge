#!/usr/bin/env python3
"""Opt-in probe: do the real Claude Code and Codex CLIs apply Bridge hook context?

Runs the installed `claude` and `codex` against a local stand-in model API and a
private `bridge-native-daemon` with a deliver generation. No account, no real
model, no network: every scenario runs inside its own `bwrap` sandbox with a
private network namespace (loopback only), a cleared environment and no view of
any real home directory. Only the two CLI installations are mounted, read-only.

Claude Code is driven headless (`-p` with stream-json input and output), Codex
through `codex app-server`, so one host process serves several turns.

Scenarios, each repeated `--runs` times with fresh homes and a fresh daemon:

- `flow`: SessionStart (G1), UserPromptSubmit (G2), PreToolUse (G3) and
  PostToolUse (G4) context, then a manual compaction (G5);
- `autocompact`: a compaction that the host starts itself in the middle of a
  turn (G5);
- `timeout`: every hook exceeds the host timeout, once before it prints and
  once after it has printed its context (G6);
- `reload`: the hook configuration changes under a running session (G9);
- `direct` (Codex): the same checks for a model that calls the shell directly,
  not through code mode;
- `trust` (Codex): which changes of a hook command drop its trust.

Every scenario also requires that no marker appears twice in any model request.

Usage, after `cargo build --offline --locked -p bridge-adapters --bins`:

    python3 -I host-context-probe.py --bin-dir target/debug \
        --claude PATH --codex PATH [--runs 3] [--host HOST] [--scenario NAME]

Needs Linux, unprivileged `bwrap` and a short, disk-backed `TMPDIR` (or
`--work-dir`). Exit status is 0 only when every check of every run passed.
Observations (G9, Codex trust) are printed as values; they fail only when a run
could not observe them or when runs disagree. The full record, including every
model request, stays under the work directory.
"""

import argparse
import collections
import json
import os
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

LAB = Path("/probe")
"""Root of the disposable state inside the sandbox."""
CHANNEL = LAB / "ch" / "c.sock"
"""Bridge adapter channel inside the sandbox."""
HOOK = LAB / "bin" / "bridge-hook"
"""The product hook inside the sandbox."""
EVENTS = ("SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse")
"""The four Pull events."""
TOOL_EVENTS = ("PreToolUse", "PostToolUse")
"""Events that carry a tool call."""
MARKER = re.compile(r"BPM-([A-Za-z]+)-([a-z]+)-([0-9a-f]{8})-BPM")
"""One marker: event, SessionStart source (or `none`) and a unique nonce."""
COMMAND = "echo probe-tool &&\n  echo 'two words'"
"""The shell command every scripted tool call runs."""
OUTPUT = "probe-tool\ntwo words"
"""What that command prints."""
HOOK_TIMEOUT = 10
"""Native hook timeout in seconds outside the timeout scenario."""
SHORT_TIMEOUT = 3
"""Native hook timeout in seconds in the timeout scenario."""
SLOW = 8
"""Seconds a hook takes in the timeout scenario."""
SCENARIOS = {
    "claude": ("flow", "autocompact", "timeout", "reload"),
    "codex": ("flow", "autocompact", "timeout", "reload", "direct", "trust"),
}
"""Scenarios per host."""

PRODUCER = """#!/usr/bin/python3
import json, sys, time, uuid
from pathlib import Path
request = json.loads(sys.stdin.readline())
event = request["event"]["name"]
source = request["event"].get("source") or "none"
marker = f"BPM-{event}-{source}-{uuid.uuid4().hex[:8]}-BPM"
with open("/probe/producer.log", "a") as log:
    log.write(json.dumps({"marker": marker, "event": event, "source": source,
                          "context_gen": request["actor"]["context_gen"]}) + "\\n")
slow = Path("/probe/slow-producer")
if slow.exists():
    time.sleep(float(slow.read_text()))
print(json.dumps({"protocol": "bridge.pull.v1", "request_id": request["request_id"],
                  "status": "ok", "items": [{"kind": "probe.marker", "text": marker}],
                  "diag": {"code": "ok", "ms": 1}}), flush=True)
"""
"""Pull producer: one unique marker per call."""

RECORDER = """#!/usr/bin/python3
import json, sys
payload = json.loads(sys.stdin.read())
with open("/probe/record.log", "a") as log:
    log.write(json.dumps({"label": sys.argv[1], "payload": payload}) + "\\n")
"""
"""A second hook command that records the native payload and prints nothing."""

LINGER = """#!/bin/sh
out=$("$@")
printf '%%s\\n' "$out" >>/probe/printed.log
printf '%%s\\n' "$out"
exec sleep %d
""" % SLOW
"""Runs the hook, passes on what it printed, then outlives the host timeout."""


def lines(path):
    """JSON lines of `path`, or nothing when it does not exist."""
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line]


def write(path, text, mode=0o600):
    """Atomically replaces `path` with `text` and `mode`."""
    temporary = path.with_name(path.name + ".new")
    temporary.write_text(text)
    temporary.chmod(mode)
    temporary.replace(path)


# --------------------------------------------------------------------------
# Stand-in model API
# --------------------------------------------------------------------------


class Api:
    """Scripted Anthropic Messages and OpenAI Responses stand-in on loopback."""

    def __init__(self):
        """Starts serving on a free port and records every model request."""
        self.requests = []
        self.tool_next = False
        self.heavy_next = False
        self.lock = threading.Lock()
        api = self

        class Handler(BaseHTTPRequestHandler):
            """One connection."""

            def log_message(self, format, *args):
                """Keeps stderr for the daemon and the hosts."""

            def do_GET(self):
                """Nothing but the two model endpoints exists."""
                self.send_response(404)
                self.send_header("content-length", "0")
                self.end_headers()

            do_HEAD = do_GET

            def do_POST(self):
                """Answers one model request."""
                length = int(self.headers.get("content-length", 0))
                body = json.loads(self.rfile.read(length) or b"{}")
                path = self.path.split("?")[0]
                if path == "/v1/messages":
                    self.stream(api.anthropic(body))
                elif path == "/v1/messages/count_tokens":
                    data = b'{"input_tokens":10}'
                    self.send_response(200)
                    self.send_header("content-type", "application/json")
                    self.send_header("content-length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                elif path == "/v1/responses":
                    self.stream(api.responses(body))
                else:
                    self.do_GET()

            def stream(self, events):
                """Sends `events` as one server-sent event stream."""
                self.send_response(200)
                self.send_header("content-type", "text/event-stream")
                self.send_header("connection", "close")
                self.end_headers()
                for event in events:
                    data = f"event: {event['type']}\ndata: {json.dumps(event)}\n\n"
                    self.wfile.write(data.encode())
                self.close_connection = True

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def record(self, body, main, compaction):
        """Stores one request; returns its number and the scripted flags."""
        with self.lock:
            text = json.dumps(body)
            entry = {
                "n": len(self.requests),
                "main": main,
                "compaction": compaction,
                "markers": collections.Counter(m.group(0) for m in MARKER.finditer(text)),
                "body": body,
            }
            self.requests.append(entry)
            tool = heavy = False
            if main and not compaction:
                tool, self.tool_next = self.tool_next, False
                if tool:
                    heavy, self.heavy_next = self.heavy_next, False
            return entry["n"], tool, heavy

    def anthropic(self, body):
        """One Anthropic Messages stream."""
        messages = body.get("messages", [])
        answered = [i for i, m in enumerate(messages) if m.get("role") == "assistant"]
        tail = json.dumps(messages[answered[-1] + 1 :] if answered else messages[-1:])
        compaction = bool(answered) and "<summary>" in tail
        main = any(t.get("name") == "Bash" for t in body.get("tools", []))
        n, tool, heavy = self.record(body, main, compaction)
        used = 180_000 if heavy else 10
        if tool:
            block = {"type": "tool_use", "id": f"toolu_{n:04}", "name": "Bash", "input": {}}
            delta = {
                "type": "input_json_delta",
                "partial_json": json.dumps({"command": COMMAND, "description": "probe"}),
            }
        else:
            block = {"type": "text", "text": ""}
            text = "<summary>probe summary</summary>" if compaction else "ok"
            delta = {"type": "text_delta", "text": text}
        message = {
            "id": f"msg_{n:04}",
            "type": "message",
            "role": "assistant",
            "model": body.get("model"),
            "content": [],
            "stop_reason": None,
            "stop_sequence": None,
            "usage": {"input_tokens": used, "output_tokens": 1},
        }
        return [
            {"type": "message_start", "message": message},
            {"type": "content_block_start", "index": 0, "content_block": block},
            {"type": "content_block_delta", "index": 0, "delta": delta},
            {"type": "content_block_stop", "index": 0},
            {
                "type": "message_delta",
                "delta": {"stop_reason": "tool_use" if tool else "end_turn", "stop_sequence": None},
                "usage": {"input_tokens": used, "output_tokens": 5},
            },
            {"type": "message_stop"},
        ]

    def responses(self, body):
        """One OpenAI Responses stream."""
        items = body.get("input", [])
        compaction = bool(items) and "next LLM" in json.dumps(items[-1])
        n, tool, heavy = self.record(body, True, compaction)
        used = 180_000 if heavy else 10
        code_mode = any(
            nested.get("name") == "exec"
            for item in items
            if item.get("type") == "additional_tools"
            for space in item.get("tools", [])
            for nested in space.get("tools", [])
        )
        if tool and code_mode:
            script = f"const r = await tools.exec_command({{cmd: {json.dumps(COMMAND)}}}); text(r.output);"
            item = {
                "type": "custom_tool_call",
                "namespace": "functions",
                "name": "exec",
                "call_id": f"call_{n}",
                "input": script,
            }
        elif tool:
            item = {
                "type": "function_call",
                "name": "exec_command",
                "arguments": json.dumps({"cmd": COMMAND}),
                "call_id": f"call_{n}",
            }
        else:
            item = {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": "probe summary" if compaction else "ok"}],
            }
        response = {"id": f"resp_{n}"}
        usage = {
            "input_tokens": used,
            "input_tokens_details": None,
            "output_tokens": 5,
            "output_tokens_details": None,
            "total_tokens": used + 5,
        }
        return [
            {"type": "response.created", "response": response},
            {"type": "response.output_item.done", "output_index": 0, "item": item},
            {"type": "response.completed", "response": {**response, "usage": usage}},
        ]


# --------------------------------------------------------------------------
# Bridge daemon
# --------------------------------------------------------------------------


def start_daemon(declared_timeout_ms):
    """Starts a private daemon whose deliver generations are 2 and 3.

    `declared_timeout_ms` is the host timeout the Pull configuration claims. The
    timeout scenario claims more than the host really allows, so that the host,
    not Bridge, is what gives up.
    """
    for harness_dir in (LAB / "ch", LAB / "db"):
        harness_dir.mkdir(mode=0o700, exist_ok=True)
    write(LAB / "bin" / "producer", PRODUCER, 0o700)
    timeouts = ", ".join(f"{event} = {declared_timeout_ms}" for event in EVENTS)
    pull = f"version = 1\ndeliver_generations = [2, 3]\n"
    for harness in ("claude-code", "codex"):
        pull += (
            f"[harness.{harness}]\nevents = {json.dumps(list(EVENTS))}\n"
            f"host_timeout_ms = {{ {timeouts} }}\n"
        )
    producer = json.dumps(str(LAB / "bin" / "producer"))
    pull += f"""[[producer]]
name = "probe"
order = 1
events = {json.dumps(list(EVENTS))}
tools.claude-code = ["*"]
tools.codex = ["*"]
fields = ["session_id", "hook_event_name", "source"]
deadline_ms = {max(declared_timeout_ms - 2000, 1000)}
max_bytes = 1024
argv.claude-code = [{producer}]
argv.codex = [{producer}]
"""
    write(LAB / "pull.toml", pull)
    config = f"""database = "{LAB}/db/bridge.db"
socket = "{LAB}/db/core.sock"
[limits]
max_admitted_events = 1000
[pull]
config = "{LAB}/pull.toml"
[adapters]
channel = "{CHANNEL}"
host_id = "probe-host"
"""
    for harness, namespace in (("ClaudeCode", "claude-probe"), ("Codex", "codex-probe")):
        config += (
            f'[[adapters.harnesses]]\nharness = "{harness}"\nnamespace = "{namespace}"\n'
            "inject = true\nmessage = false\n"
        )
    write(LAB / "bridge.toml", config)
    log = open(LAB / "daemon.log", "a")
    daemon = subprocess.Popen(
        [str(LAB / "bin" / "bridge-native-daemon"), str(LAB / "bridge.toml")],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=log,
    )
    for _ in range(200):
        if CHANNEL.exists() and "native_daemon_started" in (LAB / "daemon.log").read_text():
            return daemon
        if daemon.poll() is not None:
            break
        time.sleep(0.05)
    raise RuntimeError("daemon did not start: " + (LAB / "daemon.log").read_text()[-2000:])


# --------------------------------------------------------------------------
# Hook configuration and hosts
# --------------------------------------------------------------------------


def hook_config(harness, events=EVENTS, generation=2, label="A", timeout=HOOK_TIMEOUT,
                wrapper=None, channel=CHANNEL, extra=""):
    """The native hook table: the Bridge hook and a recorder on each event."""
    command = f"{HOOK} {channel} {harness} --pull-gen {generation}{extra}"
    if wrapper:
        command = f"{wrapper} {command}"
    table = {}
    for event in events:
        group = {
            "hooks": [
                {"type": "command", "command": command, "timeout": timeout},
                {"type": "command", "command": f"{LAB}/bin/record {label}", "timeout": HOOK_TIMEOUT},
            ]
        }
        if event in TOOL_EVENTS:
            group["matcher"] = "*"
        table[event] = [group]
    return {"hooks": table}


class Lines:
    """A child process that speaks JSON lines."""

    def __init__(self, argv, env):
        """Starts `argv` with exactly `env`."""
        self.process = subprocess.Popen(
            argv,
            env=env,
            cwd=LAB / "work",
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=open(LAB / "host.err", "a"),
            text=True,
        )
        self.inbox = queue.Queue()
        threading.Thread(target=self.pump, daemon=True).start()

    def pump(self):
        """Queues every output line."""
        with open(LAB / "host.out", "a") as out:
            for line in self.process.stdout:
                out.write(line)
                out.flush()
                try:
                    self.inbox.put(json.loads(line))
                except ValueError:
                    pass
        self.inbox.put(None)

    def send(self, message):
        """Writes one message."""
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()

    def until(self, wanted, seconds=90):
        """The next message for which `wanted` holds."""
        deadline = time.monotonic() + seconds
        while True:
            message = self.inbox.get(timeout=max(deadline - time.monotonic(), 0.01))
            if message is None:
                raise RuntimeError("host exited")
            if wanted(message):
                return message

    def close(self):
        """Closes the input and waits, then kills."""
        try:
            self.process.stdin.close()
            self.process.wait(15)
        except (OSError, subprocess.TimeoutExpired):
            self.process.kill()
            self.process.wait()


class Claude:
    """One disposable Claude Code home and at most one running session."""

    harness = "claude-code"

    def __init__(self, api, auto_compact=False, model=None):
        """Prepares the home; `auto_compact` lowers the compaction window."""
        del model
        self.api = api
        self.auto_compact = auto_compact
        self.home = LAB / "claude"
        self.home.mkdir(mode=0o700, exist_ok=True)
        self.session = None

    def configure(self, config):
        """Writes `settings.json`."""
        write(self.home / "settings.json", json.dumps(config, indent=1))

    def start(self):
        """Starts one headless session."""
        argv = [
            os.environ["PROBE_CLAUDE"], "-p", "--verbose",
            "--input-format", "stream-json", "--output-format", "stream-json",
            "--allowedTools", "Bash",
        ]
        if self.auto_compact:
            argv += ["--autocompact", "100000"]
        env = {
            **os.environ,
            "CLAUDE_CONFIG_DIR": str(self.home),
            "CLAUDE_CODE_TMPDIR": str(LAB / "tmp"),
            "ANTHROPIC_BASE_URL": self.api.url,
            "ANTHROPIC_API_KEY": "sk-ant-dummy-host-context-probe",
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
            "DISABLE_AUTOUPDATER": "1",
        }
        self.session = Lines(argv, env)

    def turn(self, text):
        """Sends one user message and waits for its result."""
        self.session.send({"type": "user", "message": {"role": "user", "content": text}})
        result = self.session.until(lambda m: m.get("type") == "result")
        if result.get("is_error"):
            raise RuntimeError(f"turn failed: {json.dumps(result)[:500]}")

    def compact(self):
        """Compacts the running session."""
        self.turn("/compact")

    def close(self):
        """Ends the session."""
        if self.session:
            self.session.close()
            self.session = None


class Codex:
    """One disposable `CODEX_HOME` and at most one running app server thread."""

    harness = "codex"

    def __init__(self, api, auto_compact=False, model=None):
        """Writes the provider configuration of the stand-in."""
        self.api = api
        self.home = LAB / "codex"
        self.home.mkdir(mode=0o700, exist_ok=True)
        top = 'model_provider = "standin"\napproval_policy = "never"\n'
        top += 'sandbox_mode = "danger-full-access"\ncheck_for_update_on_startup = false\n'
        if model:
            top += f"model = {json.dumps(model)}\n"
        if auto_compact:
            top += "model_auto_compact_token_limit = 100000\n"
        self.base = top + f"""[analytics]
enabled = false
[model_providers.standin]
name = "standin"
base_url = "{api.url}/v1"
wire_api = "responses"
env_key = "STANDIN_KEY"
request_max_retries = 0
stream_max_retries = 0
[projects."{LAB}/work"]
trust_level = "trusted"
"""
        write(self.home / "config.toml", self.base)
        self.server = None
        self.thread = None
        self.ids = 0

    def serve(self):
        """Starts an app server and returns it initialized."""
        env = {**os.environ, "CODEX_HOME": str(self.home), "STANDIN_KEY": "dummy"}
        server = Lines([os.environ["PROBE_CODEX"], "app-server"], env)
        self.call(server, "initialize", {"clientInfo": {"name": "probe", "version": "1"}})
        server.send({"method": "initialized"})
        return server

    def call(self, server, method, params):
        """One JSON-RPC call."""
        self.ids += 1
        number = self.ids
        server.send({"id": number, "method": method, "params": params})
        reply = server.until(lambda m: m.get("id") == number and "method" not in m)
        if "error" in reply:
            raise RuntimeError(f"{method}: {reply['error']}")
        return reply["result"]

    def hooks(self):
        """The hooks a fresh app server lists for the work directory."""
        server = self.serve()
        try:
            return self.call(server, "hooks/list", {"cwds": [str(LAB / "work")]})["data"][0]["hooks"]
        finally:
            server.close()

    def trust_state(self):
        """Trust records for every hook as currently configured."""
        return {h["key"]: {"trusted_hash": h["currentHash"]} for h in self.hooks()}

    def trust(self, state):
        """Records trust in this disposable home only."""
        text = self.base
        for key, value in state.items():
            text += f"[hooks.state.{json.dumps(key)}]\ntrusted_hash = {json.dumps(value['trusted_hash'])}\n"
        write(self.home / "config.toml", text)

    def reload_trust(self, state):
        """Records trust through the running server, as its own UI would."""
        self.call(self.server, "config/batchWrite", {
            "edits": [{"keyPath": "hooks.state", "value": state, "mergeStrategy": "upsert"}],
            "reloadUserConfig": True,
        })

    def configure(self, config, trust=True):
        """Writes `hooks.json` and, unless told otherwise, trusts it."""
        write(self.home / "hooks.json", json.dumps(config, indent=1))
        if trust:
            self.trust(self.trust_state())

    def start(self):
        """Starts one app server with one thread."""
        self.server = self.serve()
        self.thread = self.call(self.server, "thread/start", {"cwd": str(LAB / "work")})["thread"]["id"]

    def finished(self):
        """Waits for the running turn to complete."""
        done = self.server.until(lambda m: m.get("method") == "turn/completed")
        if done["params"]["turn"].get("status") != "completed":
            raise RuntimeError(f"turn failed: {json.dumps(done)[:500]}")

    def turn(self, text):
        """Sends one user message and waits for the turn."""
        self.call(self.server, "turn/start", {
            "threadId": self.thread, "input": [{"type": "text", "text": text}],
        })
        self.finished()

    def compact(self):
        """Compacts the running thread."""
        self.call(self.server, "thread/compact/start", {"threadId": self.thread})
        self.finished()

    def close(self):
        """Ends the app server."""
        if self.server:
            self.server.close()
            self.server = None


HOSTS = {"claude": Claude, "codex": Codex}
"""Host drivers by name."""


# --------------------------------------------------------------------------
# Scenarios
# --------------------------------------------------------------------------


class Result:
    """Checks and observations of one run."""

    def __init__(self):
        """Empty."""
        self.checks = {}
        self.observed = {}
        self.notes = {}

    def check(self, name, holds, detail=""):
        """Records a requirement; repeated names must all hold."""
        passed, details = self.checks.get(name, (True, []))
        if not holds and detail:
            details = details + [detail]
        self.checks[name] = (passed and bool(holds), details)


def markers(event, source=None):
    """Markers the producer issued for `event` (and `source`), oldest first."""
    return [
        entry["marker"]
        for entry in lines(LAB / "producer.log")
        if entry["event"] == event and (source is None or entry["source"] == source)
    ]


def mains(api, start=0):
    """Model requests of the conversation itself from `start` on."""
    return [r for r in api.requests[start:] if r["main"] and not r["compaction"]]


def present(result, name, request, issued, what):
    """Requires that `request` carries exactly one of the `issued` markers, once."""
    found = {m: request["markers"][m] for m in issued if request["markers"][m]} if request else {}
    result.check(name, list(found.values()) == [1],
                 f"{what}: request {request and request['n']} has {found} of {len(issued)} issued")


def once(result, api):
    """Requires that no request repeats a marker."""
    twice = [(r["n"], m, c) for r in api.requests for m, c in r["markers"].items() if c > 1]
    result.check("once", not twice, str(twice))


def calls(result, api, **expected):
    """Requires one Bridge call per hook occurrence, each reaching a model request."""
    issued = collections.Counter(
        e["event"] if e["event"] != "SessionStart" else f"SessionStart_{e['source']}"
        for e in lines(LAB / "producer.log")
    )
    result.check("one marker per hook occurrence", issued == collections.Counter(expected),
                 f"issued {dict(issued)}, expected {expected}")
    lost = [e["marker"] for e in lines(LAB / "producer.log")
            if not any(r["markers"][e["marker"]] for r in api.requests)]
    result.check("every marker reached a model request", not lost, str(lost))


def ran_tool(request):
    """Whether `request` carries the output of the scripted command."""
    return bool(request) and json.dumps(OUTPUT)[1:-1] in json.dumps(request["body"])


def tool_turn(host, api, text, heavy=False):
    """One turn with one shell call; returns its conversation requests."""
    start = len(api.requests)
    api.tool_next, api.heavy_next = True, heavy
    host.turn(text)
    return mains(api, start), start


def payloads(event):
    """Native payloads the recorder saw for `event`."""
    return [r["payload"] for r in lines(LAB / "record.log") if r["payload"]["hook_event_name"] == event]


def shape(result):
    """Records and checks the native shape of a shell call in PreToolUse."""
    seen = payloads("PreToolUse")
    payload = seen[0] if seen else {}
    tool_input = payload.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    result.check("shape: tool_name is Bash", payload.get("tool_name") == "Bash", repr(payload.get("tool_name")))
    result.check("shape: tool_input.command is one string", command == COMMAND, repr(tool_input))
    result.observed["PreToolUse shell payload"] = (
        f"tool_name={payload.get('tool_name')!r} tool_input keys="
        f"{sorted(tool_input) if isinstance(tool_input, dict) else type(tool_input).__name__}"
    )


def context_points(result, host, api):
    """One session start and one turn with a tool call: G1 to G4."""
    requests, start = tool_turn(host, api, "first prompt")
    first = requests[0] if requests else None
    result.check("G1 SessionStart in first request", first is not None and first["n"] == start == 0,
                 f"first conversation request is {first and first['n']}")
    present(result, "G1 SessionStart in first request", first, markers("SessionStart", "startup"), "startup")
    present(result, "G2 UserPromptSubmit in same turn", first, markers("UserPromptSubmit"), "first turn")
    after = requests[1] if len(requests) > 1 else None
    result.check("tool call ran", ran_tool(after))
    for name, event in (("G3 PreToolUse reaches model", "PreToolUse"),
                        ("G4 PostToolUse reaches model", "PostToolUse")):
        issued = markers(event)
        present(result, name, after, issued, "after the call")
        result.check(name, first is not None and not any(first["markers"][m] for m in issued),
                     "present before the call")
    before = len(markers("UserPromptSubmit"))
    mark = len(api.requests)
    host.turn("second prompt")
    second = next(iter(mains(api, mark)), None)
    present(result, "G2 UserPromptSubmit in same turn", second,
            markers("UserPromptSubmit")[before:], "second turn")


def flow(result, host, api):
    """G1 to G4, then G5 after a manual compaction."""
    host.configure(hook_config(host.harness))
    host.start()
    context_points(result, host, api)
    mark = len(api.requests)
    host.compact()
    host.turn("after compaction")
    compactions = [r for r in api.requests[mark:] if r["compaction"]]
    result.check("G5 SessionStart after manual compaction", bool(compactions), "no compaction request")
    next_request = next(iter(mains(api, compactions[-1]["n"] + 1)), None) if compactions else None
    present(result, "G5 SessionStart after manual compaction", next_request,
            markers("SessionStart", "compact"), "next request")
    shape(result)
    calls(result, api, SessionStart_startup=1, SessionStart_compact=1, UserPromptSubmit=3,
          PreToolUse=1, PostToolUse=1)
    if host.harness == "codex":
        form = any('"custom_tool_call"' in json.dumps(r["body"]) for r in api.requests)
        result.check("shell call went through code mode", form)
    once(result, api)


def direct(result, host, api):
    """The context points with a model that calls the shell directly."""
    host.configure(hook_config(host.harness))
    host.start()
    context_points(result, host, api)
    tools = json.dumps(mains(api)[0]["body"].get("tools", []))
    result.check("direct shell tool offered", '"exec_command"' in tools, tools[:200])
    shape(result)
    calls(result, api, SessionStart_startup=1, UserPromptSubmit=2, PreToolUse=1, PostToolUse=1)
    once(result, api)


def autocompact(result, host, api):
    """G5 when the host compacts by itself between a tool call and its answer."""
    host.configure(hook_config(host.harness))
    host.start()
    host.turn("small prompt")
    mark = len(api.requests)
    requests, _ = tool_turn(host, api, "large prompt", heavy=True)
    compactions = [r for r in api.requests[mark:] if r["compaction"]]
    result.check("compaction happened mid-turn",
                 bool(compactions) and bool(requests) and compactions[0]["n"] > requests[0]["n"],
                 f"compaction requests: {[r['n'] for r in compactions]}")
    after = next(iter(mains(api, compactions[-1]["n"] + 1)), None) if compactions else None
    result.check("compaction happened mid-turn", after is not None and after in requests,
                 "no conversation request of the same turn follows the compaction")
    present(result, "G5 SessionStart after automatic compaction", after,
            markers("SessionStart", "compact"), "next request")
    carried = {MARKER.fullmatch(m).group(1) for m in after["markers"]} if after else set()
    result.observed["hook context of the compacted turn still in the next request"] = (
        " ".join(f"{event}={'yes' if event in carried else 'no'}" for event in EVENTS[1:])
    )
    calls(result, api, SessionStart_startup=1, SessionStart_compact=1, UserPromptSubmit=2,
          PreToolUse=1, PostToolUse=1)
    once(result, api)


def timeout(result, host, api):
    """G6: the hook is killed before it prints, then after it has printed."""
    events = ", ".join(EVENTS)
    for variant, wrapper in (("before printing", None), ("after printing", f"{LAB}/bin/linger")):
        name = f"G6 timed out {variant}: host continues without the text"
        api.requests.clear()
        for log in ("producer.log", "record.log", "printed.log"):
            (LAB / log).unlink(missing_ok=True)
        if wrapper is None:
            (LAB / "slow-producer").write_text(str(SLOW))
        else:
            (LAB / "slow-producer").unlink(missing_ok=True)
        host.configure(hook_config(host.harness, timeout=SHORT_TIMEOUT, wrapper=wrapper))
        started = time.monotonic()
        host.start()
        requests, _ = tool_turn(host, api, f"slow hooks {variant}")
        host.turn("another prompt")
        elapsed = time.monotonic() - started
        time.sleep(SLOW - SHORT_TIMEOUT + 1)
        host.turn("a late prompt")
        host.close()
        issued = {event: markers(event) for event in EVENTS}
        result.check(name, all(issued.values()), f"not every hook of {events} reached Bridge: {issued}")
        if wrapper:
            printed = (LAB / "printed.log").read_text() if (LAB / "printed.log").exists() else ""
            unprinted = [m for found in issued.values() for m in found[:1] if m not in printed]
            result.check(name, not unprinted, f"the hook had not printed {unprinted}")
        # Five blocking hook points: a host that waited for the hooks takes SLOW each.
        result.check(name, elapsed < 5 * SLOW - SHORT_TIMEOUT, f"host waited for the hooks: {elapsed:.1f}s")
        leaked = [(r["n"], dict(r["markers"])) for r in api.requests if r["markers"]]
        result.check(name, not leaked, f"text reached the model: {leaked}")
        result.check(name, len(requests) > 1 and ran_tool(requests[1]), "tool call or turn did not finish")
        result.notes[f"{variant}: seconds for two turns"] = round(elapsed, 1)
    once(result, api)


def labels(start):
    """Which configuration ran each event among recorder entries from `start`."""
    seen = collections.defaultdict(set)
    for entry in lines(LAB / "record.log")[start:]:
        seen[entry["payload"]["hook_event_name"]].add(entry["label"])
    return {event: "+".join(sorted(seen[event])) if event in seen else "-" for event in EVENTS}


def reload(result, host, api):
    """G9: change commands and add PreToolUse under a running session."""
    old_events = ("SessionStart", "UserPromptSubmit", "PostToolUse")
    host.configure(hook_config(host.harness, events=old_events, generation=2, label="A"))
    host.start()
    tool_turn(host, api, "before the change")
    baseline = labels(0)
    result.check("G9 original configuration ran",
                 baseline == {"SessionStart": "A", "UserPromptSubmit": "A", "PreToolUse": "-", "PostToolUse": "A"},
                 str(baseline))
    new = hook_config(host.harness, generation=3, label="B")

    def observe(name):
        """One tool turn; records which configuration ran and what arrived."""
        mark = len(lines(LAB / "record.log"))
        issued = {event: len(markers(event)) for event in EVENTS}
        requests, start = tool_turn(host, api, name)
        ran = labels(mark)
        delivered = sorted({
            event for event in EVENTS
            for m in markers(event)[issued[event]:]
            if any(r["markers"][m] for r in api.requests[start:])
        })
        result.observed[f"G9 {name}"] = (
            " ".join(f"{event}={ran[event]}" for event in EVENTS if event != "SessionStart")
            + f" bridge-delivered={delivered}"
        )

    if host.harness == "codex":
        host.configure(new, trust=False)
        time.sleep(3)
        observe("1 file changed, not yet trusted")
        state = host.trust_state()
        host.trust(state)
        time.sleep(3)
        observe("2 trust written to config.toml")
        host.reload_trust(state)
        time.sleep(3)
        observe("3 after config reload by the server")
    else:
        host.configure(new)
        time.sleep(3)
        observe("1 file changed")
    mark = len(lines(LAB / "record.log"))
    host.compact()
    host.turn("after compaction")
    result.observed["G9 SessionStart after compaction"] = labels(mark)["SessionStart"]
    host.close()
    mark = len(lines(LAB / "record.log"))
    host.start()
    tool_turn(host, api, "a new session")
    fresh = labels(mark)
    result.check("G9 new session runs the changed configuration",
                 fresh == {event: "B" for event in EVENTS}, str(fresh))
    once(result, api)


def trust(result, host, api):
    """Codex: which changes of a hook definition drop recorded trust."""
    original = hook_config(host.harness)
    host.configure(original)
    host.start()
    host.turn("trusted")
    host.close()
    result.check("trusted hooks run", bool(markers("UserPromptSubmit")))

    def statuses():
        """Trust status of the Bridge hooks, without the recorder's."""
        return "/".join(sorted({h["trustStatus"] for h in host.hooks() if "bridge-hook" in h["command"]}))

    variants = {
        "--pull-gen 2 to 3": hook_config(host.harness, generation=3),
        "channel path": hook_config(host.harness, channel=LAB / "ch" / "other.sock"),
        "appended argument": hook_config(host.harness, extra=" --unused"),
        "timeout only": hook_config(host.harness, timeout=HOOK_TIMEOUT + 1),
    }
    for name, config in variants.items():
        host.configure(config, trust=False)
        result.observed[f"trust after changing {name}"] = statuses()
    host.configure(variants["--pull-gen 2 to 3"], trust=False)
    before, recorded = len(markers("UserPromptSubmit")), len(lines(LAB / "record.log"))
    mark = len(api.requests)
    host.start()
    host.turn("changed generation, old trust")
    host.close()
    ran = len(markers("UserPromptSubmit")) > before
    result.check("recorder (unchanged command) still ran", len(lines(LAB / "record.log")) > recorded)
    result.observed["changed --pull-gen with old trust"] = (
        "Bridge hook ran" if ran or any(r["markers"] for r in api.requests[mark:]) else "Bridge hook skipped"
    )
    host.configure(original, trust=False)
    result.observed["trust after reverting"] = statuses()
    write(HOOK.with_name("record"), RECORDER + "# changed program, same command\n", 0o700)
    result.observed["trust after changing the program behind an unchanged command"] = "/".join(
        sorted({h["trustStatus"] for h in host.hooks() if h["command"].startswith(f"{LAB}/bin/record")})
    )
    once(result, api)


def inner(host_name, scenario):
    """Runs one scenario inside the sandbox and writes `result.json`."""
    for directory in ("home", "tmp", "work"):
        (LAB / directory).mkdir(mode=0o700, exist_ok=True)
    write(LAB / "bin" / "record", RECORDER, 0o700)
    write(LAB / "bin" / "linger", LINGER, 0o700)
    result = Result()
    daemon = host = None
    try:
        api = Api()
        daemon = start_daemon(30_000 if scenario == "timeout" else HOOK_TIMEOUT * 1000)
        host = HOSTS[host_name](
            api,
            auto_compact=scenario == "autocompact",
            model="gpt-5.5" if scenario == "direct" else None,
        )
        globals()[scenario](result, host, api)
        (LAB / "requests.json").write_text(json.dumps(api.requests))
        result.notes["model requests"] = len(api.requests)
    except Exception as error:  # every failure is a failed run, with its cause
        result.check("scenario completed", False, f"{type(error).__name__}: {error}")
    finally:
        if host:
            host.close()
        if daemon:
            daemon.terminate()
            daemon.wait(10)
    log = (LAB / "daemon.log").read_text() if (LAB / "daemon.log").exists() else ""
    events = collections.Counter(re.findall(r'"event":"([a-z_]+)"', log))
    result.notes["daemon log"] = dict(events)
    (LAB / "result.json").write_text(json.dumps(
        {"checks": result.checks, "observed": result.observed, "notes": result.notes}, indent=1))


# --------------------------------------------------------------------------
# Outer stage: one sandbox per run
# --------------------------------------------------------------------------


def private(path):
    """Creates `path` for this user only, without inherited ACLs.

    Bridge refuses group-writable paths, which a default ACL would produce.
    """
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    for name in ("system.posix_acl_default", "system.posix_acl_access"):
        try:
            os.removexattr(path, name)
        except OSError:
            pass
    path.chmod(0o700)
    return path


def sandbox(lab, claude, codex, argv):
    """The `bwrap` command that runs `argv` with `lab` as its only writable tree."""
    release = codex.parent.parent if (codex.parent.parent / "codex-package.json").exists() else None
    codex_inside = f"/opt/codex/{codex.relative_to(release)}" if release else "/opt/codex/codex"
    command = [
        "bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
        "--ro-bind", "/usr", "/usr",
    ]
    for link in ("bin", "sbin", "lib", "lib64"):
        command += ["--symlink", f"usr/{link}", f"/{link}"]
    for name in ("/etc/passwd", "/etc/group", "/etc/ld.so.cache"):
        command += ["--ro-bind", name, name]
    command += ["--proc", "/proc", "--dev", "/dev", "--bind", str(lab), str(LAB)]
    command += ["--ro-bind", str(claude), "/opt/claude/claude"]
    command += ["--ro-bind", str(release or codex), "/opt/codex" if release else codex_inside]
    environment = {
        "PATH": "/usr/bin:/bin",
        "HOME": f"{LAB}/home",
        "TMPDIR": f"{LAB}/tmp",
        "LANG": "C.UTF-8",
        "SHELL": "/bin/bash",
        "PROBE_CLAUDE": "/opt/claude/claude",
        "PROBE_CODEX": codex_inside,
    }
    for name, value in environment.items():
        command += ["--setenv", name, value]
    return command + ["--chdir", str(LAB)] + argv


def version(lab, claude, codex, host):
    """The CLI's own version line, asked inside a sandbox."""
    command = sandbox(lab, claude, codex, [])
    binary = command[command.index(f"PROBE_{host.upper()}") + 1]
    output = subprocess.run(command + [binary, "--version"], capture_output=True, text=True, timeout=60)
    return (output.stdout.strip().splitlines() or [output.stderr.strip()])[-1]


def report(runs, results, versions):
    """Prints the table and the observations; returns the number of failures."""
    table = collections.OrderedDict()
    observed = collections.OrderedDict()
    for (host, scenario, run), result in results.items():
        for name, (passed, details) in result["checks"].items():
            table.setdefault((host, scenario, name), {})[run] = (passed, details)
        for name, value in result["observed"].items():
            observed.setdefault((host, scenario, name), {})[run] = value
    failures = 0
    head = " | ".join(f"run {run}" for run in range(1, runs + 1))
    print("\n" + " ".join(f"{host}: {version}" for host, version in versions.items()))
    print(f"\n| host | scenario | probe | {head} |\n|---|---|---|{'---|' * runs}")
    for (host, scenario, name), by_run in table.items():
        cells = []
        for run in range(1, runs + 1):
            # A check is absent from a run only when the scenario aborted.
            passed = by_run.get(run, (name == "scenario completed", []))[0]
            cells.append("pass" if passed else "FAIL")
            failures += not passed
        print(f"| {host} | {scenario} | {name} | {' | '.join(cells)} |")
    print(f"\n| host | scenario | observation | {head} |\n|---|---|---|{'---|' * runs}")
    for (host, scenario, name), by_run in observed.items():
        cells = [by_run.get(run, "MISSING") for run in range(1, runs + 1)]
        if len(set(cells)) != 1 or "MISSING" in cells:
            failures += 1
            name += " (RUNS DISAGREE)"
        print(f"| {host} | {scenario} | {name} | {' | '.join(cells)} |")
    for (host, scenario, name), by_run in table.items():
        for run, (passed, details) in by_run.items():
            if not passed:
                print(f"FAIL {host} {scenario} run {run}: {name}: {'; '.join(details)[:1500]}")
    return failures


def main():
    """Parses the options, runs every scenario in its own sandbox and reports."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bin-dir", required=True, type=Path, help="directory of the built Bridge binaries")
    parser.add_argument("--claude", default=shutil.which("claude"), help="Claude Code executable")
    parser.add_argument("--codex", default=shutil.which("codex"), help="Codex executable (native binary)")
    parser.add_argument("--work-dir", type=Path, help="kept results; default TMPDIR/host-context-probe")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--host", action="append", choices=sorted(HOSTS))
    parser.add_argument("--scenario", action="append", choices=sorted({s for v in SCENARIOS.values() for s in v}))
    options = parser.parse_args()
    if not options.claude or not options.codex:
        parser.error("--claude and --codex are required when they are not on PATH")
    if not options.work_dir and not os.environ.get("TMPDIR"):
        parser.error("set TMPDIR or --work-dir")
    claude, codex = Path(options.claude).resolve(), Path(options.codex).resolve()
    work = private((options.work_dir or Path(os.environ["TMPDIR"]) / "host-context-probe").resolve())
    hosts = options.host or sorted(HOSTS)
    results = collections.OrderedDict()
    versions = {}
    for host in hosts:
        for scenario in SCENARIOS[host]:
            if options.scenario and scenario not in options.scenario:
                continue
            for run in range(1, options.runs + 1):
                lab = work / f"{host}-{scenario}-{run}"
                shutil.rmtree(lab, ignore_errors=True)
                private(lab)
                private(lab / "bin")
                for name in ("bridge-hook", "bridge-native-daemon"):
                    shutil.copyfile(options.bin_dir / name, lab / "bin" / name)
                    (lab / "bin" / name).chmod(0o700)
                shutil.copyfile(Path(__file__).resolve(), lab / "probe.py")
                if host not in versions:
                    versions[host] = version(lab, claude, codex, host)
                command = sandbox(lab, claude, codex, [
                    "/usr/bin/python3", "-I", f"{LAB}/probe.py", "--inner", host, scenario,
                ])
                started = time.monotonic()
                try:
                    completed = subprocess.run(command, capture_output=True, text=True, timeout=420)
                    errors = completed.stderr[-1500:]
                except subprocess.TimeoutExpired:
                    errors = "scenario timed out"
                if (lab / "result.json").exists():
                    result = json.loads((lab / "result.json").read_text())
                else:
                    result = {"checks": {"scenario completed": [False, [errors]]}, "observed": {}, "notes": {}}
                results[host, scenario, run] = result
                shutil.rmtree(lab / "bin")  # the copied binaries are most of the record's size
                bad = [name for name, (passed, _) in result["checks"].items() if not passed]
                print(f"{host} {scenario} run {run}: {time.monotonic() - started:.0f}s "
                      f"{'FAIL ' + str(bad) if bad else 'ok'}", flush=True)
    (work / "results.json").write_text(json.dumps(
        [{"host": h, "scenario": s, "run": r, **v} for (h, s, r), v in results.items()], indent=1))
    failures = report(options.runs, results, versions)
    print(f"\n{'PASS' if not failures else f'FAIL ({failures})'}; record: {work}")
    return 1 if failures else 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["--inner"]:
        inner(sys.argv[2], sys.argv[3])
    else:
        sys.exit(main())
