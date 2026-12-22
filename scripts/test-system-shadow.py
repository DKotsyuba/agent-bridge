#!/usr/bin/env python3
"""Exercise real Linux system-mode Pull and native owner delivery in a disposable systemd VM."""

import argparse
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import secrets
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import time
from contextlib import ExitStack, contextmanager

ROOT = Path("/run/bridge-shadow")
RUNTIME = Path("/run/agent-bridge")
UNIT = "agent-bridge.service"
ACCOUNTS = (("a", 31001, 11), ("b", 31002, 22))
BINARIES = ("bridge-native-daemon", "bridge-root-relay", "bridge-hook", "bridge-fixture")
PYTHON = Path("/usr/bin/python3").resolve()

# Hooks a queued Push may need while the coordinator looks at its recipient.
PUSH_HOOKS = 20

# The producer records only synthetic assertions and returns a real Pull reply:
# its item, or `empty` when the same context already has it.
PRODUCER = """\
import json
import os
import sys

uid, address, marker, text = sys.argv[1:]
request = json.load(sys.stdin)
assert (os.getuid(), os.geteuid()) == (int(uid), int(uid))
assert request["protocol"] == "bridge.pull.v1"
assert request["event"]["name"] == "UserPromptSubmit"
assert request["actor"]["address"] == address and request["actor"]["role"] == "root"
assert request["native"] == {"session_id": address.rsplit("/", 1)[1]}
last = request.get("last_delivered")
assert last is None or request["mode"] == "deliver" and last["cookie"] == text
seen = "none" if last is None else "same" if last["same_context"] else "other"
with open(marker, "a", encoding="ascii") as output:
    output.write(f"{uid} {request['mode']} {seen}\\n")
reply = {"protocol": "bridge.pull.v1", "request_id": request["request_id"],
         "status": "empty", "diag": {"code": "ok", "ms": 1}}
if seen != "same":
    reply.update(status="ok", items=[{"kind": "memory.brief", "text": text}], cookie=text)
print(json.dumps(reply))
"""


def require(condition, message):
    """Raise a payload-free assertion failure, even under python -O."""
    if not condition:
        raise RuntimeError(message)


def command(*args, timeout=30, **kwargs):
    """Run one bounded local command with captured diagnostics."""
    return subprocess.run(args, text=True, capture_output=True, timeout=timeout, **kwargs)


def directory(path, uid, mode=0o700):
    """Create one new fixture directory with its exact owner and access."""
    path.mkdir()
    path.chmod(mode)
    os.chown(path, uid, uid)


def write(path, content, uid=0, mode=0o600):
    """Create a new fixture file without following an existing pathname."""
    with path.open("x", encoding="utf-8") as file:
        file.write(content)
        os.fchmod(file.fileno(), mode)
        os.fchown(file.fileno(), uid, uid)


def preflight(source):
    """Refuse execution outside a clean, explicitly opted-in VM."""
    require(sys.platform == "linux" and os.geteuid() == 0
            and os.environ.get("BRIDGE_SYSTEM_SHADOW_LAB") == "1",
            "requires BRIDGE_SYSTEM_SHADOW_LAB=1 and root in a disposable Linux VM")
    require(Path("/proc/1/comm").read_text().strip() == "systemd"
            and command("systemd-detect-virt", "--vm", "--quiet").returncode == 0
            and command("systemd-detect-virt", "--container", "--quiet").returncode == 1
            and Path("/sys/fs/cgroup/cgroup.controllers").is_file(),
            "requires a VM with systemd PID 1 and cgroup v2")
    for path in (ROOT, *ROOT.parents):
        info = path.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                and not info.st_mode & 0o022, "lab root and ancestors must be protected")
    require(stat.S_IMODE(ROOT.stat().st_mode) == 0o700 and not any(ROOT.iterdir()),
            "lab root must be empty and mode 0700")
    require(os.access("/usr/bin/printenv", os.X_OK), "guest needs /usr/bin/printenv")
    for label, uid, _ in ACCOUNTS:
        name = f"bridge-lab-{label}"
        account = pwd.getpwnam(name)
        require((account.pw_uid, account.pw_gid, account.pw_dir, account.pw_shell)
                == (uid, uid, str(ROOT / label), "/usr/sbin/nologin")
                and pwd.getpwuid(uid).pw_name == name and grp.getgrgid(uid).gr_name == name,
                f"unexpected NSS entry for {name}")
    for name in BINARIES:
        require((source / name).is_file() and os.access(source / name, os.X_OK),
                f"missing executable {name}")
    check_unit_absent()


def check_unit_absent():
    """Protect any existing unit or runtime directory from the fixture."""
    result = command("systemctl", "show", UNIT, "--property=LoadState", "--value")
    require(result.stdout.strip() == "not-found" and not os.path.lexists(RUNTIME),
            "agent-bridge.service and /run/agent-bridge must be absent")


class Account:
    """Own one synthetic user's configurations, native store and evidence."""

    def __init__(self, label, uid, generation, relay, digest):
        """Create private account state and protected hook entrypoints."""
        self.label, self.uid, self.generation = label, uid, generation
        self.home = ROOT / label
        self.state = self.home / ".agent-bridge"
        self.store = self.home / "claude"
        self.channel = self.state / "c.sock"
        self.core = self.state / "core.sock"
        self.session = f"ses-shadow-{label}"
        self.address = f"lab/claude-code/shadow-{label}/{self.session}"
        self.marker = self.home / "ran"
        self.shadow = f"SHADOW_ITEM_{label}"
        self.push = f"ORDINARY_PUSH_{label}"
        self.name = f"bridge-lab-{label}"
        for path in (self.home, self.state, self.store, self.state / "tmp"):
            directory(path, uid)
        for path in (self.state / "current", self.state / "current/bin"):
            directory(path, 0, 0o755)
        (self.state / "current/bin/bridge-root-relay").symlink_to(relay)
        token = secrets.token_hex(24)
        write(self.state / "token", token, uid)
        write(self.state / "daemon.toml", f"""\
database = "{self.state}/db"
socket = "{self.core}"
[limits]
max_admitted_events = 100
[[grant]]
token = "{token}"
publisher = "lab-{label}"
recipients = ["{self.address}"]
kinds = ["bridge.probe"]
modes = ["inject"]
policies = ["keep_all"]
[adapters]
channel = "{self.channel}"
host_id = "lab"
[[adapters.harnesses]]
harness = "ClaudeCode"
namespace = "shadow-{label}"
inject = true
message = false
[[adapters.relays]]
path = "{relay}"
sha256 = "{digest}"
[pull]
config = "{self.state}/pull.toml"
""", uid)
        write(self.state / "interfaces.toml", f"""\
core_socket = "{self.core}"
[root]
socket = "{self.state}/relay.sock"
token_file = "{self.state}/token"
channel = "{self.channel}"
[[root.callers]]
host_id = "lab"
harness = "claude-code"
native_store_namespace = "shadow-{label}"
recipients = ["{self.address}"]
modes = ["inject"]
kinds = ["bridge.probe"]
""", uid)
        for offered in (11, 22):
            write(self.home / f"hook-{offered}",
                  f'#!/bin/sh\nexec {ROOT}/bin/bridge-hook "$@" --pull-gen {offered}\n',
                  uid, 0o700)
        self.configure_pull("shadow")

    def configure_pull(self, mode):
        """Write the selected mode, or an unusable file, as this account's Pull configuration."""
        path = self.state / "pull.toml"
        path.unlink(missing_ok=True)
        if mode == "invalid":
            write(path, "version = 2\n", self.uid)
            return
        args = [str(PYTHON), "-I", str(ROOT / "producer.py"), str(self.uid),
                self.address, str(self.marker), self.shadow]
        write(path, f"""\
version = 1
{mode}_generations = [{self.generation}]
[harness.claude-code]
events = ["UserPromptSubmit"]
host_timeout_ms = {{ UserPromptSubmit = 8000 }}
[[producer]]
name = "shadow-{self.label}"
order = 10
events = ["UserPromptSubmit"]
fields = ["session_id"]
deadline_ms = 2500
max_bytes = 4096
argv.claude-code = {json.dumps(args)}
""", self.uid)

    def enable_messages(self):
        """Allow messages between both accounts and turn on this account's message route."""
        path = self.state / "daemon.toml"
        text = path.read_text()
        path.unlink()
        for old, new in ((f'recipients = ["{self.address}"]', 'recipients = ["*"]'),
                         ('modes = ["inject"]', 'modes = ["inject", "message"]'),
                         ("message = false", "message = true")):
            require(text.count(old) == 1, "unexpected daemon configuration")
            text = text.replace(old, new)
        write(path, text, self.uid)

    def system_entry(self):
        """Render the coordinator's account and scope fields."""
        return f"""\
[[accounts]]
name = "{self.name}"
uid = {self.uid}
gid = {self.uid}
home = "{self.home}"
daemon_config = "{self.state}/daemon.toml"
interfaces_config = "{self.state}/interfaces.toml"
new_database = "{self.state}/db"
[[accounts.scopes]]
host = "lab"
harness = "claude-code"
namespace = "shadow-{self.label}"
"""

    def credentials(self):
        """Run fixture children with only this synthetic user's credentials."""
        return dict(user=self.uid, group=self.uid, extra_groups=[], cwd=self.home, env={
            "PATH": "/usr/bin:/bin", "HOME": str(self.home),
            "CLAUDE_CONFIG_DIR": str(self.store), "XDG_STATE_HOME": str(self.home / "xdg"),
        })

    @contextmanager
    def harness(self, owner=None):
        """Own one marked native fixture process for the complete hook sequence.

        With the directory `owner`, a scripted native owner that takes input
        during a turn is its parent and forwards the hooks.
        """
        role = ["harness"] if owner is None else ["owner", owner]
        credentials = self.credentials()
        if owner is not None:
            credentials["env"].update(BRIDGE_NATIVE_OWNER_FEATURES="active_v1")
        with subprocess.Popen([ROOT / "bin/claude", *role], **credentials,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              text=True, start_new_session=True) as process:
            try:
                yield process
            finally:
                process.stdin.close()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=3)

    def ask(self, process, request):
        """Send one command to the native fixture and return its reply."""
        process.stdin.write(json.dumps(request) + "\n")
        process.stdin.flush()
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            require(selector.select(timeout=15), f"{self.name} {request['cmd']} timed out")
        return json.loads(process.stdout.readline())

    def exchange(self, process, event, generation):
        """Run one real hook and return its output after the account isolation checks."""
        reply = self.ask(process, {
            "cmd": "hook", "bin": str(self.home / f"hook-{generation}"),
            "socket": str(self.channel), "harness": "claude-code",
            "payload": {"hook_event_name": event, "session_id": self.session}})
        require(reply["status"] == 0, f"{self.name} hook failed")
        for label, _, _ in ACCOUNTS:
            if label != self.label:
                output = reply["stdout"] + reply["stderr"]
                require(f"SHADOW_ITEM_{label}" not in output
                        and f"ORDINARY_PUSH_{label}" not in output,
                        "another account's item or Push appeared in hook output")
        return reply["stdout"], reply["stderr"]

    def hook(self, process, event, generation, *, expect_push=False):
        """Check a shadow hook and return bounded facts for a Push assertion."""
        started = time.monotonic()
        stdout, stderr = self.exchange(process, event, generation)
        if not expect_push:
            require(not stdout, f"{self.name} unexpectedly emitted context")
        require(self.shadow not in stdout + stderr, "shadow text appeared in hook output")
        return (stdout.count(self.push), len(stdout), len(stderr),
                round((time.monotonic() - started) * 1000))

    def prompt(self, process):
        """Return the context one prompt hook of this account's generation emitted."""
        stdout, _ = self.exchange(process, "UserPromptSubmit", self.generation)
        return json.loads(stdout)["hookSpecificOutput"]["additionalContext"] if stdout else ""

    def cookies(self):
        """Read the stored cookies as this user; the unit must be stopped."""
        query = """\
import sqlite3, sys
rows = sqlite3.connect(sys.argv[1]).execute("SELECT address, cookie FROM pull_cookies")
print("\\n".join(" ".join(map(str, row)) for row in rows))
"""
        result = command(PYTHON, "-I", "-c", query, self.state / "db", **self.credentials())
        require(result.returncode == 0, f"{self.name} cookies are unreadable")
        return result.stdout.split()

    def publish(self, phase=""):
        """Publish one synthetic ordinary Inject event of `phase` through the real core socket."""
        result = command(ROOT / "bin/claude", "publish", self.core, self.state / "token",
                         self.address, "inject", f"push-{phase}{self.label}", self.push,
                         **self.credentials())
        require(result.returncode == 0 and "Published" in json.loads(result.stdout),
                f"{self.name} ordinary Push admission failed")

    def publish_urgent(self, recipient, event, text):
        """Publish one urgent message to the session of another account."""
        result = command(ROOT / "bin/claude", "publish", self.core, self.state / "token",
                         recipient.address, "urgent", event, text, **self.credentials())
        require(result.returncode == 0 and "Published" in json.loads(result.stdout),
                f"{self.name} urgent message admission failed")

    def push_status(self, event=None):
        """Read closed custody state and attempt count without exposing status notes."""
        try:
            result = command(ROOT / "bin/claude", "status", self.core, self.state / "token",
                             event or f"push-{self.label}", timeout=5, **self.credentials())
            delivery = json.loads(result.stdout)["Status"]["delivery"]
            state, attempts = delivery["delivery"], delivery["attempts_made"]
            if (result.returncode == 0 and state in {
                    "unhanded", "reserved", "invoking", "held", "review", "accepted",
                    "hook_submitted", "refused", "disposed",
            } and type(attempts) is int and 0 <= attempts <= 2**32 - 1):
                return state, attempts
        except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError):
            pass
        return "unavailable", None

    def check_first_push(self, process):
        """Fail on a first-reply miss, with one diagnostic hook only for unattempted custody."""
        count, stdout_size, stderr_size, elapsed = self.hook(
            process, "UserPromptSubmit", self.generation, expect_push=True,
        )
        if count == 1:
            return
        state, attempts = self.push_status()
        followup = "no later hook"
        if state == "refused":
            followup = "permanent refusal; no later hook"
        if count == 0 and (state, attempts) == ("unhanded", 0):
            try:
                later_count, _, _, _ = self.hook(
                    process, "UserPromptSubmit", self.generation, expect_push=True,
                )
                later_state, later_attempts = self.push_status()
                followup = (f"later eligible hook matches={later_count}, "
                            f"state={later_state}, attempts={later_attempts}")
            except (OSError, KeyError, ValueError, RuntimeError):
                followup = "later eligible hook failed its checks"
        raise RuntimeError(
            f"{self.name} first hook expected exactly one ordinary Push: matches={count}, "
            f"stdout_chars={stdout_size}, stderr_chars={stderr_size}, elapsed_ms={elapsed}, "
            f"state={state}, attempts={attempts}; {followup}"
        )

    def reject_foreign_socket(self, path):
        """Require the kernel to deny this user access to a socket of the other account."""
        probe = """\
import errno, socket, sys
try:
    with socket.socket(socket.AF_UNIX) as sock:
        sock.connect(sys.argv[1])
except OSError as error:
    sys.exit(0 if error.errno in (errno.EACCES, errno.EPERM) else 2)
sys.exit(1)
"""
        result = command(PYTHON, "-I", "-c", probe, path, **self.credentials())
        require(result.returncode == 0, "a socket of another account did not deny access")


@contextmanager
def coordinator(phase):
    """Own a genuine transient systemd unit and collect its private daemon log."""
    check_unit_absent()
    log = ROOT / f"{phase}.log"
    stop_result = ROOT / f"{phase}.stop"
    write(log, "")
    write(stop_result, "")
    result = command(
        "systemd-run", f"--unit={UNIT}", "--collect",
        "--property=Type=exec", "--property=RuntimeDirectory=agent-bridge",
        "--property=RuntimeDirectoryMode=0700", "--property=UMask=0077",
        "--property=RuntimeMaxSec=180s", "--property=TimeoutStopSec=85s",
        "--property=KillMode=mixed",
        "--property=ExecStopPost=/usr/bin/printenv SERVICE_RESULT",
        f"--property=StandardOutput=append:{stop_result}",
        f"--property=StandardError=append:{log}",
        ROOT / "bin/bridge-native-daemon", "--system", ROOT / "system.toml",
    )
    require(result.returncode == 0, f"systemd could not launch the {phase} unit")
    completed = False
    try:
        yield log
        completed = True
    finally:
        try:
            result = command("systemctl", "stop", UNIT, timeout=90)
            if result.returncode:
                check_unit_absent()
            if completed:
                require(stop_result.read_text().splitlines() == ["success"],
                        f"unexpected systemd result for {phase} unit (see {phase}.stop)")
        except (OSError, RuntimeError, subprocess.SubprocessError):
            if completed:
                raise
            print(f"{phase} unit cleanup failed (see {phase}.log)", file=sys.stderr)


def log_records(path):
    """Read complete structured log lines without including raw text in errors."""
    records = []
    for line in path.read_text().splitlines(keepends=True):
        if line.startswith("{") and line.endswith("\n"):
            records.append(json.loads(line))
    return records


def wait_for(check, message, *, timeout=20):
    """Wait for observable readiness or an expected failure with a fixed deadline."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(0.05)
    raise RuntimeError(message)


def process_start_tick(pid):
    """Read the process incarnation from Linux stat, or None after it is reaped."""
    try:
        fields = Path(f"/proc/{pid}/stat").read_bytes().rsplit(b")", 1)[1].split()
    except FileNotFoundError:
        return None
    # Field 22, after removing fields 1 (pid) and 2 (parenthesized comm).
    return int(fields[19])


def check_shadow_results(accounts, log):
    """Require two validated replies per account using the actual log schema."""
    results = [row for row in log_records(log)
               if row.get("event") == "pull_result"
               and row.get("hook_event") == "UserPromptSubmit"]
    for account in accounts:
        matching = [row for row in results if row["producer"] == f"shadow-{account.label}"]
        accepted = sum(row.get("harness") == "claude-code" and row.get("mode") == "shadow"
                       and row.get("code") == "ok"
                       and row.get("bytes") == str(len(account.shadow.encode()))
                       for row in matching)
        require(len(matching) == accepted == 2,
                f"{account.name} shadow results: {len(matching)} logged, "
                f"{accepted} validated; expected 2 of each (see shadow.log)")
    require(len(results) == 2 * len(accounts), "unexpected producer results in shadow.log")
    contents = log.read_text()
    require(all(account.shadow not in contents for account in accounts),
            "shadow content appeared in daemon log")


def wait_ready(accounts, log):
    """Wait for the whole unit and return its process incarnations."""
    def ready():
        """Resolve coordinator activation from its protected status snapshot."""
        require(not any(row["event"] == "system_service_failed" for row in log_records(log)),
                f"startup failed, see {log.name}")
        status = RUNTIME / "status.json"
        if not status.exists():
            return False
        state = json.loads(status.read_text())
        if state["state"] != "ready":
            return False
        require(set(state["accounts"]) == {account.name for account in accounts},
                "unexpected account set in coordinator status")
        pids = [state["service_pid"]]
        for account in accounts:
            row = state["accounts"][account.name]
            require(row["uid"] == account.uid and row["state"] == "ready"
                    and row["worker_pid"] > 0 and row["relay_pid"] > 0,
                    "account worker or relay is absent")
            pids.extend((row["worker_pid"], row["relay_pid"]))
        require(pids[0] > 0 and len(set(pids)) == len(pids),
                "coordinator, worker, and relay PIDs must be distinct")
        processes = {pid: process_start_tick(pid) for pid in pids}
        require(all(tick is not None for tick in processes.values()),
                "ready coordinator, worker, or relay exited before capture")
        return processes

    return wait_for(ready, f"coordinator did not become ready within 75 seconds (see {log.name})",
                    timeout=75)


def check_stopped(processes, log):
    """Require a clean shutdown that left no process of the unit behind."""
    require(not any(row["event"] == "system_service_failed" for row in log_records(log)),
            f"coordinator shutdown failed (see {log.name})")
    wait_for(lambda: all(process_start_tick(pid) != tick for pid, tick in processes.items()),
             "a coordinator, worker, or relay process survived shutdown", timeout=5)


def check_deliver(accounts, log, phase, first_seen):
    """Prove account a delivers its item, then Push, while account b gets only Push.

    `first_seen` is what a's producer must learn about its cookie on the first
    prompt. Returns the ready process incarnations.
    """
    processes = wait_ready(accounts, log)
    with ExitStack() as stack:
        harnesses = [stack.enter_context(account.harness()) for account in accounts]
        for account, process in zip(accounts, harnesses):
            account.marker.unlink(missing_ok=True)
            account.publish(f"{phase}-")
            first = account.prompt(process)
            contexts = [first]
            while account.push not in contexts[-1] and len(contexts) < PUSH_HOOKS:
                contexts.append(account.prompt(process))
            contexts.append(account.prompt(process))
            text = "".join(contexts)
            require(text.count(account.push) == 1, f"{account.name} Push was lost or repeated")
            require(contexts[-1] == "", f"{account.name} repeated context")
            seen = [line.split() for line in account.marker.read_text().splitlines()
                    ] if account.marker.exists() else []
            if account is accounts[0]:
                require(first.startswith(account.shadow) and text.count(account.shadow) == 1,
                        "the pulled item was lost, repeated or not first")
                require(seen == [[str(account.uid), "deliver", first_seen]]
                        + [[str(account.uid), "deliver", "same"]] * (len(contexts) - 1),
                        "the producer saw an unexpected mode or cookie")
            else:
                require(account.shadow not in text, "an account without deliver got an item")
                require(all(row[1] == "shadow" for row in seen), "unexpected deliver request")
    return processes


def check_owner(accounts, log):
    """Prove an urgent message of account b enters a's running turn once, through a's owner.

    The owner accepts only a's user, so a's worker must be the one that connects.
    Returns the ready process incarnations.
    """
    processes = wait_ready(accounts, log)
    first, second = accounts
    owner = first.home / "owner"
    directory(owner, first.uid)
    with first.harness(owner) as process:
        first.ask(process, {"cmd": "owner_script", "mode": "claude_written"})
        second.reject_foreign_socket(owner / "o.sock")
        first.exchange(process, "UserPromptSubmit", second.generation)
        second.publish_urgent(first, "urgent", "URGENT_TEXT")
        wait_for(lambda: second.push_status("urgent") == ("hook_submitted", 1),
                 "the urgent message did not reach the native owner")
        # Two later hooks of the same turn find nothing left to hand over.
        for event in ("PostToolUse", "UserPromptSubmit"):
            stdout, _ = first.exchange(process, event, second.generation)
            require(not stdout, "the urgent message was handed over again")
        frames = first.ask(process, {"cmd": "owner_log"})["frames"]
    require(len(frames) == 1 and "URGENT_TEXT" in frames[0]["text"],
            "the owner did not receive the urgent message exactly once")
    require(frames[0]["wake_only"] is False
            and frames[0]["call_id"].startswith(f"agent-bridge-{second.uid}-")
            and frames[0]["source"] == {
                "producer": f"lab-{second.label}", "event_id": "urgent", "scope": None},
            "the owner request does not name its publisher")
    return processes


def check_shadow(accounts, log, push_profile):
    """Prove shadow and Push coexist, and return the ready process incarnations."""
    processes = wait_ready(accounts, log)
    with ExitStack() as stack:
        harnesses = [stack.enter_context(account.harness()) for account in accounts]
        for account, process, other in zip(accounts, harnesses, reversed(accounts)):
            account.reject_foreign_socket(other.channel)
            account.hook(process, "SessionStart", account.generation)
            account.hook(process, "UserPromptSubmit", other.generation)
        require(not any(account.marker.exists() for account in accounts),
                "a foreign generation invoked a producer")
        if push_profile == "prequeued":
            for account in accounts:
                account.publish()
        for account, process in zip(accounts, harnesses):
            if push_profile == "immediate":
                account.publish()
            account.check_first_push(process)
            account.hook(process, "UserPromptSubmit", account.generation)
            require(account.marker.read_text().splitlines() == [f"{account.uid} shadow none"] * 2,
                    "missing or unexpected account producer invocations")
    check_shadow_results(accounts, log)
    return processes


def main():
    """Prepare a fresh VM lab and exercise shadow, deliver, a bad file and a native owner."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bin_dir", type=Path)
    parser.add_argument("--push-profile", choices=("prequeued", "immediate"), default="prequeued")
    args = parser.parse_args()
    source = args.bin_dir.resolve(strict=True)
    preflight(source)
    os.umask(0o077)
    # Users may traverse named paths, but cannot list or change the lab root.
    ROOT.chmod(0o711)
    bins = ROOT / "bin"
    directory(bins, 0, 0o755)
    for name in BINARIES:
        target = bins / ("claude" if name == "bridge-fixture" else name)
        shutil.copyfile(source / name, target)
        target.chmod(0o755)
    write(ROOT / "producer.py", PRODUCER, mode=0o644)
    relay = bins / "bridge-root-relay"
    relay_hash = hashlib.sha256()
    with relay.open("rb") as file:
        for chunk in iter(lambda: file.read(1 << 20), b""):
            relay_hash.update(chunk)
    accounts = [Account(*spec, relay, relay_hash.hexdigest()) for spec in ACCOUNTS]
    write(ROOT / "system.toml", "version = 1\n" + "".join(a.system_entry() for a in accounts))
    with coordinator("shadow") as log:
        processes = check_shadow(accounts, log, args.push_profile)
    check_stopped(processes, log)
    require(not any(account.cookies() for account in accounts), "shadow stored a cookie")
    # Account a switches to deliver while b stays on shadow.
    first, second = accounts
    first.configure_pull("deliver")
    with coordinator("deliver") as log:
        processes = check_deliver(accounts, log, "deliver", "none")
    check_stopped(processes, log)
    expected = [first.address, first.shadow]
    require(first.cookies() == expected and not second.cookies(),
            "cookies are missing or in another account's database")
    # A restart offers a's cookie as another context; b's bad file affects only b.
    second.configure_pull("invalid")
    with coordinator("invalid") as log:
        processes = check_deliver(accounts, log, "invalid", "other")
        require(sum(row["event"] == "pull_config_invalid" for row in log_records(log)) == 1,
                "the refused Pull file was not reported once")
    check_stopped(processes, log)
    require(first.cookies() == expected, "the restart lost the delivered cookie")
    for account in accounts:
        account.enable_messages()
    with coordinator("owner") as log:
        processes = check_owner(accounts, log)
    check_stopped(processes, log)
    print("PASS: two-UID system shadow and deliver Pull, Push, isolation, restart, a bad file "
          "and an urgent message through a native owner")


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        # Never render decoder input, command arguments, or full structured replies.
        detail = str(error) if type(error) is RuntimeError else type(error).__name__
        sys.exit(f"FAIL: {detail}")
