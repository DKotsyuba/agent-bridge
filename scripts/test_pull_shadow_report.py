"""Synthetic tests: python3 scripts/test_pull_shadow_report.py"""

import contextlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    "report", Path(__file__).with_name("pull-shadow-report.py"))
report = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(report)

START = 1_800_000_000
BRIEF = "Project memory brief \u2014 atlas\nConventions:\n- one\n"
CHECKPOINTS = "Task checkpoints for execution ag-1."
QUOTA = "Quota update \u00b7 order by pace\nglm \u00b7 1.0 steady"
ATLAS = "Memory \u00b7 atlas: tasks 1"
ZEPHYR = "Memory \u00b7 zephyr: tasks 2"
POINTER = "More: memory_brief(workspace=<name>)"
# Memory 0.8.59 also names the CLI and ends the page with a newline.
CLI_POINTER = f"{POINTER} or `agent-memory brief --workspace <name>`"


def iso(t):
    return datetime.fromtimestamp(t, UTC).isoformat().replace("+00:00", "Z")


class Fixture:
    """A daemon log, Claude transcripts and Codex rollouts under `root`."""

    def __init__(self, root):
        self.root = Path(root)
        self.log, self.files = [], {}
        (self.root / "claude").mkdir(parents=True, exist_ok=True)
        (self.root / "codex").mkdir(exist_ok=True)

    def line(self, t, event, **fields):
        row = {"ts_ms": int(t * 1000), "level": "info", "event": event, **fields}
        self.log.append(f"Dec 22 host bridge[1]: {json.dumps(row)}")

    def shadow(self, t, session, event, producer, *items, code=None, call=None,
               harness="claude-code", ms=20):
        self.line(
            t, "pull_result", producer=producer, hook_event=event, harness=harness,
            mode="shadow", code=code or ("ok" if items else "empty"), ms=str(ms),
            bytes="0", session_digest=report.digest(session),
            tool_use_digest=report.digest(call) if call else "none",
            item_digests=",".join(report.digest(i.rstrip()) for i in items) or "none")

    def direct(self, t, session, event, text, call="random"):
        path = self.root / "claude" / f"{session}.jsonl"
        row = {"type": "attachment", "sessionId": session, "timestamp": iso(t),
               "isSidechain": False,
               "attachment": {"type": "hook_additional_context", "hookEvent": event,
                              "toolUseID": call, "content": [text]}}
        self.files.setdefault(path, []).append(row)

    def codex(self, t, session, text):
        path = self.root / "codex" / "2027" / f"{session}.jsonl"
        rows = self.files.setdefault(path, [
            {"timestamp": iso(t), "type": "session_meta", "payload": {"id": session}}])
        rows.append({"timestamp": iso(t), "type": "response_item", "payload": {
            "type": "message", "role": "developer", "content": [{"text": text}]}})

    def write(self):
        (self.root / "bridge.log").write_text("\n".join(self.log) + "\n")
        for path, rows in self.files.items():
            path.parent.mkdir(exist_ok=True)
            path.write_text("".join(json.dumps(r) + "\n" for r in rows))
        return [str(self.root / "bridge.log"), "--claude", str(self.root / "claude"),
                "--codex", str(self.root / "codex")]


def every_class(root, quota_text=QUOTA, pointer=POINTER, end=""):
    """One scenario holding a match, every mismatch class and a pull error."""
    f = Fixture(root)
    t = START
    # Two items against one joined direct text, then the unchanged repeat.
    f.shadow(t, "s1", "SessionStart", "memory", BRIEF, CHECKPOINTS)
    f.direct(t + 1, "s1", "SessionStart", f"{BRIEF}\n{CHECKPOINTS}")
    f.shadow(t + 100, "s1", "UserPromptSubmit", "quota", QUOTA)
    f.direct(t + 101, "s1", "UserPromptSubmit", quota_text)
    f.shadow(t + 200, "s1", "UserPromptSubmit", "quota", QUOTA)
    # The direct hook prints only the changed line of a two-workspace overview.
    page = f"{ATLAS}\n{ZEPHYR}\n{pointer}{end}"
    f.shadow(t + 300, "s2", "UserPromptSubmit", "memory", page)
    f.direct(t + 300, "s2", "UserPromptSubmit", page)
    changed = f"{ATLAS}9\n{ZEPHYR}\n{pointer}{end}"
    f.shadow(t + 400, "s2", "UserPromptSubmit", "memory", changed)
    f.direct(t + 400, "s2", "UserPromptSubmit", f"{ATLAS}9\n{pointer}{end}")
    # Unexplained: nothing from shadow, nothing from direct, different text.
    f.direct(t + 500, "s1", "UserPromptSubmit", "Quota update \u00b7 alone")
    f.shadow(t + 600, "s1", "UserPromptSubmit", "quota", "Quota update \u00b7 new")
    f.shadow(t + 700, "s1", "PreToolUse", "nudge",
             "Memory \u00b7 atlas: this grep targets a", call="toolu-1")
    f.direct(t + 700, "s1", "PreToolUse",
             "Memory \u00b7 atlas: this grep targets b", call="toolu-1")
    f.shadow(t + 800, "unlogged", "UserPromptSubmit", "quota", QUOTA)
    # A failed pull, a restart, and an empty event.
    f.shadow(t + 900, "s1", "UserPromptSubmit", "quota", code="timeout", ms=2500)
    f.direct(t + 900, "s1", "UserPromptSubmit", "Quota update \u00b7 during error")
    f.line(t + 1000, "native_daemon_started")
    f.direct(t + 1005, "s1", "UserPromptSubmit", "Quota update \u00b7 while down")
    f.shadow(t + 1100, "s1", "UserPromptSubmit", "quota")
    # Codex, and contexts the report must ignore.
    f.shadow(t + 1200, "c1", "UserPromptSubmit", "quota", QUOTA, harness="codex")
    f.codex(t + 1201, "c1", "<permissions instructions>")
    f.codex(t + 1201, "c1", QUOTA)
    f.direct(t + 1300, "s1", "UserPromptSubmit", "[agent-bridge] message")
    return f.write()


def run(argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = report.main(argv)
    return code, out.getvalue()


def classes(argv):
    code, out = run([*argv, "--json"])
    assert code == 0
    total = {}
    for row in json.loads(out)["combinations"]:
        for name, count in row["classes"].items():
            total[name] = total.get(name, 0) + count
    return total


class Report(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = temporary.name

    def test_every_class(self):
        argv = every_class(self.root)
        self.assertEqual(classes(argv), {
            "match": 4, "direct_dedup": 1, "counts_partial_dedup": 1,
            "only_direct": 1, "only_shadow": 1, "different_text": 1,
            "no_session_log": 1, "only_direct_pull_error": 1,
            "only_direct_daemon_restart": 1, "both_empty": 1})
        code, out = run(argv)
        self.assertEqual(code, 0)
        self.assertIn("no-go", out)
        self.assertIn("error codes: timeout=1", out)
        for private in ("Conventions", "glm", "toolu-1", "unlogged", "atlas",
                        report.digest("s1")):
            self.assertNotIn(private, out)

    def test_both_pointer_lines_rebuild_the_counts_page(self):
        for name, pointer, end in (("old", POINTER, ""), ("cli", CLI_POINTER, "\n")):
            with self.subTest(name):
                total = classes(every_class(f"{self.root}/{name}", pointer=pointer, end=end))
                self.assertEqual(
                    (total["match"], total["counts_partial_dedup"], total["different_text"]),
                    (4, 1, 1))

    def test_altered_text_is_a_mismatch(self):
        total = classes(every_class(self.root, QUOTA.replace("1.0", "1.1")))
        self.assertEqual((total["match"], total["different_text"]), (3, 2))

    def test_go_needs_days_events_and_clean_pairs(self):
        def scenario(root, days, events, errors=0):
            f = Fixture(root)
            for i in range(events):
                t = START + i * (days - 1) * 86400 / (events - 1)
                text = f"{QUOTA} {i}"
                if i < errors:
                    f.shadow(t, "s1", "UserPromptSubmit", "quota", code="timeout")
                else:
                    f.shadow(t, "s1", "UserPromptSubmit", "quota", text)
                    f.direct(t, "s1", "UserPromptSubmit", text)
            row = json.loads(run([*f.write(), "--json"])[1])["combinations"][0]
            return row["verdict"]

        for name, days, events, errors, expected in (
                ("enough", 7, 500, 0, "go"), ("days", 6, 500, 0, "not enough data"),
                ("events", 7, 499, 0, "not enough data"),
                ("errors", 7, 500, 3, "no-go")):
            with self.subTest(name):
                got = scenario(f"{self.root}/{name}", days, events, errors)
                self.assertEqual(got, expected)

    def test_a_record_pairs_once_and_only_inside_the_window(self):
        f = Fixture(self.root)
        f.shadow(START, "s1", "UserPromptSubmit", "quota", QUOTA)
        f.shadow(START + 1, "s1", "UserPromptSubmit", "quota", QUOTA)
        f.direct(START + 1, "s1", "UserPromptSubmit", QUOTA)
        f.shadow(START + 100, "s1", "UserPromptSubmit", "quota", "Quota update far")
        f.direct(START + 130, "s1", "UserPromptSubmit", "Quota update far")
        f.shadow(START + 200, "s1", "UserPromptSubmit", "quota")
        self.assertEqual(classes(f.write()), {
            "match": 1, "only_shadow": 2, "only_direct": 1, "both_empty": 1})

    def test_unusable_input(self):
        f = Fixture(self.root)
        f.line(START, "pull_result", mode="shadow", producer="quota")
        argv = f.write()
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(run(argv)[0], 1)


if __name__ == "__main__":
    unittest.main()
