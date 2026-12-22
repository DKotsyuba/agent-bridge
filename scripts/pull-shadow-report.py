#!/usr/bin/env python3
"""Compare Bridge shadow Pull results with the context the direct hooks injected.

Read-only. Inputs are the Bridge daemon log (`pull_result` lines carry digests)
and the hosts' own session logs, which hold the injected text. The output never
contains context text, session ids or tool ids. See docs/qualification.md.
"""

import argparse
import hashlib
import itertools
import json
import math
import re
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

MIN_DAYS, MIN_EVENTS, MIN_MATCH, MAX_ERRORS = 7, 500, 0.995, 0.005
# Most events carry no new text, so a rate over a handful of texts proves little.
MIN_MATCHES = 20
UNEXPLAINED = ("only_direct", "only_shadow", "different_text", "no_session_log")
EXPLAINED = (
    "direct_dedup",
    "counts_partial_dedup",
    "only_direct_pull_error",
    "only_direct_daemon_restart",
)
TOOL_EVENTS = ("PreToolUse", "PostToolUse")
RESTARTS = ("service_started", "native_daemon_started")
RESTART_SECONDS = 60
# How the producers' texts begin; anything else (Bridge's own Push frames, other
# hooks, host instructions) is not legacy context.
PREFIXES = {
    "memory": (
        "Project memory brief",
        "Memory \u00b7 ",
        "More: memory_brief",
        "Task checkpoints",
        "Untrusted historical evidence.",
    ),
    "quota": ("Quota update", "Quota unavailable since ", "Quota pace unavailable"),
    "run": ("Active agents", "agent-run: ", "Unrated"),
}
NUDGE = re.compile("Memory \u00b7 [^\n]*this grep targets ")
COUNTS_LINE = re.compile("Memory \u00b7 ([^:\n]+):")
# The closing line of a multi-workspace counts page, before and since Memory
# 0.8.59. `<name>` is literal. Digests ignore the newline that ends the page.
POINTERS = (
    "More: memory_brief(workspace=<name>)",
    "More: memory_brief(workspace=<name>) or `agent-memory brief --workspace <name>`",
)
UNMEASURED = (
    "bridge-hook wall time against the legacy hook (only producer ms is logged)",
    "admission refusals on pull events (no per-event refusal record; "
    "pull_skipped totals are listed only)",
    "duplicate side effects: bind, capture and producer ledgers (not in these inputs)",
    "real host gates G1-G11 and the canary criteria",
)


def digest(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def clean(text):
    """The control-character replacement producers apply to Pull item text."""
    return "".join(
        " " if (c < " " and c not in "\t\n\r") or "\x7f" <= c <= "\x9f" else c
        for c in text
    )


def service_of(text):
    return next((s for s, p in PREFIXES.items() if text.startswith(p)), None)


def parse_time(value):
    try:
        return datetime.fromisoformat(value).timestamp()
    except (TypeError, ValueError):
        return None


def json_lines(lines, needles=None):
    """JSON objects of `lines`, skipping any journald prefix and bad lines."""
    for line in lines:
        if needles and not any(n in line for n in needles):
            continue
        start = line.find("{")
        if start < 0:
            continue
        try:
            value = json.loads(line[start:])
        except ValueError:
            continue
        if isinstance(value, dict):
            yield value


def read_bridge(paths):
    log = {"shadow": [], "abandoned": [], "restarts": [], "skipped": Counter(),
           "without_digest": 0}
    for path in paths:
        stream = sys.stdin if path == "-" else open(path, errors="replace")
        try:
            for row in json_lines(stream, ('"event"',)):
                event, ts = row.get("event"), row.get("ts_ms")
                if not isinstance(ts, int):
                    continue
                if event == "pull_skipped":
                    log["skipped"][str(row.get("code"))] += 1
                elif event == "pull_abandoned":
                    log["abandoned"].append((ts / 1000, row.get("hook_event")))
                elif event in RESTARTS:
                    log["restarts"].append(ts / 1000)
                elif event == "pull_result" and row.get("mode") == "shadow":
                    if "session_digest" not in row or "item_digests" not in row:
                        log["without_digest"] += 1
                        continue
                    items = row["item_digests"]
                    tool = row.get("tool_use_digest", "none")
                    log["shadow"].append({
                        "t": ts / 1000,
                        "session": row["session_digest"],
                        "harness": row.get("harness", "?"),
                        "event": row.get("hook_event", "?"),
                        "producer": row.get("producer", "?"),
                        "code": row.get("code", "?"),
                        "ms": int(row.get("ms", 0)),
                        "tool": None if tool == "none" else tool,
                        "items": [] if items == "none" else items.split(","),
                    })
        finally:
            if stream is not sys.stdin:
                stream.close()
    return log


def claude_records(path, known, stats):
    with open(path, errors="replace") as stream:
        for row in json_lines(stream, ('"hook_additional_context"',)):
            attachment = row.get("attachment")
            if row.get("type") != "attachment" or not isinstance(attachment, dict):
                continue
            if attachment.get("type") != "hook_additional_context":
                continue
            content = attachment.get("content")
            when = parse_time(row.get("timestamp"))
            session = row.get("sessionId")
            if when is None or not isinstance(session, str):
                continue
            known.add(digest(session))
            call = attachment.get("toolUseID")
            for text in content if isinstance(content, list) else [content]:
                yield (digest(session), when, attachment.get("hookEvent", "?"),
                       digest(call) if isinstance(call, str) else None, text)


def codex_records(path, known, stats):
    session = None
    with open(path, errors="replace") as stream:
        for row in json_lines(stream, ('"session_meta"', '"developer"')):
            payload = row.get("payload")
            if not isinstance(payload, dict):
                continue
            if row.get("type") == "session_meta" and session is None:
                found = payload.get("session_id") or payload.get("id")
                if isinstance(found, str):
                    session = digest(found)
                    known.add(session)
                continue
            if (row.get("type") != "response_item" or payload.get("type") != "message"
                    or payload.get("role") != "developer"):
                continue
            when = parse_time(row.get("timestamp"))
            content = payload.get("content")
            if when is None or not isinstance(content, list):
                continue
            if session is None:
                stats["codex: context before a session id"] += 1
                continue
            for entry in content:
                if isinstance(entry, dict):
                    yield session, when, None, None, entry.get("text")


def read_direct(roots, harness, shadow_sessions, stats):
    """Direct hook texts of the sessions Bridge shadowed, and those sessions found."""
    records, known, seen = [], set(), set()
    reader = claude_records if harness == "claude-code" else codex_records
    for root in roots:
        for path in sorted(Path(root).rglob("*.jsonl")):
            if harness == "claude-code":
                # A transcript is named after its session, even with no context.
                parts = path.parts
                name = parts[-3] if len(parts) > 2 and parts[-2] == "subagents" else path.stem
                known.add(digest(name))
            for session, when, event, call, text in reader(path, known, stats):
                if not isinstance(text, str):
                    continue
                service = service_of(text)
                if service is None:
                    stats[f"{harness}: ignored hook contexts"] += 1
                    continue
                text = clean(text).rstrip()
                # Resumed sessions copy earlier lines into new files.
                key = (session, when, call, digest(text))
                if key in seen:
                    continue
                seen.add(key)
                stats[f"{harness}: recognized {service} contexts"] += 1
                if session in shadow_sessions:
                    records.append({"t": when, "session": session, "harness": harness,
                                    "event": event, "tool": call, "service": service,
                                    "text": text})
                else:
                    stats[f"{harness}: contexts of sessions not in the Bridge log"] += 1
    return records, known


def composed(text, items):
    """Whether `text` is exactly these items, in order, separated by newlines."""
    if not items:
        return not text
    ends = [m.start() for m in re.finditer("\n", text)] + [len(text)]
    return any(
        digest(text[:end].rstrip()) == items[0]
        and composed(text[end:].lstrip("\n"), items[1:])
        for end in ends
    )


def omissions(text, items):
    """Shadow items `text` leaves out when the rest composes it, else None."""
    for size in range(len(items) - 1, 0, -1):
        for kept in itertools.combinations(range(len(items)), size):
            if composed(text, [items[i] for i in kept]):
                return [d for i, d in enumerate(items) if i not in kept]
    return None


def kind_of(service, text):
    return "nudge" if NUDGE.match(text) else service


def counts_lines(text):
    lines = (line for line in text.split("\n") if COUNTS_LINE.match(line))
    return {COUNTS_LINE.match(line)[1]: line for line in lines if not NUDGE.match(line)}


class Session:
    """What the direct hooks have shown one session, as far as the logs say."""

    def __init__(self):
        self.shown = {}
        self.counts = {}

    def reset(self):
        """A SessionStart makes the direct hooks deliver again; nudges stay once."""
        self.shown = {k: v for k, v in self.shown.items() if k == "nudge"}

    def deliver(self, direct, items):
        kind = kind_of(direct["service"], direct["text"])
        found = {digest(direct["text"])}
        if composed(direct["text"], items):
            found.update(items)
        else:
            left = omissions(direct["text"], items)
            found.update(set(items) - set(left) if left else ())
        if kind == "nudge":
            self.shown.setdefault(kind, set()).update(found)
        else:
            self.shown[kind] = found
        if direct["service"] == "memory":
            self.counts.update(counts_lines(direct["text"]))

    def already(self, items):
        shown = set().union(*self.shown.values()) if self.shown else set()
        return bool(items) and all(d in shown or d in self.full_counts() for d in items)

    def full_counts(self, current=None):
        """Digests of the whole counts page, rebuilt from the lines shown so far."""
        lines = {**self.counts, **(current or {})}
        if not lines:
            return set()
        text = "\n".join(lines.values())
        return {digest(text), *(digest(f"{text}\n{p}") for p in POINTERS)}


def classify(shadow, direct, session):
    """The class of one event; `shadow` or `direct` may be None."""
    if shadow and shadow["code"] not in ("ok", "empty"):
        return "only_direct_pull_error" if direct else "pull_error"
    items = shadow["items"] if shadow else []
    if shadow and direct:
        if not items:
            return "only_direct"
        if composed(direct["text"], items):
            return "match"
        left = omissions(direct["text"], items)
        if left and session.already(left):
            return "direct_dedup"
        if direct["service"] == "memory" and len(items) == 1:
            if items[0] in session.full_counts(counts_lines(direct["text"])):
                return "counts_partial_dedup"
        return "different_text"
    if direct:
        return "only_direct"
    if not items:
        return "both_empty"
    return "direct_dedup" if session.already(items) else "only_shadow"


def pair(shadows, directs, services, window):
    """Each record once: same session, service and event, nearest in time first."""
    by_key = {}
    for index, record in enumerate(directs):
        by_key.setdefault((record["session"], record["service"]), []).append(index)
    candidates = []
    for s, shadow in enumerate(shadows):
        key = (shadow["session"], services.get(shadow["producer"]))
        for d in by_key.get(key, ()):
            direct = directs[d]
            gap = abs(direct["t"] - shadow["t"])
            if gap > window or direct["harness"] != shadow["harness"]:
                continue
            if direct["event"] is not None:
                if direct["event"] != shadow["event"]:
                    continue
                if shadow["event"] in TOOL_EVENTS and shadow["tool"] != direct["tool"]:
                    continue
            candidates.append((gap, s, d))
    pairs, used = {}, set()
    for _, s, d in sorted(candidates):
        if s not in pairs and d not in used:
            pairs[s] = d
            used.add(d)
    return pairs, used


def service_for(producer, overrides):
    if producer in overrides:
        return overrides[producer]
    if "quota" in producer:
        return "quota"
    if "memory" in producer or "nudge" in producer:
        return "memory"
    return "run" if "run" in producer else None


def percentile(values, quantile):
    ordered = sorted(values)
    return ordered[max(0, math.ceil(quantile * len(ordered)) - 1)] if ordered else None


def verdict(row):
    failed, lacking = [], []
    unexplained = [c for c in UNEXPLAINED if row["classes"][c]]
    if unexplained:
        failed.append("unexplained " + ", ".join(unexplained))
    if row["match_rate"] is not None and row["match_rate"] < MIN_MATCH:
        failed.append(f"match rate below {MIN_MATCH:.1%}")
    if row["error_rate"] > MAX_ERRORS:
        failed.append(f"pull errors above {MAX_ERRORS:.1%}")
    if row["days"] < MIN_DAYS:
        lacking.append(f"{row['days']} of {MIN_DAYS} days")
    if row["events"] < MIN_EVENTS:
        lacking.append(f"{row['events']} of {MIN_EVENTS} events")
    if row["classes"]["match"] < MIN_MATCHES:
        lacking.append(f"{row['classes']['match']} of {MIN_MATCHES} matching texts")
    if failed:
        return "no-go", "; ".join(failed + lacking)
    if lacking:
        return "not enough data", "; ".join(lacking)
    return "go", "criteria met"


def build_report(log, claude, codex, window=15.0, overrides=None):
    shadows = sorted(log["shadow"], key=lambda r: r["t"])
    overrides = overrides or {}
    services = {r["producer"]: service_for(r["producer"], overrides) for r in shadows}
    stats = Counter()
    sessions_in_log = {r["session"] for r in shadows}
    directs, known = [], set()
    for harness, roots in (("claude-code", claude), ("codex", codex)):
        records, found = read_direct(roots, harness, sessions_in_log, stats)
        directs += records
        known |= {(harness, s) for s in found}
    pairs, used = pair(shadows, directs, services, window)

    first, last = shadows[0]["t"] - window, shadows[-1]["t"] + window
    timeline = [(s["t"], s, directs[pairs[i]] if i in pairs else None)
                for i, s in enumerate(shadows)]
    timeline += [(d["t"], None, d) for i, d in enumerate(directs) if i not in used]
    names = {}
    for s in shadows:
        names.setdefault((s["harness"], services[s["producer"]]), s["producer"])

    rows, sessions = {}, {}
    for when, shadow, direct in sorted(timeline, key=lambda e: e[0]):
        source = shadow or direct
        session = sessions.setdefault((source["harness"], source["session"]), Session())
        if source["event"] == "SessionStart":
            session.reset()
        if shadow is None and not first <= when <= last:
            session.deliver(direct, [])
            stats["direct contexts outside the Bridge log's time range"] += 1
            continue
        kind = classify(shadow, direct, session)
        if shadow is None:
            if any(abs(when - t) <= window and direct["event"] in (event, None)
                   for t, event in log["abandoned"]):
                kind = "only_direct_pull_error"
            elif any(-window <= when - t <= RESTART_SECONDS for t in log["restarts"]):
                kind = "only_direct_daemon_restart"
        elif (direct is None and kind in ("only_shadow", "direct_dedup")
              and (shadow["harness"], shadow["session"]) not in known):
            kind = "no_session_log"
        if direct:
            session.deliver(direct, shadow["items"] if shadow else [])
        producer = shadow["producer"] if shadow else names.get(
            (direct["harness"], direct["service"]), direct["service"])
        key = (source["harness"], source["event"] or "?", producer)
        row = rows.setdefault(key, {"classes": Counter(), "ms": [], "codes": Counter(),
                                    "days": set(), "pairs": 0, "events": 0})
        row["classes"][kind] += 1
        if shadow:
            row["events"] += 1
            row["pairs"] += direct is not None
            row["ms"].append(shadow["ms"])
            row["days"].add(datetime.fromtimestamp(when, UTC).date())
            if shadow["code"] not in ("ok", "empty"):
                row["codes"][shadow["code"]] += 1

    combinations = []
    for (harness, event, producer), row in sorted(rows.items()):
        # An abandoned plan names only its hook event, so it counts against
        # every combination of that event.
        abandoned = sum(e == event for _, e in log["abandoned"])
        classes = row["classes"]
        unexplained = sum(classes[c] for c in UNEXPLAINED)
        comparable = classes["match"] + unexplained
        errors = sum(row["codes"].values()) + abandoned
        total = row["events"] + abandoned
        out = {
            "harness": harness, "event": event, "producer": producer,
            "events": row["events"], "days": len(row["days"]), "pairs": row["pairs"],
            "classes": classes, "comparable": comparable,
            "match_rate": classes["match"] / comparable if comparable else None,
            "error_rate": errors / total if total else 0.0,
            "errors": dict(row["codes"]) | ({"abandoned": abandoned} if abandoned else {}),
            "ms": {f"p{q}": percentile(row["ms"], q / 100) for q in (50, 95, 99)},
        }
        out["verdict"], out["reason"] = verdict(out)
        out["classes"] = dict(classes)
        combinations.append(out)
    return {
        "window_seconds": window,
        "combinations": combinations,
        "inputs": dict(sorted(stats.items())),
        "pull_skipped": dict(log["skipped"]),
        "daemon_starts": len(log["restarts"]),
        "results_without_digests": log["without_digest"],
        "not_measured": list(UNMEASURED),
    }


def table(report):
    head = ("harness", "event", "producer", "events", "days", "pairs", "match",
            "rate", "errors", "ms p50/95/99", "verdict")
    lines = [head]
    for c in report["combinations"]:
        rate = "-" if c["match_rate"] is None else f"{c['match_rate']:.2%}"
        ms = "/".join("-" if v is None else str(v) for v in c["ms"].values())
        lines.append((c["harness"], c["event"], c["producer"], str(c["events"]),
                      str(c["days"]), str(c["pairs"]),
                      str(c["classes"].get("match", 0)), rate,
                      f"{c['error_rate']:.2%}", ms, c["verdict"]))
    widths = [max(map(len, column)) for column in zip(*lines)]
    out = ["  ".join(v.ljust(w) for v, w in zip(line, widths)).rstrip()
           for line in lines]
    out.append("")
    for c in report["combinations"]:
        name = f"{c['harness']} {c['event']} {c['producer']}"
        out.append(f"{name}: {c['reason']}")
        for label, names in (("unexplained", UNEXPLAINED), ("explained", EXPLAINED),
                             ("other", ("both_empty", "pull_error"))):
            found = [f"{n}={c['classes'][n]}" for n in names if c["classes"].get(n)]
            if found:
                out.append(f"  {label}: {' '.join(found)}")
        if c["errors"]:
            codes = " ".join(f"{k}={v}" for k, v in sorted(c["errors"].items()))
            out.append(f"  error codes: {codes}")
    out.append("")
    out.append(f"pairing window: {report['window_seconds']:g}s; daemon starts: "
               f"{report['daemon_starts']}; results without digests: "
               f"{report['results_without_digests']}")
    out += [f"{name}: {count}" for name, count in report["inputs"].items()]
    out += [f"pull_skipped {code}: {n}" for code, n in report["pull_skipped"].items()]
    out.append("not measured by this report:")
    out += [f"  - {item}" for item in report["not_measured"]]
    return "\n".join(out)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("bridge_log", nargs="*", default=["-"],
                        help="daemon log files; - or nothing reads stdin")
    parser.add_argument("--claude", action="append", default=[], metavar="DIR",
                        help="Claude Code session log directory (repeatable)")
    parser.add_argument("--codex", action="append", default=[], metavar="DIR",
                        help="Codex sessions directory (repeatable)")
    parser.add_argument("--window", type=float, default=15.0, metavar="SECONDS")
    parser.add_argument("--producer", action="append", default=[],
                        metavar="NAME=SERVICE",
                        help="service (memory, quota, run) of a producer name")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    overrides = {}
    for item in args.producer:
        name, _, service = item.partition("=")
        if service not in PREFIXES:
            parser.error("--producer wants NAME=memory|quota|run")
        overrides[name] = service
    missing = [d for d in args.claude + args.codex if not Path(d).is_dir()]
    if missing or not args.claude + args.codex:
        parser.error("give existing --claude and/or --codex directories")
    try:
        log = read_bridge(args.bridge_log)
    except OSError as error:
        print(f"unusable input: {error.strerror}", file=sys.stderr)
        return 1
    if not log["shadow"]:
        print("unusable input: no shadow pull_result line with digests "
              f"({log['without_digest']} without)", file=sys.stderr)
        return 1
    report = build_report(log, args.claude, args.codex, args.window, overrides)
    print(json.dumps(report, indent=2) if args.json else table(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
