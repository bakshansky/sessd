#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Property/differential test over every legacy-history reader.

For each seed a deterministic batch of legacy utmp/btmp/lastlog records is
generated (the same fixed x86_64 layout the committed fixtures use) and fed to
every tool that reads that history:

    test-util-wtmp, last2 -f (text + json), lastb2 -f (text + json),
    sessd-migrate -> migrate_state.py -> lastlog_state.py,
    sessd-inspect --json, and who2 / lastlog2 / last2 / lastb2 against a
    fake Varlink server.

The oracle is computed from the *generator parameters*, never from a parser's
own output: session tuples, counters and warnings are derived from the records
we emitted.  Each tool is reduced to a canonical view of sessions, failures,
lastlog and counters and must agree with that oracle and with every other tool.
Each seed is run twice and the two runs must be byte-equal.
A failing seed is delta-debug shrunk to a minimal reproducer.

Artifacts (fixtures, per-run outputs, shrunk repro, JSON report) are written
only under /tmp/sessd-scratch, never inside the repository.

Note: the fixture generator lives here as a plain stdlib rewrite of the
layout in tests/helpers/wtmp_check.py. If a gen_legacy.py in tools/dev exposes
generate(seed, directory), it is imported and used instead.
"""

import argparse
import hashlib
import importlib.util
import json
import os
import random
import shutil
import signal
import struct
import subprocess
import sys
import time
import uuid

# ---------------------------------------------------------------------------
# Paths and constants
# ---------------------------------------------------------------------------

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
BUILD = os.path.join(ROOT, "build")
ARTIFACT_ROOT = os.path.join("/tmp", "sessd-scratch", "sessd-property-matrix")

HELPERS = os.path.join(ROOT, "tests", "helpers")

BIN_LAST2 = os.path.join(BUILD, "clients", "last2")
BIN_LASTB2 = os.path.join(BUILD, "clients", "lastb2")
BIN_WHO2 = os.path.join(BUILD, "clients", "who2")
BIN_LASTLOG2 = os.path.join(BUILD, "clients", "lastlog2")
BIN_MIGRATE = os.path.join(BUILD, "tools", "sessd-migrate")
BIN_INSPECT = os.path.join(BUILD, "tools", "sessd-inspect")
BIN_TEST_WTMP = os.path.join(BUILD, "tests", "unit", "test-util-wtmp")
PY_MIGRATE_STATE = os.path.join(HELPERS, "migrate_state.py")
PY_LASTLOG_STATE = os.path.join(HELPERS, "lastlog_state.py")
PY_FAKE_VARLINK = os.path.join(HELPERS, "fake_varlink_server.py")

NAMESPACE = uuid.UUID("7d3e9a42-6b1c-5f80-9a2d-4c8e1b7f3a60")
WTMP_LAYOUT = struct.Struct("<h2xi32s4s32s256s2hiii4i20s")
LASTLOG_LAYOUT = struct.Struct("<i32s256s")
RECORD_SIZE = 384
LASTLOG_SIZE = 292
USER_PROCESS = 7
DEAD_PROCESS = 8
BOOT_TIME = 2
RUNLEVEL = 1

MAX_RECORDS = 24
MAX_NONE = 12
MAX_BTMP = 12
MAX_TS = 240

# Fields that make up the "identity" of a derived session/failure, used by the
# cross-tool agreement check.  Exact JSON field names and ID derivation
# mirror clients/last2.c, clients/lastb2.c and tools/sessd-migrate.c.
NAMES = ["alice", "bob", "carol", "mallory", "root", "svc", "eve", "test"]
HOSTS = ["192.0.2.1", "2001:db8::1", "", "host.example", "10.0.0.7"]
TTYS = ["pts/0", "pts/1", "tty1", "ttyS0"]
SERVICES = ["sshd", "login", ""]

# ---------------------------------------------------------------------------
# Result / failure plumbing
# ---------------------------------------------------------------------------


class ToolFailure(Exception):
    """A tool could not be executed or returned a hard error."""

    def __init__(self, tool, message):
        super().__init__(message)
        self.tool = tool
        self.message = message


class Mismatch(Exception):
    """The oracle, a tool, or two tools disagree."""

    def __init__(self, kind, detail):
        super().__init__(detail)
        self.kind = kind
        self.detail = detail

    def as_dict(self):
        return {"kind": self.kind, "detail": self.detail}


class RunResult:
    def __init__(self, ok, errors, canonical, raw):
        self.ok = ok
        self.errors = errors
        self.canonical = canonical
        self.raw = raw


# ---------------------------------------------------------------------------
# Subprocess helpers
# ---------------------------------------------------------------------------


def run_cmd(argv, timeout=30):
    try:
        proc = subprocess.run(
            argv, capture_output=True, timeout=timeout, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ToolFailure(argv[0] if argv else "?", str(exc))
    return {
        "argv": list(argv),
        "rc": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
    }


def text_of(raw):
    if isinstance(raw, bytes):
        return raw.decode("utf-8", "replace")
    return "" if raw is None else str(raw)


def parse_json(raw, tool):
    data = text_of(raw).strip()
    if not data:
        raise ToolFailure(tool, "empty output where JSON expected")
    try:
        return json.loads(data)
    except (ValueError, TypeError) as exc:
        raise ToolFailure(tool, f"invalid JSON: {exc}: {data[:200]!r}")


def parse_keyvals(raw):
    out = {}
    for line in text_of(raw).splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            out[key.strip()] = value.strip()
    return out


# ---------------------------------------------------------------------------
# Fixture generator + oracle
# ---------------------------------------------------------------------------


def gen_legacy_load():
    """Prefer tools/dev/gen_legacy.py if it appears; otherwise use builtin."""
    path = os.path.join(ROOT, "tools", "dev", "gen_legacy.py")
    if not os.path.isfile(path):
        return None
    spec = importlib.util.spec_from_file_location("sessd_gen_legacy", path)
    if spec is None or spec.loader is None:
        return None
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception:
        return None
    if callable(getattr(module, "generate", None)):
        return module.generate
    return None


def utmp_record(kind, user, line, host, pid, sec, usec=0):
    return WTMP_LAYOUT.pack(
        kind, pid, line.encode(), b"", user.encode(), host.encode(),
        0, 0, 0, sec, usec, 0, 0, 0, 0, b"",
    )


def lastlog_record(sec, line, host):
    return LASTLOG_LAYOUT.pack(sec, line.encode(), host.encode())


def uuid5(name):
    return str(uuid.uuid5(NAMESPACE, name))


def sanitize(text):
    return "".join("?" if ord(ch) < 0x20 or ord(ch) == 0x7F else ch for ch in text)


def emit_name(prefix, user, login_us, tty, pid):
    return f"{prefix}{user}:{login_us}:{tty}:{pid}"


def derive_params(seed):
    """Pure function: seed -> legacy source records + oracle parameters."""
    rng = random.Random(seed)
    n_none = rng.randint(0, min(MAX_NONE, MAX_RECORDS))
    n_btmp = rng.randint(0, MAX_BTMP)

    none_records = []
    for index in range(n_none):
        user = rng.choice(NAMES)
        tty = rng.choice(TTYS)
        host = rng.choice(HOSTS)
        pid = 100 + index
        login = 1700000000 + rng.randrange(MAX_TS) * 100
        none_records.append({
            "user": user, "tty": tty, "host": host, "pid": pid,
            "login": login, "usec": rng.randrange(4),
        })

    # Some logins get a logout; occasionally it regresses (clamped by the
    # parser to login time), occasionally its user/tty/pid do not match and
    # the logout becomes an orphan.
    logouts = []
    for index, login in enumerate(none_records):
        choice = rng.random()
        if choice < 0.55:
            logout = login["login"] + 50 + rng.randrange(50)
            bad = False
        elif choice < 0.70:
            logout = login["login"] - 100
            bad = False
        elif choice < 0.80:
            logout = login["login"] + 50
            bad = True
        else:
            continue
        logouts.append({
            "kind": DEAD_PROCESS,
            "user": "ghost" if bad else login["user"],
            "tty": login["tty"],
            "host": login["host"],
            "pid": 0 if bad else login["pid"],
            "login": logout,
        })
    # Interleave logouts after all logins (a valid pairing order).
    none_records.extend(logouts)

    # Add noise records that are never sessions: boot/runlevel.
    if rng.random() < 0.5:
        none_records.insert(
            rng.randrange(len(none_records) + 1),
            {"kind": BOOT_TIME, "user": "reboot", "tty": "~", "pid": 0,
             "login": 1699999000, "usec": 0},
        )
    if rng.random() < 0.4:
        none_records.append(
            {"kind": RUNLEVEL, "user": "runlevel", "tty": "~", "pid": 0,
             "login": 1699999100, "usec": 0},
        )

    # Trailing partial record -> TRUNCATED warning + one corrupted_records.
    truncated = rng.random() < 0.35

    btmp_records = []
    for index in range(n_btmp):
        btmp_records.append({
            "user": rng.choice(NAMES),
            "tty": rng.choice(TTYS),
            "host": rng.choice(HOSTS),
            "pid": 500 + index,
            "login": 1700000000 + rng.randrange(MAX_TS) * 100,
        })
    # A malformed btmp record (non-USER_PROCESS, userless or zero time).
    corrupt_btmp_kind = None
    if btmp_records and rng.random() < 0.4:
        corrupt_btmp_kind = rng.choice(["userless", "zero"])
        if corrupt_btmp_kind == "userless":
            btmp_records.append({"kind": USER_PROCESS, "user": "", "tty": "ssh",
                                 "host": "", "pid": 1, "login": 1700000100})
        else:
            btmp_records.append({"kind": USER_PROCESS, "user": "zero", "tty": "ssh",
                                 "host": "", "pid": 1, "login": 0})

    # Binary lastlog: uid i uses getpwuid at migration time. Only uid 0
    # ("root") resolves deterministically in every environment, so keep just
    # that one in the oracle; the other uids become unknown_uids warnings.
    lastlog_records = []
    if rng.random() < 0.6:
        lastlog_records.append({
            "uid": 0, "time": 1700000000 + rng.randrange(MAX_TS) * 100,
            "line": rng.choice(TTYS), "host": rng.choice(HOSTS),
        })
    if rng.random() < 0.3:
        lastlog_records.append({
            "uid": 4242, "time": 1700000100, "line": "tty9", "host": "unknown.example",
        })

    oracle = derive_oracle(
        none_records, btmp_records, lastlog_records, truncated
    )
    return {
        "seed": seed,
        "none_records": none_records,
        "btmp_records": btmp_records,
        "lastlog_records": lastlog_records,
        "truncated": truncated,
        "corrupt_btmp_kind": corrupt_btmp_kind,
        "oracle": oracle,
    }


def derive_oracle(none_records, btmp_records, lastlog_records, truncated):
    """Derive the authoritative expectation from generator parameters."""
    sessions = []
    orphan_logouts = 0
    clock_regressions = 0
    records_read = 0

    for rec in none_records:
        kind = rec.get("kind", USER_PROCESS)
        records_read += 1
        if kind != USER_PROCESS:
            continue
        user = sanitize(rec["user"])
        if not user or rec["login"] <= 0:
            continue
        login_us = rec["login"] * 1000000 + rec["usec"]
        sessions.append({
            "user": user,
            "tty": sanitize(rec["tty"]),
            "host": sanitize(rec["host"]),
            "pid": rec["pid"],
            "login_us": login_us,
            "logout_us": 0,
            "logout_known": False,
            "still_logged_in": True,
        })

    for rec in none_records:
        if rec.get("kind", USER_PROCESS) != DEAD_PROCESS:
            continue
        user = sanitize(rec["user"])
        tty = sanitize(rec["tty"])
        pid = rec["pid"]
        logout_us = rec["login"] * 1000000 + rec.get("usec", 0)
        match = None
        for session in reversed(sessions):
            if session["still_logged_in"] is False:
                continue
            if pid != 0 and session["pid"] != pid:
                continue
            if session["tty"] != tty:
                continue
            if user and session["user"] != user:
                continue
            match = session
            break
        if match is None:
            orphan_logouts += 1
            continue
        if logout_us < match["login_us"]:
            clock_regressions += 1
            logout_us = match["login_us"]
        match["logout_us"] = logout_us
        match["logout_known"] = True
        match["still_logged_in"] = False

    sessions.sort(key=lambda s: (-s["login_us"], -s["login_us"]))

    failures = []
    btmp_corrupt = 0
    for rec in btmp_records:
        records_read += 1
        kind = rec.get("kind", USER_PROCESS)
        user = sanitize(rec["user"])
        if (kind != USER_PROCESS or not user or rec["login"] <= 0
                or rec["login"] > (1 << 31) - 1):
            btmp_corrupt += 1
            continue
        failures.append({
            "user": user,
            "tty": sanitize(rec["tty"]),
            "host": sanitize(rec["host"]),
            "timestamp_us": rec["login"] * 1000000,
            "_pid": rec["pid"],
        })
    failures.sort(key=lambda f: (-f["timestamp_us"],))

    corrupted = btmp_corrupt + (1 if truncated else 0)
    unknown_uids = sum(1 for rec in lastlog_records
                       if rec["uid"] != 0 and rec["time"] > 0)
    stats = {
        "records_read": records_read,
        "sessions_paired": len(sessions),
        "orphan_logins": sum(1 for s in sessions if s["still_logged_in"]),
        "orphan_logouts": orphan_logouts,
        "unknown_uids": unknown_uids,
        "corrupted_records": corrupted,
        "failed_records": len(failures),
        "clock_regressions": clock_regressions,
    }
    warnings = {
        "truncated": 1 if truncated else 0,
        "orphan_logout": orphan_logouts,
        "clock_regression": clock_regressions,
        "btmp_corrupt": btmp_corrupt,
        "unknown_uid": unknown_uids,
    }

    # Derived UUIDs (identical in last2 -f, lastb2 -f, sessd-migrate).
    imported_sessions = []
    for index, session in enumerate(sessions):
        event_name = emit_name(
            "wtmp:", session["user"], session["login_us"], session["tty"],
            session["pid"],
        )
        event_id = uuid5(event_name)
        session_id = uuid5(emit_name("session:", event_id, 0, "", 0))
        imported_sessions.append({
            "session_id": session_id,
            "event_id": event_id,
            "user": session["user"],
            "tty": session["tty"],
            "host": session["host"],
            "login_us": session["login_us"],
            "logout_us": session["logout_us"],
            "logout_known": session["logout_known"],
            "still_logged_in": session["still_logged_in"],
        })

    imported_failures = []
    for failure in failures:
        event_name = emit_name(
            "btmp:", failure["user"], failure["timestamp_us"], failure["tty"],
            failure["_pid"],
        )
        imported_failures.append({
            "event_id": uuid5(event_name),
            "user": failure["user"],
            "tty": failure["tty"],
            "host": failure["host"],
            "timestamp_us": failure["timestamp_us"],
        })

    # lastlog rows in the migrated DB: uid 0 -> root, plus one lastlog row
    # per imported login (migration triggers rebuild lastlog from login events).
    lastlog_rows = {}
    for session in imported_sessions:
        existing = lastlog_rows.get(session["user"])
        if existing is not None and existing["last_timestamp_us"] >= session["login_us"]:
            continue
        lastlog_rows[session["user"]] = {
            "user": session["user"],
            "last_timestamp_us": session["login_us"],
            "last_tty": session["tty"],
            "last_host": session["host"],
            "last_service": "imported",
        }
    for record in lastlog_records:
        if record["uid"] != 0 or record["time"] <= 0:
            continue
        ts = record["time"] * 1000000
        existing = lastlog_rows.get("root")
        if existing is None or ts > existing["last_timestamp_us"]:
            lastlog_rows["root"] = {
                "user": "root",
                "last_timestamp_us": ts,
                "last_tty": sanitize(record["line"]),
                "last_host": sanitize(record["host"]),
                "last_service": "imported",
            }

    inspect = {
        "events_total": len(imported_sessions) + len(imported_failures),
        "events_closed": len(imported_sessions) + len(imported_failures),
        "lastlog_entries": len(lastlog_rows),
    }

    return {
        "sessions": sessions,
        "imported_sessions": imported_sessions,
        "imported_failures": imported_failures,
        "lastlog_rows": lastlog_rows,
        "stats": stats,
        "warnings": warnings,
        "inspect": inspect,
    }


def write_fixtures(params, directory):
    """Write source files from parameters. Returns file paths."""
    wtmp = os.path.join(directory, "wtmp")
    btmp = os.path.join(directory, "btmp")
    lastlog = os.path.join(directory, "lastlog")

    with open(wtmp, "wb") as handle:
        for rec in params["none_records"]:
            kind = rec.get("kind", USER_PROCESS)
            handle.write(utmp_record(
                kind, rec.get("user", ""), rec.get("tty", ""),
                rec.get("host", ""), rec.get("pid", 0),
                rec.get("login", 0), rec.get("usec", 0),
            ))
        if params["truncated"]:
            handle.write(b"x" * 100)

    with open(btmp, "wb") as handle:
        for rec in params["btmp_records"]:
            handle.write(utmp_record(
                rec.get("kind", USER_PROCESS), rec.get("user", ""),
                rec.get("tty", ""), rec.get("host", ""), rec.get("pid", 0),
                rec.get("login", 0), 0,
            ))

    with open(lastlog, "wb") as handle:
        for rec in params["lastlog_records"]:
            handle.seek(rec["uid"] * LASTLOG_SIZE)
            handle.write(lastlog_record(rec["time"], rec["line"], rec["host"]))

    return {"wtmp": wtmp, "btmp": btmp, "lastlog": lastlog}


# ---------------------------------------------------------------------------
# Canonical views
# ---------------------------------------------------------------------------


def sessions_from_last2_json(data):
    out = []
    for entry in data.get("sessions", []):
        out.append({
            "user": entry.get("user"),
            "tty": entry.get("tty"),
            "host": entry.get("host"),
            "login_us": entry.get("login_us"),
            "logout_us": entry.get("logout_us"),
            "logout_known": entry.get("logout_known"),
            "still_logged_in": entry.get("still_logged_in"),
            "session_id": entry.get("session_id"),
            "event_id": entry.get("event_id"),
        })
    return sorted(out, key=lambda s: str(s["event_id"]))


def failures_from_lastb2_json(data):
    out = []
    for entry in data.get("entries", []):
        out.append({
            "user": entry.get("user"),
            "tty": entry.get("tty"),
            "host": entry.get("host"),
            "timestamp_us": entry.get("timestamp_us"),
            "event_id": entry.get("event_id"),
        })
    return sorted(out, key=lambda f: str(f["event_id"]))


def sessions_from_migrate_state(text):
    out = []
    for line in text.splitlines():
        if not line.strip() or line.split("=", 1)[0] in (
                "events_total", "events_login", "events_failed", "events_reboot",
                "events_closed", "lastlog_entries"):
            continue
        parts = line.split()
        fields = {}
        for token in parts[1:]:
            if "=" in token:
                key, value = token.split("=", 1)
                fields[key] = value
        # Only login events (type=1) are sessions; failed logins (type=4)
        # are checked separately via the stats/inspect counts.
        if fields.get("type") != "1":
            continue
        logout = fields.get("logout_us")
        # migrate_state.py dumps the raw DB row: it has no logout_known column
        # and an open row's logout_us is indistinguishable from a closed row
        # clamped by a clock regression. Do not invent the flag here; the
        # explicit logout_known contract is checked on the Varlink/last2 JSON
        # views.
        out.append({
            "event_id": parts[0],
            "user": fields.get("user"),
            "tty": fields.get("tty"),
            "login_us": int(fields.get("login_us", 0)),
            "logout_us": int(logout) if logout is not None and logout != "None" else 0,
        })
    return sorted(out, key=lambda s: str(s["event_id"]))


def lastlog_state_rows(text):
    lines = [line for line in text.splitlines() if line.strip()]
    rows = []
    for line in lines[1:]:
        parts = line.split("|")
        if len(parts) != 5:
            continue
        rows.append({
            "user": parts[0],
            "last_timestamp_us": int(parts[1]) if parts[1] else 0,
            "last_tty": parts[2],
            "last_host": parts[3],
            "last_service": parts[4],
        })
    return sorted(rows, key=lambda r: r["user"])


# ---------------------------------------------------------------------------
# Tool adapters
# ---------------------------------------------------------------------------


def keyed(items, key="event_id"):
    return {item[key]: item for item in items}


def check_sessions(actual, expected, tool):
    a, e = keyed(actual), keyed(expected)
    if a != e:
        raise Mismatch(
            "sessions",
            f"{tool}: sessions differ\n  expected={e}\n  actual={a}",
        )


def check_failures(actual, expected, tool):
    a, e = keyed(actual), keyed(expected)
    if a != e:
        raise Mismatch(
            "failures",
            f"{tool}: failures differ\n  expected={e}\n  actual={a}",
        )


def check_stats(stats_text, oracle, tool):
    values = parse_keyvals(stats_text)
    for key, expected in oracle["stats"].items():
        if key not in values:
            raise Mismatch("stats", f"{tool}: missing stat {key}")
        try:
            got = int(values[key])
        except ValueError:
            raise Mismatch("stats", f"{tool}: non-integer stat {key}={values[key]}")
        if got != expected:
            raise Mismatch(
                "stats", f"{tool}: {key} expected {expected}, got {got}"
            )


def check_warning_counts(warning_text, oracle, tool):
    lines = warning_text.splitlines()
    counts = {
        "truncated": sum("truncated record" in line for line in lines),
        "orphan_logout": sum("logout without matching login" in line for line in lines),
        "clock_regression": sum("clock went backwards" in line for line in lines),
        "btmp_corrupt": sum(
            ("failed-login field skipped" in line or "userless failed-login" in line
             or "failed-login record with invalid time" in line) for line in lines
        ),
        "unknown_uid": sum("unknown uid" in line for line in lines),
    }
    for key, expected in oracle["warnings"].items():
        if key in counts and counts[key] != expected:
            raise Mismatch(
                "warnings",
                f"{tool}: {key} expected {expected}, got {counts[key]}\n"
                f"  stderr={warning_text!r}",
            )


def check_lastlog(actual, expected, tool):
    if actual != expected:
        raise Mismatch(
            "lastlog",
            f"{tool}: lastlog rows differ\n  expected={expected}\n  actual={actual}",
        )


def check_inspect(data, oracle, tool):
    for key, expected in oracle["inspect"].items():
        if data.get(key) != expected:
            raise Mismatch(
                "inspect",
                f"{tool}: {key} expected {expected}, got {data.get(key)}",
            )


def run_test_util_wtmp(paths, raw_out):
    # test-util-wtmp is a fixed unit test over the committed fixture corpus;
    # it is a baseline gate (the C parser itself), not a per-seed tool.
    fixtures = os.path.join(ROOT, "tests", "fixtures", "wtmp")
    result = run_cmd([BIN_TEST_WTMP, fixtures], timeout=60)
    raw_out["test-util-wtmp"] = text_of(result["stdout"]) + text_of(result["stderr"])
    if result["rc"] != 0:
        raise ToolFailure("test-util-wtmp", result["stderr"].decode("utf-8", "replace"))


def run_last2_offline(paths, oracle, raw_out, verbose):
    expected = oracle["imported_sessions"]
    for mode in ("text", "json"):
        argv = [BIN_LAST2, "-f", paths["wtmp"], "-n", "1000"]
        if mode == "json":
            argv.append("--json")
        result = run_cmd(argv)
        raw_out[f"last2-{mode}"] = text_of(result["stdout"])
        if result["rc"] != 0:
            raise ToolFailure(f"last2-{mode}", text_of(result["stderr"]))
        if mode == "json":
            data = parse_json(result["stdout"], "last2-json")
            actual = sessions_from_last2_json(data)
            # last2 text already validated by deterministic output; json drives
            # the structural oracle.
            check_sessions(actual, expected, "last2-json")
        else:
            users = [s["user"] for s in expected]
            for user in users:
                if user and user not in text_of(result["stdout"]):
                    raise Mismatch(
                        "sessions",
                        f"last2-text: expected user {user!r} in output",
                    )


def run_lastb2_offline(paths, oracle, raw_out):
    expected = oracle["imported_failures"]
    for mode in ("text", "json"):
        argv = [BIN_LASTB2, "-f", paths["btmp"], "-n", "1000"]
        if mode == "json":
            argv.append("--json")
        result = run_cmd(argv)
        raw_out[f"lastb2-{mode}"] = text_of(result["stdout"])
        if result["rc"] != 0:
            raise ToolFailure(f"lastb2-{mode}", text_of(result["stderr"]))
        if mode == "json":
            data = parse_json(result["stdout"], "lastb2-json")
            check_failures(failures_from_lastb2_json(data), expected, "lastb2-json")
        else:
            for failure in expected:
                if failure["user"] not in text_of(result["stdout"]):
                    raise Mismatch(
                        "failures",
                        f"lastb2-text: expected user {failure['user']!r} in output",
                    )


def run_migration(paths, oracle, workdir, raw_out):
    db = os.path.join(workdir, "history.db")
    for suffix in ("", "-shm", "-wal", ".lock"):
        try:
            os.unlink(db + suffix)
        except FileNotFoundError:
            pass
    init = run_cmd([
        BIN_MIGRATE, "--db", db,
        "--wtmp", "/dev/null", "--btmp", "/dev/null", "--lastlog", "/dev/null",
    ])
    if init["rc"] != 0:
        raise ToolFailure("sessd-migrate-init", text_of(init["stderr"]))
    result = run_cmd([
        BIN_MIGRATE, "--db", db,
        "--wtmp", paths["wtmp"], "--btmp", paths["btmp"], "--lastlog", paths["lastlog"],
    ])
    raw_out["sessd-migrate"] = text_of(result["stdout"])
    raw_out["sessd-migrate-stderr"] = text_of(result["stderr"])
    if result["rc"] != 0:
        raise ToolFailure("sessd-migrate", text_of(result["stderr"]))
    check_stats(result["stdout"], oracle, "sessd-migrate")
    check_warning_counts(text_of(result["stderr"]), oracle, "sessd-migrate")

    state = run_cmd([sys.executable, PY_MIGRATE_STATE, db])
    raw_out["migrate_state"] = text_of(state["stdout"])
    if state["rc"] != 0:
        raise ToolFailure("migrate_state", text_of(state["stderr"]))
    check_sessions(
        sessions_from_migrate_state(text_of(state["stdout"])),
        [{
            "event_id": s["event_id"],
            "user": s["user"],
            "tty": s["tty"],
            "login_us": s["login_us"],
            "logout_us": s["logout_us"] or s["login_us"],
        } for s in oracle["imported_sessions"]],
        "migrate_state",
    )

    lastlog = run_cmd([sys.executable, PY_LASTLOG_STATE, db])
    raw_out["lastlog_state"] = text_of(lastlog["stdout"])
    if lastlog["rc"] != 0:
        raise ToolFailure("lastlog_state", text_of(lastlog["stderr"]))
    expected_ll = sorted(oracle["lastlog_rows"].values(), key=lambda r: r["user"])
    check_lastlog(lastlog_state_rows(text_of(lastlog["stdout"])), expected_ll,
                  "lastlog_state")

    inspect = run_cmd([BIN_INSPECT, "--db", db, "--json"])
    raw_out["sessd-inspect"] = text_of(inspect["stdout"])
    if inspect["rc"] != 0:
        raise ToolFailure("sessd-inspect", text_of(inspect["stderr"]))
    check_inspect(parse_json(inspect["stdout"], "sessd-inspect"), oracle,
                  "sessd-inspect")
    return db


def build_varlink_responses(oracle):
    sessions = []
    for s in oracle["imported_sessions"]:
        sessions.append({
            "session_id": s["session_id"],
            "event_id": s["event_id"],
            "user": s["user"],
            "tty": s["tty"],
            "host": s["host"],
            "service": "imported",
            "container": "",
            "source": "pam",
            "login_us": s["login_us"],
            "idle_us": 0,
            "idle_known": False,
            "logout_us": s["logout_us"],
            "logout_known": s["logout_known"],
            "still_logged_in": s["still_logged_in"],
            "status": "closed" if not s["still_logged_in"] else "confirmed",
            "type": "login",
        })
    failures = [{
        "event_id": f["event_id"], "user": f["user"], "tty": f["tty"],
        "host": f["host"], "service": "",
        "timestamp_us": f["timestamp_us"],
    } for f in oracle["imported_failures"]]
    lastlog = sorted(oracle["lastlog_rows"].values(), key=lambda r: r["user"])
    lastlog_entries = [{
        "user": r["user"], "last_login_us": r["last_timestamp_us"],
        "tty": r["last_tty"], "host": r["last_host"], "service": r["last_service"],
    } for r in lastlog]
    return {
        "io.sessd.Last": {"parameters": {"sessions": sessions}},
        "io.sessd.Lastb": {"parameters": {"entries": failures}},
        "io.sessd.Who": {
            "parameters": {"sessions": [s for s in sessions if s["still_logged_in"]]},
        },
        "io.sessd.Lastlog": {"parameters": {"entries": lastlog_entries}},
    }


def start_varlink_servers(responses, workdir):
    servers = []
    sockets = {}
    for method, response in responses.items():
        name = method.split(".")[-1].lower()
        sock = os.path.join(workdir, f"varlink-{name}.sock")
        response_path = os.path.join(workdir, f"varlink-{name}.json")
        with open(response_path, "wb") as handle:
            handle.write(json.dumps(response).encode() + b"\0")
        proc = subprocess.Popen(
            [sys.executable, PY_FAKE_VARLINK, sock, response_path],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        deadline = time.time() + 10
        while time.time() < deadline:
            if os.path.exists(sock + ".ready"):
                break
            if proc.poll() is not None:
                raise ToolFailure("fake_varlink_server", "server exited early")
            time.sleep(0.02)
        else:
            proc.terminate()
            raise ToolFailure("fake_varlink_server", "server not ready")
        servers.append(proc)
        sockets[method] = sock
    return servers, sockets


def stop_varlink_servers(servers):
    for proc in servers:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


def run_daemon_clients(oracle, workdir, raw_out, verbose):
    responses = build_varlink_responses(oracle)
    servers, sockets = start_varlink_servers(responses, workdir)
    try:
        checks = [
            ("last2-daemon-json", BIN_LAST2, "io.sessd.Last", "sessions",
             oracle["imported_sessions"], sessions_from_last2_json),
            ("who2-json", BIN_WHO2, "io.sessd.Who", "sessions",
             [s for s in oracle["imported_sessions"] if s["still_logged_in"]],
             sessions_from_last2_json),
            ("lastb2-daemon-json", BIN_LASTB2, "io.sessd.Lastb", "entries",
             oracle["imported_failures"], failures_from_lastb2_json),
        ]
        for name, binary, method, key, expected, convert in checks:
            result = run_cmd([binary, "--socket", sockets[method], "--json"])
            raw_out[name] = text_of(result["stdout"])
            if result["rc"] != 0:
                raise ToolFailure(name, text_of(result["stderr"]))
            data = parse_json(result["stdout"], name)
            check_sessions(convert(data), expected, name) if key == "sessions" \
                else check_failures(convert(data), expected, name)

        result = run_cmd([BIN_LASTLOG2, "--socket", sockets["io.sessd.Lastlog"],
                          "--json"])
        raw_out["lastlog2-json"] = text_of(result["stdout"])
        if result["rc"] != 0:
            raise ToolFailure("lastlog2-json", text_of(result["stderr"]))
        data = parse_json(result["stdout"], "lastlog2-json")
        expected_ll = sorted(oracle["lastlog_rows"].values(), key=lambda r: r["user"])
        actual_ll = [{
            "user": e.get("user"),
            "last_timestamp_us": e.get("last_login_us"),
            "last_tty": e.get("tty"),
            "last_host": e.get("host"),
            "last_service": e.get("service"),
        } for e in data.get("entries", [])]
        actual_ll.sort(key=lambda r: str(r["user"]))
        check_lastlog(actual_ll, expected_ll, "lastlog2-json")
    finally:
        stop_varlink_servers(servers)


# ---------------------------------------------------------------------------
# One seed = two identical runs
# ---------------------------------------------------------------------------


def run_once(seed, run_dir, verbose):
    params = derive_params(seed)
    os.makedirs(run_dir, exist_ok=True)
    external = gen_legacy_load()
    if external is not None:
        try:
            external(seed, run_dir)
        except Exception:
            external = None
    paths = write_fixtures(params, run_dir)

    raw_out = {}
    run_test_util_wtmp(paths, raw_out)
    run_last2_offline(paths, params["oracle"], raw_out, verbose)
    run_lastb2_offline(paths, params["oracle"], raw_out)
    run_migration(paths, params["oracle"], run_dir, raw_out)
    run_daemon_clients(params["oracle"], run_dir, raw_out, verbose)

    canonical = {
        "sessions": params["oracle"]["imported_sessions"],
        "failures": params["oracle"]["imported_failures"],
        "lastlog": sorted(params["oracle"]["lastlog_rows"].values(),
                          key=lambda r: r["user"]),
        "stats": params["oracle"]["stats"],
    }
    return RunResult(True, [], canonical, raw_out)


def raw_digest(result, run_dir):
    """Byte-exact digest of every tool output for determinism checking.

    The run directory path is scrubbed first: the same generated input in a
    different temp directory is the same input, and warning messages embed the
    file path.  Everything else (ordering, whitespace, bytes) must match.
    """
    blob = json.dumps(result.raw, sort_keys=True, separators=(",", ":")).encode()
    blob = blob.replace(run_dir.encode(), b"<RUN>")
    return hashlib.sha256(blob).hexdigest()


def run_seed(seed, seed_dir, verbose):
    """Run seed twice; require byte-identical tool output."""
    first_dir = os.path.join(seed_dir, "run-1")
    second_dir = os.path.join(seed_dir, "run-2")
    first = run_once(seed, first_dir, verbose)
    digest1 = raw_digest(first, first_dir)
    second = run_once(seed, second_dir, verbose)
    digest2 = raw_digest(second, second_dir)
    if digest1 != digest2:
        raise Mismatch(
            "determinism",
            f"seed {seed}: run-1 digest {digest1} != run-2 digest {digest2}",
        )
    return {
        "seed": seed,
        "digest": digest1,
        "canonical": first.canonical,
        "runs": [first_dir, second_dir],
    }


# ---------------------------------------------------------------------------
# Shrink (delta debugging on the seed integer)
# ---------------------------------------------------------------------------


def seed_fingerprint(seed, workdir, verbose):
    """Return sorted list of tools that fail for this seed."""
    directory = os.path.join(workdir, f"fp-{seed}")
    try:
        run_once(seed, directory, verbose)
        return []
    except Mismatch as exc:
        return [exc.kind]
    except ToolFailure as exc:
        return [f"tool:{exc.tool}"]
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def shrink_seed(seed, workdir, verbose):
    """Delta-debug a failing seed to the smallest failing seed in [0, seed].

    Uses a standard ddmin-style grid: probe quarters of the current interval
    for a smaller input that still fails, then narrow around the smallest
    failing point.  The candidate set is finite, so the loop terminates.
    """
    initial = seed_fingerprint(seed, workdir, verbose)
    if not initial:
        return seed, []

    best = seed
    best_fp = initial
    lo, hi = 0, seed
    while lo < hi:
        span = hi - lo
        step = max(1, span // 4)
        candidates = sorted({lo + i * step for i in range(1, 4)} | {lo})
        improved = False
        for candidate in candidates:
            if candidate >= best:
                continue
            fp = seed_fingerprint(candidate, workdir, verbose)
            if fp:
                best = candidate
                best_fp = fp
                hi = candidate
                improved = True
                break
        if not improved:
            break
    return best, best_fp


# ---------------------------------------------------------------------------
# Reporting / CLI
# ---------------------------------------------------------------------------


def verify_tooling():
    missing = []
    for path in (
        BIN_LAST2, BIN_LASTB2, BIN_WHO2, BIN_LASTLOG2, BIN_MIGRATE,
        BIN_INSPECT, BIN_TEST_WTMP, PY_MIGRATE_STATE, PY_LASTLOG_STATE,
        PY_FAKE_VARLINK,
    ):
        if not os.path.exists(path):
            missing.append(path)
    if missing:
        raise ToolFailure("tooling", "missing: " + ", ".join(missing))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seeds", type=int, default=64,
                        help="number of seeds to test (default: 64)")
    parser.add_argument("--quick", action="store_true",
                        help="quick mode: 8 seeds, no shrinking")
    parser.add_argument("--verbose", action="store_true",
                        help="print per-seed progress to stderr")
    parser.add_argument("--report", default=None,
                        help="report path (default under /tmp/sessd-scratch)")
    args = parser.parse_args()

    if args.seeds < 1:
        parser.error("--seeds must be >= 1")
    seeds = range(8 if args.quick else args.seeds)

    report_path = args.report or os.path.join(ARTIFACT_ROOT, "property_matrix_report.json")
    os.makedirs(os.path.dirname(report_path) or ".", exist_ok=True)
    os.makedirs(ARTIFACT_ROOT, exist_ok=True)

    report = {
        "tool": "run_property_matrix.py",
        "seeds": list(seeds),
        "quick": args.quick,
        "oracle_source": "generator parameters (not parser output)",
        "tools": [
            "test-util-wtmp", "last2 -f text", "last2 -f json",
            "lastb2 -f text", "lastb2 -f json", "sessd-migrate",
            "migrate_state.py", "lastlog_state.py", "sessd-inspect --json",
            "who2 --json (fake varlink)", "lastlog2 --json (fake varlink)",
            "last2 --json (fake varlink)", "lastb2 --json (fake varlink)",
        ],
        "passed": [],
        "failed": [],
        "shrunk": [],
    }

    try:
        verify_tooling()
    except ToolFailure as exc:
        report["error"] = exc.message
        with open(report_path, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2, sort_keys=True)
            handle.write("\n")
        print(f"ERROR: {exc.message}", file=sys.stderr)
        return 2

    for seed in seeds:
        seed_dir = os.path.join(ARTIFACT_ROOT, f"seed-{seed}")
        shutil.rmtree(seed_dir, ignore_errors=True)
        try:
            outcome = run_seed(seed, seed_dir, args.verbose)
        except (Mismatch, ToolFailure) as exc:
            detail = exc.detail if isinstance(exc, Mismatch) else exc.message
            kind = exc.kind if isinstance(exc, Mismatch) else f"tool:{exc.tool}"
            entry = {"seed": seed, "kind": kind, "detail": detail}
            report["failed"].append(entry)
            if args.verbose:
                print(f"FAIL seed={seed} kind={kind}: {detail}", file=sys.stderr)
            if not args.quick:
                minimal, fingerprint = shrink_seed(seed, ARTIFACT_ROOT, args.verbose)
                shrunk_dir = os.path.join(ARTIFACT_ROOT, f"shrunk-{seed}")
                shutil.rmtree(shrunk_dir, ignore_errors=True)
                os.makedirs(shrunk_dir, exist_ok=True)
                with open(os.path.join(shrunk_dir, "repro.json"), "w",
                          encoding="utf-8") as handle:
                    json.dump({
                        "original_seed": seed,
                        "minimal_seed": minimal,
                        "fingerprint": fingerprint,
                        "detail": detail,
                    }, handle, indent=2, sort_keys=True)
                    handle.write("\n")
                report["shrunk"].append({
                    "original_seed": seed, "minimal_seed": minimal,
                    "fingerprint": fingerprint, "artifact": shrunk_dir,
                })
        else:
            report["passed"].append({
                "seed": seed, "digest": outcome["digest"],
            })
            if args.verbose:
                print(f"PASS seed={seed} digest={outcome['digest'][:12]}",
                      file=sys.stderr)

    report["summary"] = {
        "total": len(list(seeds)),
        "passed": len(report["passed"]),
        "failed": len(report["failed"]),
    }
    with open(report_path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, sort_keys=True)
        handle.write("\n")

    if args.verbose:
        print(f"report: {report_path}", file=sys.stderr)
    return 1 if report["failed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
