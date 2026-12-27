#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Actionable-error / exit-code / help-vs-parser contract test.

Invoked from meson with the binaries under test as argv (same style as
test_clients.py and test_tools.py):

    python3 test_ux_contract.py \
        SESSD_BIN LAST2 WHO2 LASTLOG2 LASTB2 INSPECT_BIN MIGRATE_BIN

Use the real ``sessd`` binary as SESSD_BIN: with the zero-capability contract,
it runs unprivileged (as long as it is not UID 0) and the config/startup
exit-code matrix is testable without a special test build.

The test emits a machine-checkable JSON report on stdout and exits 1 when any
check fails. The following conditions are checked as findings:

  * Several usage errors are opaque ("unknown option", "unknown option or
    missing value", "invalid command line") and fail the program/token/
    fix-hint contract.
  * Usage errors and corruption used to share exit 2; sessd-inspect now
    reports corruption as exit 3 so scripts can distinguish them.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

TIMEOUT = 5

# Diagnostics that are never acceptable as the *whole* error message: they
# tell the user neither which token was wrong nor how to fix it.
BANNED_ALONE = (
    "invalid argument",
    "unknown option or missing value",
    "invalid command line",
    "unknown option",
)

HEX16 = re.compile(r"\b[0-9a-fA-F]{16}\b")
ABS_PATH = re.compile(r"(?<![A-Za-z0-9_./-])/(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+")
UNKNOWN_FLAG = "--zzzz-unknown-flag-ux-contract"
DUMMY_VALUE = "/tmp/sessd-ux-contract-no-such-file"

# Flags the parsers in src/cli.c, clients/client_args.c, tools/sessd-inspect.c
# and tools/sessd-migrate.c are known to accept. Used for the reverse half of
# the help/parser differential.
CANDIDATE_FLAGS = (
    "--config", "--foreground", "--help", "--version",
    "--socket", "--user", "--limit", "--since", "--until", "--file", "--json",
    "--db", "--stats", "--integrity-check", "--vacuum",
    "--btmp", "--lastlog", "--from-wtmpdb", "--from-lastlog2",
    "--dry-run", "--resolve-uid", "--no-resolve",
)


def run(binary, *args):
    """Run a binary with a hard timeout; never let a hang stall the suite."""
    return subprocess.run(
        [binary, *args], capture_output=True, text=True, timeout=TIMEOUT, check=False
    )


def first_line(text):
    for line in text.splitlines():
        if line.strip():
            return line.strip()
    return ""


def has_hint(stderr):
    """True when stderr contains actionable guidance (not bare usage text)."""
    lower = stderr.lower()
    hints = (
        "use --help",
        "try ",
        "not --config=",
        "requires a value",
        "requires a ",
        "not supported",
        "must be",
        "use --",
        "positional arguments are not accepted",
        "not accepted",
        "--config path",
    )
    return any(hint in lower for hint in hints)


def banned_alone_lines(stderr, program):
    """Return lines that are nothing but a banned opaque diagnostic."""
    found = []
    for line in stderr.splitlines():
        text = line.strip()
        prefix = program + ": "
        if text.startswith(prefix):
            text = text[len(prefix):].strip()
        if text.lower() in BANNED_ALONE:
            found.append(text)
    return found


class Reporter:
    def __init__(self):
        self.checks = []
        self.findings = []

    def check(self, name, ok, detail=""):
        self.checks.append({"name": name, "ok": bool(ok), "detail": str(detail)})

    def finding(self, fid, title, expected, observed, severity="medium"):
        self.findings.append(
            {
                "id": fid,
                "title": title,
                "expected": expected,
                "observed": observed,
                "severity": severity,
                "status": "FAIL",
            }
        )


def t1_help_version(rep, bins):
    """--help / --version: rc 0, stdout starts with Usage:/<name>, stderr empty."""
    for name, info in bins.items():
        for flag in ("--help", "--version"):
            key = f"T1:{name}:{flag}"
            try:
                result = run(info["path"], flag)
            except subprocess.TimeoutExpired:
                rep.check(f"{key}:timeout", False, "timeout")
                continue
            rep.check(f"{key}:rc", result.returncode == 0, result.returncode)
            first = first_line(result.stdout)
            starts_ok = first.startswith("Usage:") or first.startswith(info["help_name"])
            rep.check(
                f"{key}:stdout",
                starts_ok,
                f"first line: {first!r} (want Usage:/{info['help_name']})",
            )
            rep.check(f"{key}:stderr-empty", result.stderr == "", repr(result.stderr[:200]))


BAD_TOKENS = (
    ("cfg-equals", ("--cfg=",)),
    ("short-h", ("-h",)),
    ("end-of-options", ("--",)),
    ("positional", ("foo",)),
    ("empty", ("",)),
    ("config-no-value", ("--config",)),
    ("since-bad", ("--since", "bad")),
    ("limit-negative", ("--limit", "-1")),
    ("limit-overflow", ("--limit", "18446744073709551616")),
    ("db-no-value", ("--db",)),
    ("wtmp-no-value", ("--wtmp",)),
)


def t2_actionable_errors(rep, bins):
    """Bad tokens: rc 2, stderr names program + token + fix hint; no banned-alone."""
    for name, info in bins.items():
        binary = info["path"]
        program = info["program"]
        for label, tokens in BAD_TOKENS:
            key = f"T2:{name}:{label}"
            try:
                result = run(binary, *tokens)
            except subprocess.TimeoutExpired:
                rep.check(f"{key}:timeout", False, "timeout")
                continue
            stderr = result.stderr
            opaque = banned_alone_lines(stderr, program)
            offending = " ".join(tokens)
            if tokens == ("",):
                # An empty argv item cannot be echoed verbatim; require a
                # "positional argument" diagnostic that accounts for it.
                token_ok = "positional" in stderr.lower()
            else:
                token_ok = any(tok in stderr for tok in tokens if tok)
            hint_ok = has_hint(stderr)

            rep.check(f"{key}:rc2", result.returncode == 2, result.returncode)
            rep.check(f"{key}:program", program in stderr, repr(stderr[:200]))
            rep.check(f"{key}:token", token_ok, repr(stderr[:200]))
            rep.check(f"{key}:hint", hint_ok, repr(stderr[:300]))
            rep.check(f"{key}:not-banned-alone", not opaque, f"opaque={opaque}")

            if opaque or not token_ok or not hint_ok or result.returncode != 2:
                rep.finding(
                    "usage-error-not-actionable",
                    "usage error is not actionable (opaque text / no token / no fix hint)",
                    {"rc": 2, "stderr_contains": [program, offending], "fix_hint": True},
                    {
                        "binary": name,
                        "args": list(tokens),
                        "rc": result.returncode,
                        "stderr": stderr,
                        "opaque_lines": opaque,
                    },
                )


def make_db(migrate_bin, directory):
    db = os.path.join(directory, "history.db")
    result = run(
        migrate_bin, "--db", db, "--wtmp", "/dev/null", "--btmp", "/dev/null",
        "--lastlog", "/dev/null",
    )
    return db, result


def make_corrupt_db(source_db, directory):
    corrupt = os.path.join(directory, "corrupt.db")
    shutil.copyfile(source_db, corrupt)
    with open(corrupt, "r+b") as handle:
        handle.seek(4096)
        handle.write(b"\xff" * 64)
    return corrupt


def daemon_probe_wrapper():
    """Return a zero-capability, non-root exec prefix for daemon probes.

    require_unprivileged() checks all three UIDs, NoNewPrivs=1, and empty
    CapInh/CapPrm/CapEff/CapAmb. On rootful runners (e.g. the coverage job)
    --inh-caps=-all alone leaves UID 0, so config parsing is never reached and
    a bad --config path returns rc 1 instead of the usage rc 2. Mirror the
    root branch of tests/helpers/daemon_launcher.sh: create the unprivileged
    sessd account when absent and drop to it with an empty bounding set and
    NoNewPrivs=1. On non-root runners, only clear inheritable caps and set
    NoNewPrivs=1 so the daemon reaches the same startup path.
    """
    setpriv = shutil.which("setpriv")
    if setpriv is None:
        return None
    # BusyBox provides a setpriv stub without --bounding-set; only the
    # util-linux implementation can clear the capability bounding set.
    probe = subprocess.run(
        [setpriv, "--bounding-set=-all", "--no-new-privs", "--", "/bin/true"],
        capture_output=True, text=True, timeout=TIMEOUT, check=False,
    )
    if probe.returncode != 0 and os.geteuid() != 0:
        # Non-root runners can still clear CapInh/NoNewPrivs with BusyBox
        # setpriv or capsh, which is enough for require_unprivileged().
        return [setpriv, "--inh-caps=-all", "--no-new-privs"]
    if probe.returncode != 0:
        return None
    if os.geteuid() == 0:
        import pwd

        try:
            account = pwd.getpwnam("sessd")
        except KeyError:
            useradd = shutil.which("useradd")
            if useradd is not None:
                subprocess.run(
                    [useradd, "--system", "--no-create-home", "--shell", "/usr/sbin/nologin",
                     "sessd"],
                    capture_output=True, text=True, timeout=TIMEOUT, check=False,
                )
            else:
                adduser = shutil.which("adduser")
                if adduser is not None:
                    addgroup = shutil.which("addgroup")
                    if addgroup is not None:
                        subprocess.run(
                            [addgroup, "-S", "sessd"],
                            capture_output=True, text=True, timeout=TIMEOUT, check=False,
                        )
                    subprocess.run(
                        [adduser, "-S", "-D", "-H", "-G", "sessd", "sessd"],
                        capture_output=True, text=True, timeout=TIMEOUT, check=False,
                    )
            try:
                account = pwd.getpwnam("sessd")
            except KeyError:
                return None
        return [
            setpriv,
            f"--reuid={account.pw_uid}",
            f"--regid={account.pw_gid}",
            "--clear-groups",
            "--bounding-set=-all",
            "--no-new-privs",
        ]
    status = open("/proc/self/status", encoding="utf-8").read()
    if "NoNewPrivs:\t1" in status:
        return None
    return [setpriv, "--inh-caps=-all", "--no-new-privs"]


def t3_exit_matrix(rep, bins, tmp):
    """Usage=2 / runtime=1 / ok=0 across daemon, clients, inspect, migrate."""
    daemon = bins["sessd"]["path"]
    inspect = bins["sessd-inspect"]["path"]
    migrate = bins["sessd-migrate"]["path"]

    # daemon: usage=2 (bad CLI / bad config), failure=1 (startup/runtime).
    # CLI parse precedes the privilege gate, so --bogus is always rc 2. The
    # config-file and startup probes require the zero-capability, non-root
    # contract to be satisfied (see daemon_probe_wrapper): on rootful runners
    # clearing CapInh alone still leaves UID 0 and require_unprivileged()
    # rejects the daemon with rc 1 before config parsing.
    try:
        r = run(daemon, "--bogus")
        rep.check("T3:daemon:usage2", r.returncode == 2, r.returncode)
        wrapped = daemon_probe_wrapper()
        def run_wrapped(*args):
            if wrapped:
                cmd = [*wrapped, daemon, *args]
                return subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT, check=False)
            return run(daemon, *args)

        r = run_wrapped("--config", os.path.join(tmp, "no-such-config.conf"))
        rep.check("T3:daemon:config-usage2", r.returncode == 2, r.returncode)
        r = run_wrapped("--foreground")
        rep.check("T3:daemon:failure1", r.returncode == 1,
                  f"{r.returncode}: {r.stderr[:120]}")
    except subprocess.TimeoutExpired:
        rep.check("T3:daemon:matrix", False, "timeout")

    # clients: usage=2, runtime=1 (ok=0 is covered by T1 help/version).
    for name in ("last2", "who2", "lastlog2", "lastb2"):
        client = bins[name]["path"]
        try:
            r = run(client, "--bogus")
            rep.check(f"T3:{name}:usage2", r.returncode == 2, r.returncode)
            r = run(client, "--socket", os.path.join(tmp, "missing.sock"))
            rep.check(f"T3:{name}:runtime1", r.returncode == 1, r.returncode)
        except subprocess.TimeoutExpired:
            rep.check(f"T3:{name}:matrix", False, "timeout")

    # inspect: ok=0, error=1, corruption=3, usage=2.
    db, made = make_db(migrate, tmp)
    rep.check("T3:fixture:db-created", made.returncode == 0, made.stderr[:200])
    inspect_usage_rc = None
    inspect_corruption_rc = None
    if made.returncode == 0:
        try:
            r = run(inspect, "--db", db)
            rep.check("T3:inspect:ok0", r.returncode == 0,
                      f"{r.returncode}: {r.stderr[:120]}")
        except subprocess.TimeoutExpired:
            rep.check("T3:inspect:ok0", False, "timeout")
        r = run(inspect, "--db", os.path.join(tmp, "missing.db"))
        rep.check("T3:inspect:error1", r.returncode == 1, r.returncode)

        corrupt = make_corrupt_db(db, tmp)
        r = run(inspect, "--db", corrupt)
        inspect_corruption_rc = r.returncode
        rep.check("T3:inspect:corruption3", inspect_corruption_rc == 3,
                  inspect_corruption_rc)

        r = run(inspect, "--bogus")
        inspect_usage_rc = r.returncode
        rep.check("T3:inspect:usage2", inspect_usage_rc == 2, inspect_usage_rc)
        rep.check("T3:inspect:usage-distinct-from-corruption",
                  inspect_usage_rc != inspect_corruption_rc,
                  f"usage={inspect_usage_rc}, corruption={inspect_corruption_rc}")

    # migrate: ok=0, error=1, usage=2.
    r = run(migrate, "--bogus")
    migrate_usage_rc = r.returncode
    rep.check("T3:migrate:usage2", migrate_usage_rc == 2, migrate_usage_rc)
    r = run(migrate, "--db", os.path.join(tmp, "no-dir", "h.db"),
            "--wtmp", "/dev/null", "--btmp", "/dev/null", "--lastlog", "/dev/null")
    rep.check("T3:migrate:error1", r.returncode == 1, r.returncode)
    r = run(migrate, "--db", os.path.join(tmp, "empty.db"), "--dry-run",
            "--wtmp", "/dev/null", "--btmp", "/dev/null", "--lastlog", "/dev/null")
    rep.check("T3:migrate:ok0", r.returncode == 0,
              f"{r.returncode}: {r.stderr[:200]}")


def extract_flags(help_text):
    """Extract real option names from a --help text.

    Only leading tokens of lines are options; flag descriptions contain paths
    like "--config=PATH" that are syntax examples, not option names. Also,
    a longer alias that merely extends a shorter one (e.g. "--from-lastlog"
    inside "--from-lastlog2") is dropped when it is only a prefix.
    """
    found = set()
    for line in help_text.splitlines():
        stripped = line.strip()
        # Long option may lead the line ("--db PATH") or follow a short alias
        # ("-f, --file FILE"); it may also start the next line of a wrapped
        # description ("--from-lastlog2 PATH import ...").
        for match in re.finditer(r"(?:^|,)\s*(--[A-Za-z0-9][A-Za-z0-9-]*)", stripped):
            found.add(match.group(1))
            break
    return {flag for flag in found
            if not any(other != flag and other.startswith(flag) for other in found)}


def response_key(result):
    """Normalized parser response used for help/parser differential."""
    return (result.returncode, first_line(result.stderr))


def unknown_response(binary):
    """Response that definitely means 'unknown option' for this binary."""
    for candidate in (UNKNOWN_FLAG, "--bogus-ux-contract"):
        try:
            result = run(binary, candidate)
        except subprocess.TimeoutExpired:
            continue
        if "unknown option" in result.stderr.lower():
            return response_key(result)
    return None


def flag_recognized(binary, flag, unknown):
    """A flag is recognized if its response differs from an unknown-option one.

    Both bare and value-carrying forms are tried: a value-taking flag rejects a
    bare invocation (rc 2) but is clearly recognized, whereas an unknown flag
    always answers with its own "unknown option" line.
    """
    for args in ((flag,), (flag, DUMMY_VALUE)):
        try:
            result = run(binary, *args)
        except subprocess.TimeoutExpired:
            continue
        if "unknown option" in result.stderr.lower():
            continue
        if unknown is None or response_key(result) != unknown:
            return True
    return False


def t4_help_parser_differential(rep, bins):
    """Every help flag is accepted; every accepted flag appears in help."""
    for name, info in bins.items():
        binary = info["path"]
        try:
            help_result = run(binary, "--help")
        except subprocess.TimeoutExpired:
            rep.check(f"T4:{name}:help", False, "timeout")
            continue
        documented = extract_flags(help_result.stdout)
        rep.check(f"T4:{name}:help-flags-nonempty", bool(documented), sorted(documented))
        unknown = unknown_response(binary)

        for flag in sorted(documented):
            rep.check(f"T4:{name}:help-flag:{flag}:accepted",
                      flag_recognized(binary, flag, unknown),
                      f"documented flag {flag} was reported unknown")

        for flag in sorted(CANDIDATE_FLAGS):
            if flag_recognized(binary, flag, unknown):
                rep.check(f"T4:{name}:reverse:{flag}:documented", flag in documented,
                          f"accepted flag {flag} absent from --help")


def t5_internal_leakage(rep, bins, tmp):
    """Error stderr must not expose internal implementation details."""
    leak_tokens = (
        ("proc", lambda s: "/proc/" in s),
        ("hex16-mask", lambda s: bool(HEX16.search(s))),
        ("source-location", lambda s: bool(re.search(r"\w+\.c:\d+", s))),
        ("sessd_config_load", lambda s: "sessd_config_load" in s),
        ("EINVAL", lambda s: bool(re.search(r"\bEINVAL\b", s))),
    )
    allowlist = ("/dev/null", tmp)

    def has_unexpected_abs_path(stderr):
        # Only inspect the diagnostic line(s), not the Usage:/help block that
        # is printed after an error: the help legitimately documents default
        # absolute paths such as /var/lib/sessd/history.db.
        diagnostic = stderr.split("Usage:", 1)[0]
        for match in ABS_PATH.finditer(diagnostic):
            path = match.group(0)
            if any(path.startswith(prefix) for prefix in allowlist):
                continue
            return True
        return False

    cases = []
    for name, info in bins.items():
        binary = info["path"]
        cases.append((f"{name}:unknown", binary, ("--bogus",)))
        if name == "sessd":
            cases.append((f"{name}:short", binary, ("-h",)))
        if name == "sessd-inspect":
            cases.append((f"{name}:missing-db", binary,
                          ("--db", os.path.join(tmp, "missing.db"))))
        if name == "sessd-migrate":
            cases.append((f"{name}:bad-db", binary,
                          ("--db", os.path.join(tmp, "no-dir", "h.db"),
                           "--wtmp", "/dev/null", "--btmp", "/dev/null",
                           "--lastlog", "/dev/null")))

    for label, binary, args in cases:
        try:
            r = run(binary, *args)
        except subprocess.TimeoutExpired:
            rep.check(f"T5:{label}:timeout", False, "timeout")
            continue
        stderr = r.stderr
        for token, predicate in leak_tokens:
            rep.check(f"T5:{label}:no-{token}", not predicate(stderr),
                      repr(stderr[:200]))
        rep.check(f"T5:{label}:no-unexpected-abs-path",
                  not has_unexpected_abs_path(stderr), repr(stderr[:200]))


def main():
    if len(sys.argv) != 8:
        print(
            "usage: test_ux_contract.py SESSD_BIN LAST2 WHO2 LASTLOG2 LASTB2 "
            "INSPECT_BIN MIGRATE_BIN",
            file=sys.stderr,
        )
        return 2

    daemon, last2, who2, lastlog2, lastb2, inspect, migrate = sys.argv[1:8]
    bins = {
        "sessd": {"path": daemon, "program": "sessd", "help_name": "sessd"},
        "last2": {"path": last2, "program": "last2", "help_name": "last2"},
        "who2": {"path": who2, "program": "who2", "help_name": "who2"},
        "lastlog2": {"path": lastlog2, "program": "lastlog2", "help_name": "lastlog2"},
        "lastb2": {"path": lastb2, "program": "lastb2", "help_name": "lastb2"},
        "sessd-inspect": {"path": inspect, "program": "sessd-inspect",
                          "help_name": "sessd-inspect"},
        "sessd-migrate": {"path": migrate, "program": "sessd-migrate",
                          "help_name": "sessd-migrate"},
    }

    rep = Reporter()
    tmp = tempfile.mkdtemp(prefix="sessd-ux-contract-")
    try:
        t1_help_version(rep, bins)
        t2_actionable_errors(rep, bins)
        t3_exit_matrix(rep, bins, tmp)
        t4_help_parser_differential(rep, bins)
        t5_internal_leakage(rep, bins, tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    failed = [c for c in rep.checks if not c["ok"]]
    report = {
        "suite": "ux-contract",
        "binaries": {n: i["path"] for n, i in bins.items()},
        "checks_total": len(rep.checks),
        "checks_failed": len(failed),
        "failures": failed,
        "findings": rep.findings,
        "passed": not failed and not rep.findings,
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
