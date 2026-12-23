#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Self-healing helpers for sessd CI artifacts.

Subcommands:

    redact FILE                 strip secrets from a Meson/CI log
    triage testlog.json LOG     classify a failing run -> JSON verdict
    annotate triage.json        emit GitHub workflow annotations (max 10)
    bisect GOOD BAD TEST        git bisect run in a throwaway worktree
    flaky TEST                  3x repeat, quarantine manifest with 7d TTL

Only the standard library is used. External programs are invoked through
subprocess with argument lists; user-supplied commands reach a shell only via
an explicit ``sh -c`` argument in ``bisect``, never by string interpolation.
"""

from __future__ import annotations

import argparse
import datetime as dt
import errno
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile


REDACTED = "[REDACTED]"
SUMMARY_LIMIT = 120
MAX_ANNOTATIONS = 10
BISECT_TIMEOUT = 3600
QUARANTINE_TTL_DAYS = 7
QUARANTINE_DIR = "/tmp/sessd-scratch"
QUARANTINE_NAME = "sessd-quarantine.json"
MAX_EVIDENCE = 12

INHERITED_RE = re.compile(r"^Inherited environment:")
PAM_RUSER_RE = re.compile(r"\bPAM_RUSER\s*=\s*([^\s,;]+)")
KV_RE = re.compile(
    r"(?P<key>\b(?:password|passwd|pwd|token|secret|api[_-]?key|credential"
    r"|authorization|cookie)\b)(?P<sep>\s*[:=]\s*)(?P<quote>['\"]?)[^'\"\s,;}\]]*(?P=quote)"
)
HEADER_RE = re.compile(r"(?im)^(authorization|cookie)\s*:\s*.*$")
HEX_RE = re.compile(r"\b[0-9a-fA-F]{32,}\b")
BASE64_RE = re.compile(r"\b[A-Za-z0-9+/]{20,}={1,2}(?![A-Za-z0-9+/])|\b[A-Za-z0-9+/]{20,}\b")

SECRET_KEY_PARTS = {
    "TOKEN",
    "TOKENS",
    "SECRET",
    "SECRETS",
    "KEY",
    "KEYS",
    "APIKEY",
    "ACCESSKEY",
    "PRIVATEKEY",
    "PASS",
    "PASSWD",
    "PASSWORD",
    "CREDENTIAL",
    "CREDENTIALS",
    "AUTH",
    "AUTHORIZATION",
    "COOKIE",
    "SESSION",
}

SECURITY_PATTERNS = [
    (re.compile(r"^Inherited environment:"), "inherited environment leaked into artifact"),
    (re.compile(r"\bPAM_RUSER\s*=\s*\S"), "unsanitized PAM_RUSER in log"),
    (re.compile(r"(?i)\b(?:password|token|secret|api[_-]?key|credential|authorization|cookie)\b\s*[:=]\s*\S"), "credential value in log"),
]
BUILD_PATTERNS = [
    (re.compile(r"(?i)\bfatal error:"), "compiler fatal error"),
    (re.compile(r"(?i)\berror:"), "compiler error"),
    (re.compile(r"(?i)\bundefined reference\b"), "linker undefined reference"),
    (re.compile(r"(?i)\bcollect2:|\bld: "), "linker failure"),
    (re.compile(r"(?i)\bninja: (?:build stopped|error:)"), "ninja build stopped"),
    (re.compile(r"meson\.build:\d+:\d+: ERROR"), "meson configuration error"),
    (re.compile(r"(?i)\bcompilation failed\b"), "compilation failed"),
]
ENV_PATTERNS = [
    (re.compile(r"(?i)\bSKIP(?:PED)?\b"), "test skipped by environment"),
    (re.compile(r"exit status 77"), "meson SKIP exit status 77"),
    (re.compile(r"(?i)\bcommand not found\b"), "missing command"),
    (re.compile(r"(?i)\b(?:no such file or directory|not found|could not find|could NOT find)\b"), "missing file or dependency"),
    (re.compile(r"(?i)\bpermission denied\b"), "permission denied"),
    (re.compile(r"(?i)\bno space left on device\b"), "disk full"),
    (re.compile(r"\bMESON_TEST_ITERATION\b"), "meson test iteration marker"),
]
FLAKY_PATTERNS = [
    (re.compile(r"(?i)\b(?:flaky|intermittent|unstable|nondeterministic|sporadic)\b"), "nondeterministic behaviour reported"),
    (re.compile(r"(?i)\b(?:retry|re-?run|attempt [1-9])\b"), "test retried"),
]
REAL_PATTERNS = [
    (re.compile(r"(?i)\b(?:FAIL(?:ED)?|assert(?:ion)?|SEGV|segmentation fault|core dumped|abort(?:ed)?|TIMEOUT)\b"), "test failure or crash"),
    (re.compile(r"(?i)\b(?:AddressSanitizer|LeakSanitizer|UndefinedBehaviorSanitizer|ThreadSanitizer|runtime error)\b"), "sanitizer report"),
]


def eprint(message):
    print(message, file=sys.stderr)


def read_text(path):
    with open(path, encoding="utf-8", errors="replace") as stream:
        return stream.read()


def open_nofollow(path, flags):
    """Open a regular file without following symlinks in the final component."""
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    return os.open(path, flags | nofollow | os.O_CLOEXEC, 0o600)


def write_text(path, text, *, nofollow=False, exclusive=False):
    flags = os.O_WRONLY | os.O_CREAT | (os.O_EXCL if exclusive else os.O_TRUNC)
    if nofollow:
        fd = open_nofollow(path, flags)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            st = os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise OSError(errno.ELOOP, "refusing non-regular file", path)
            stream.write(text)
        return
    with open(path, "w", encoding="utf-8") as stream:
        stream.write(text)


def write_text_atomic(path, text):
    """Write via a fresh O_EXCL|O_NOFOLLOW temp file and atomic rename."""
    directory = os.path.dirname(os.path.abspath(path))
    name = os.path.basename(path)
    tmp = os.path.join(
        directory, ".{}.{}.tmp".format(name, os.getpid())
    )
    try:
        write_text(tmp, text, nofollow=True, exclusive=True)
        os.replace(tmp, path)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def is_secret_env_key(key):
    parts = re.split(r"[^A-Za-z0-9]+", key.upper())
    return any(part in SECRET_KEY_PARTS for part in parts if part)


def env_secret_values():
    values = set()
    for key, value in os.environ.items():
        if is_secret_env_key(key) and value and len(value) >= 6:
            values.add(value)
    return sorted(values, key=len, reverse=True)


def redact_structured(text):
    count = 0

    def pam_sub(match):
        nonlocal count
        count += 1
        return "PAM_RUSER=" + REDACTED

    def kv_sub(match):
        nonlocal count
        count += 1
        return match.group("key") + match.group("sep") + REDACTED

    def header_sub(match):
        nonlocal count
        count += 1
        return match.group(1) + ": " + REDACTED

    text = PAM_RUSER_RE.sub(pam_sub, text)
    text = KV_RE.sub(kv_sub, text)
    text = HEADER_RE.sub(header_sub, text)
    return text, count


def redact_blobs(text):
    count = 0

    def hex_sub(match):
        nonlocal count
        count += 1
        return REDACTED

    def b64_sub(match):
        nonlocal count
        token = match.group(0)
        # A run of path segments is not a blob: '/' is also in the base64
        # alphabet, and 'home/user/project/tests' would otherwise be eaten.
        # Real base64 payloads carry '+' or '=' padding, or are a single
        # unbroken token; path-like runs have more than one '/'.
        if token.count("/") > 1 or ("/" in token and "+" not in token and "=" not in token):
            return token
        if not re.search(r"[0-9=+/]", token):
            return token
        count += 1
        return REDACTED

    text = HEX_RE.sub(hex_sub, text)
    text = BASE64_RE.sub(b64_sub, text)
    return text, count


def redact_env_values(text):
    count = 0
    for value in env_secret_values():
        if value in text:
            count += text.count(value)
            text = text.replace(value, REDACTED)
    return text, count


def cmd_redact(args):
    source = read_text(args.file)
    lines = source.splitlines(keepends=True)
    kept = []
    dropped = 0
    for line in lines:
        if INHERITED_RE.match(line):
            dropped += 1
            continue
        kept.append(line)
    text = "".join(kept)
    text, structured = redact_structured(text)
    text, blobs = redact_blobs(text)
    text, env_values = redact_env_values(text)

    if args.in_place:
        write_text(args.file, text, nofollow=True)
    elif args.output:
        write_text(args.output, text, nofollow=True)
    else:
        sys.stdout.write(text)
    eprint(
        "redact: dropped {} line(s), redacted {} value(s) "
        "({} structured, {} blobs, {} env)".format(
            dropped, structured + blobs + env_values, structured, blobs, env_values
        )
    )
    return 0


def load_test_entries(path):
    text = read_text(path)
    entries = []

    def absorb(obj):
        if isinstance(obj, list):
            entries.extend(item for item in obj if isinstance(item, dict))
        elif isinstance(obj, dict):
            entries.append(obj)

    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            absorb(json.loads(line))
        except json.JSONDecodeError:
            pass
    if not entries:
        try:
            absorb(json.loads(text))
        except json.JSONDecodeError:
            pass
    return entries, text


def test_failed(entry):
    result = str(entry.get("result", "")).upper()
    if result in ("OK", "SKIP", "SKIPPED"):
        return False
    if entry.get("is_fail") is True:
        return True
    if result in ("FAIL", "FAILED", "TIMEOUT", "ERROR", "EXCEPTION"):
        return True
    code = entry.get("returncode")
    return isinstance(code, int) and code != 0


def quarantine_path(args):
    return args.manifest or os.path.join(QUARANTINE_DIR, QUARANTINE_NAME)


def iso_now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def parse_iso(value):
    if not isinstance(value, str):
        return None
    try:
        return dt.datetime.fromisoformat(value)
    except ValueError:
        return None


def load_quarantine(path):
    try:
        document = json.loads(read_text(path))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(document, dict):
        return {}
    entries = document.get("entries", {})
    if not isinstance(entries, dict):
        return {}
    now = dt.datetime.now(dt.timezone.utc)
    active = {}
    for name, entry in entries.items():
        if not isinstance(entry, dict) or not entry.get("quarantined"):
            continue
        until = parse_iso(entry.get("quarantined_until"))
        if until is not None and until > now:
            active[name] = entry
    return active


def scan_patterns(path, text, patterns, limit=6):
    evidence = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for regex, message in patterns:
            if regex.search(line):
                evidence.append(
                    {
                        "file": path,
                        "line": lineno,
                        "message": message,
                    }
                )
                break
        if len(evidence) >= limit:
            break
    return evidence


def find_blob_evidence(path, text):
    for lineno, line in enumerate(text.splitlines(), 1):
        if HEX_RE.search(line) or BASE64_RE.search(line):
            return [{"file": path, "line": lineno, "message": "encoded blob in artifact"}]
    return []


def find_quarantine_evidence(path, names, quarantine):
    evidence = []
    for name in names:
        for key, entry in quarantine.items():
            if name == key or name in key or key in name:
                evidence.append(
                    {
                        "file": path,
                        "line": 1,
                        "message": "quarantined as {} until {}".format(
                            entry.get("category", "flaky"),
                            entry.get("quarantined_until", "unknown"),
                        ),
                    }
                )
                break
    return evidence


def cmd_triage(args):
    entries, json_text = load_test_entries(args.testlog)
    suite_text = read_text(args.suite)
    combined = json_text + "\n" + suite_text

    failed = []
    skipped = []
    for entry in entries:
        name = str(entry.get("name", "<unnamed>"))
        if test_failed(entry):
            failed.append(name)
        else:
            result = str(entry.get("result", "")).upper()
            if result in ("SKIP", "SKIPPED"):
                skipped.append(name)

    evidence_by_category = {}
    evidence_by_category["security"] = scan_patterns(
        args.suite, suite_text, SECURITY_PATTERNS
    ) + scan_patterns(args.testlog, json_text, SECURITY_PATTERNS)
    evidence_by_category["security"].extend(find_blob_evidence(args.testlog, json_text))
    evidence_by_category["build"] = scan_patterns(args.suite, suite_text, BUILD_PATTERNS)
    evidence_by_category["env"] = scan_patterns(args.suite, suite_text, ENV_PATTERNS)
    for name in skipped:
        evidence_by_category["env"].append(
            {
                "file": args.testlog,
                "line": 1,
                "message": "test {} skipped by its environment".format(name),
            }
        )
    evidence_by_category["flaky"] = scan_patterns(
        args.suite, suite_text, FLAKY_PATTERNS
    ) + find_quarantine_evidence(
        quarantine_path(args), failed + skipped, load_quarantine(quarantine_path(args))
    )

    real_evidence = scan_patterns(args.suite, suite_text, REAL_PATTERNS)
    results = [str(entry.get("result", "")).upper() for entry in entries]
    if "OK" in results and any(
        result in ("FAIL", "FAILED", "TIMEOUT", "ERROR") for result in results
    ):
        real_evidence.append(
            {
                "file": args.testlog,
                "line": 1,
                "message": "same suite produced both OK and FAIL results",
            }
        )
    for name in failed:
        real_evidence.append(
            {
                "file": args.testlog,
                "line": 1,
                "message": "test {} failed".format(name),
            }
        )
    evidence_by_category["real"] = real_evidence

    # The list order is the priority order: a leaked artifact must be redacted
    # before a build/env/flaky/real diagnosis is published.
    category = "real"
    for candidate in ("security", "build", "env", "flaky", "real"):
        if evidence_by_category.get(candidate):
            category = candidate
            break

    evidence = evidence_by_category.get(category, [])[:MAX_EVIDENCE]
    lead = evidence[0]["message"] if evidence else "no matching evidence"
    summary = "{}: {} failed test(s): {}; {}".format(
        category,
        len(failed),
        ", ".join(failed[:3]) if failed else "none",
        lead,
    )
    if len(summary) > SUMMARY_LIMIT:
        summary = summary[: SUMMARY_LIMIT - 3] + "..."

    verdict = {
        "category": category,
        "failed_tests": failed,
        "evidence": evidence,
        "summary": summary,
    }
    print(json.dumps(verdict, indent=2, ensure_ascii=False))
    return 0


def escape_property(value):
    return (
        value.replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def escape_message(value):
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def cmd_annotate(args):
    try:
        verdict = json.loads(read_text(args.triage))
    except (OSError, json.JSONDecodeError) as exc:
        eprint("annotate: cannot read {}: {}".format(args.triage, exc))
        return 2
    if not isinstance(verdict, dict):
        eprint("annotate: triage verdict is not a JSON object")
        return 2

    category = str(verdict.get("category", "unknown"))
    summary = str(verdict.get("summary", ""))
    # The summary already starts with "category: ..."; use it verbatim so the
    # annotation title stays informative without repeating the category.
    title = escape_property(summary[:60] or category)

    raw_evidence = verdict.get("evidence", [])
    if not isinstance(raw_evidence, list):
        raw_evidence = []
    failed = verdict.get("failed_tests", [])
    if not isinstance(failed, list):
        failed = []

    annotations = []
    seen = set()
    for item in raw_evidence:
        if not isinstance(item, dict):
            continue
        path = str(item.get("file", "") or "")
        line = item.get("line", 0)
        message = str(item.get("message", "") or summary or category)
        key = (path, line, message)
        if key in seen:
            continue
        seen.add(key)
        annotations.append((path, line, message))
        if len(annotations) >= MAX_ANNOTATIONS:
            break

    if not annotations:
        for name in failed:
            key = ("", 0, "failed test: {}".format(name))
            if key not in seen:
                seen.add(key)
                annotations.append(key)
            if len(annotations) >= MAX_ANNOTATIONS:
                break
    if not annotations:
        annotations.append(("", 0, summary or category))

    for path, line, message in annotations:
        properties = []
        if path:
            properties.append("file=" + escape_property(path))
        if isinstance(line, int) and line > 0:
            properties.append("line={}".format(line))
        properties.append("title=" + title)
        print("::error {}::{}".format(",".join(properties), escape_message(message)))
    return 0


def run_process(command, cwd=None, timeout=None, env=None):
    process = subprocess.Popen(
        command,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        start_new_session=True,
    )
    timed_out = False
    try:
        output, _ = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            output, _ = process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            output, _ = process.communicate()
    return process.returncode if process.returncode is not None else 124, output or "", timed_out


def git_capture(args, cwd):
    command = ["git"] + args
    if cwd is not None:
        command[1:1] = ["-C", cwd]
    result = subprocess.run(command, capture_output=True, text=True, errors="replace")
    return result.returncode, (result.stdout + result.stderr).strip()


def cmd_bisect(args):
    os.makedirs(QUARANTINE_DIR, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    log_path = os.path.join(QUARANTINE_DIR, "sessd-bisect-{}.log".format(stamp))
    chunks = ["bisect GOOD={} BAD={} TEST={}\n".format(args.good, args.bad, args.test)]

    code, good_sha = git_capture(["rev-parse", "--verify", args.good + "^{commit}"], None)
    if code != 0:
        eprint("bisect: not a commit: {}".format(args.good))
        return 2
    code, bad_sha = git_capture(["rev-parse", "--verify", args.bad + "^{commit}"], None)
    if code != 0:
        eprint("bisect: not a commit: {}".format(args.bad))
        return 2

    root = tempfile.mkdtemp(prefix="sessd-bisect-", dir=QUARANTINE_DIR)
    worktree = os.path.join(root, "wt")
    status = "error"
    culprit = ""
    subject = ""
    try:
        code, output = git_capture(["worktree", "add", "--detach", worktree, bad_sha], None)
        chunks.append("$ git worktree add --detach {} {}\n{}\n".format(worktree, bad_sha, output))
        if code != 0:
            raise RuntimeError("git worktree add failed: {}".format(output))

        for step in (
            ["bisect", "start"],
            ["bisect", "bad", bad_sha],
            ["bisect", "good", good_sha],
        ):
            code, output = git_capture(step, worktree)
            chunks.append("$ git {} {}\n{}\n".format(" ".join(step[:2]), " ".join(step[2:]), output))
            if code != 0:
                raise RuntimeError("git {} failed: {}".format(" ".join(step), output))

        run_command = ["git", "-C", worktree, "bisect", "run", "sh", "-c", args.test]
        chunks.append("$ git bisect run sh -c {}\n".format(json.dumps(args.test)))
        code, output, timed_out = run_process(run_command, timeout=BISECT_TIMEOUT)
        chunks.append(output)
        if timed_out:
            status = "timeout"
            eprint("bisect: timed out after {}s".format(BISECT_TIMEOUT))
        elif code == 0:
            status = "found"
            code2, culprit = git_capture(["rev-parse", "HEAD"], worktree)
            if code2 != 0:
                culprit = ""
            code3, subject = git_capture(
                ["show", "-s", "--format=%s", "HEAD"], worktree
            )
            if code3 != 0:
                subject = ""
        else:
            status = "error"
            eprint("bisect: git bisect run exited {} (see {})".format(code, log_path))

        code2, blog = git_capture(["bisect", "log"], worktree)
        chunks.append("\n$ git bisect log\n" + blog + "\n")
        tail = "\n".join(output.splitlines()[-40:])
        if tail:
            eprint("bisect: tail of run output:\n" + tail)
    except (RuntimeError, OSError) as exc:
        status = "error"
        chunks.append("\nERROR: {}\n".format(exc))
        eprint("bisect: {}".format(exc))
    finally:
        for cleanup in (
            ["bisect", "reset"],
            ["worktree", "remove", "--force", worktree],
            ["worktree", "prune"],
        ):
            code, output = git_capture(cleanup, None if cleanup[0] == "worktree" else worktree)
            chunks.append("$ git {} (cleanup, rc={})\n{}\n".format(" ".join(cleanup), code, output))
        shutil.rmtree(root, ignore_errors=True)
        write_text_atomic(log_path, "\n".join(chunks))

    eprint("bisect: log written to {}".format(log_path))
    print(
        json.dumps(
            {
                "status": status,
                "culprit": culprit,
                "subject": subject,
                "log": log_path,
            },
            indent=2,
        )
    )
    return 0 if status == "found" else 1


def count_results(output):
    ok = len(re.findall(r"(?im)^\s*result:\s*OK\b", output))
    bad = len(
        re.findall(
            r"(?im)^\s*result:\s*(?:FAIL|FAILED|TIMEOUT|ERROR|EXCEPTION)\b", output
        )
    )
    skipped = len(re.findall(r"(?im)^\s*result:\s*SKIP(?:PED)?\b", output))
    if ok + bad + skipped == 0:
        match_ok = re.search(r"(?im)^\s*Ok:\s*(\d+)", output)
        match_bad = re.search(r"(?im)^\s*Fail:\s*(\d+)", output)
        match_skip = re.search(r"(?im)^\s*Skipped:\s*(\d+)", output)
        ok = int(match_ok.group(1)) if match_ok else 0
        bad = int(match_bad.group(1)) if match_bad else 0
        skipped = int(match_skip.group(1)) if match_skip else 0
    return ok, bad, skipped


def classify_rerun(ok, total):
    if ok >= 3 and ok == total:
        return "flaky"
    if ok == 0:
        return "real"
    return "unstable(real)"


def cmd_flaky(args):
    command = ["meson", "test"]
    build_dir = args.build_dir
    if build_dir is None and os.path.isdir("build"):
        build_dir = "build"
    if build_dir:
        command.extend(["-C", build_dir])
    command.extend(["--no-failfast", "--repeat", "3", args.test])

    code, output, timed_out = run_process(command, timeout=args.timeout)
    ok, bad, skipped = count_results(output)
    total = ok + bad + skipped
    if timed_out:
        eprint("flaky: timed out after {}s".format(args.timeout))
    if total == 0:
        # Meson did not report per-iteration results; fall back to its rc.
        if code == 0 and not timed_out:
            ok, bad, skipped, total = 3, 0, 0, 3
        else:
            ok, bad, skipped, total = 0, 3, 0, 3

    category = classify_rerun(ok, total)
    now = dt.datetime.now(dt.timezone.utc)
    until = now + dt.timedelta(days=QUARANTINE_TTL_DAYS)
    manifest = quarantine_path(args)
    os.makedirs(os.path.dirname(manifest) or ".", exist_ok=True)
    document = {}
    try:
        loaded = json.loads(read_text(manifest))
        if isinstance(loaded, dict):
            document = loaded
    except (OSError, json.JSONDecodeError):
        pass
    entries = document.get("entries", {})
    if not isinstance(entries, dict):
        entries = {}
    for name, entry in list(entries.items()):
        expiry = parse_iso(entry.get("quarantined_until")) if isinstance(entry, dict) else None
        if expiry is None or expiry <= now:
            del entries[name]
    quarantined = category == "flaky"
    entries[args.test] = {
        "category": category,
        "pass": ok,
        "fail": bad,
        "skipped": skipped,
        "total": total,
        "quarantined": quarantined,
        "quarantined_until": until.isoformat(timespec="seconds") if quarantined else None,
        "updated": now.isoformat(timespec="seconds"),
        "tail": [line for line in output.splitlines() if line.strip()][-8:],
    }
    document["version"] = 1
    document["entries"] = entries
    write_text_atomic(
        manifest, json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    )

    tail = "\n".join(output.splitlines()[-20:])
    if tail:
        eprint("flaky: tail of meson output:\n" + tail)
    eprint("flaky: manifest written to {}".format(manifest))
    print(
        json.dumps(
            {
                "test": args.test,
                "category": category,
                "pass": ok,
                "total": total,
                "quarantined": quarantined,
                "quarantined_until": entries[args.test]["quarantined_until"],
                "manifest": manifest,
            },
            indent=2,
        )
    )
    return 0 if category != "real" else 1


def build_parser():
    parser = argparse.ArgumentParser(
        prog="self_healing.py",
        description="Redact, triage and diagnose sessd CI failures (stdlib only).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    redact = sub.add_parser("redact", help="strip secrets and encoded blobs from a log")
    redact.add_argument("file", help="log file to read")
    redact.add_argument("-o", "--output", help="write redacted text here instead of stdout")
    redact.add_argument("--in-place", action="store_true", help="overwrite the input file")
    redact.set_defaults(func=cmd_redact)

    triage = sub.add_parser("triage", help="classify a failing test run")
    triage.add_argument("testlog", help="Meson testlog.json")
    triage.add_argument("suite", help="suite log (testlog.txt or captured output)")
    triage.add_argument("--manifest", help="quarantine manifest (default: /tmp/sessd-scratch)")
    triage.set_defaults(func=cmd_triage)

    annotate = sub.add_parser("annotate", help="emit GitHub workflow annotations")
    annotate.add_argument("triage", help="verdict JSON produced by triage")
    annotate.set_defaults(func=cmd_annotate)

    bisect = sub.add_parser("bisect", help="bisect a regression in a throwaway worktree")
    bisect.add_argument("good", help="known-good commit-ish")
    bisect.add_argument("bad", help="known-bad commit-ish")
    bisect.add_argument("test", help="shell command; exit 0=good, 1-127=bad, 125=skip")
    bisect.set_defaults(func=cmd_bisect)

    flaky = sub.add_parser("flaky", help="repeat a test 3x and maintain quarantine")
    flaky.add_argument("test", help="Meson test name")
    flaky.add_argument("--build-dir", help="Meson build directory (default: ./build)")
    flaky.add_argument("--manifest", help="quarantine manifest (default: /tmp/sessd-scratch)")
    flaky.add_argument("--timeout", type=int, default=BISECT_TIMEOUT, help="seconds (default: 3600)")
    flaky.set_defaults(func=cmd_flaky)

    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    if getattr(args, "command", None) == "redact" and args.in_place and args.output:
        eprint("redact: --in-place and --output are mutually exclusive")
        return 2
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
