#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Self-test the C harness through a probe binary."""

import json
import subprocess
import sys

PROBE = sys.argv[1]

TIMEOUT = 5


def invoke(mode):
    """Run one probe mode and return its exit status and decoded streams."""
    result = subprocess.run(
        [PROBE, mode],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        check=False,
    )
    return {
        "returncode": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
    }


def run_mode(mode):
    """Return a list of failure messages for one probe mode."""
    failures = []
    try:
        observed = invoke(mode)
    except (OSError, subprocess.TimeoutExpired) as error:
        return [f"{mode}: could not run probe: {error}"]

    rc = observed["returncode"]
    out = observed["stdout"]
    err = observed["stderr"]

    if mode == "fail-once":
        # A single failing case: exactly one TAP diagnostic, exactly one plan
        # line, and no case accepted despite its second (unreachable) assert.
        if rc != 1:
            failures.append(f"fail-once: exit {rc} != 1")
        if out != "1..1\nnot ok 1 - fail_once\n":
            failures.append(f"fail-once: bad stdout {out!r}")
        if err.count("\n") != 1 or "assertion failed at " not in err:
            failures.append(f"fail-once: expected exactly one diagnostic, got {err!r}")

    elif mode == "no-assert":
        # A case that returns success without asserting is currently a false
        # positive in the harness: it exits 0. The harness fix must make this 1.
        if rc != 1:
            failures.append(f"no-assert: exit {rc} != 1 (harness accepted an unasserted case)")
        if out != "1..1\nok 1 - no_assert\n":
            failures.append(f"no-assert: bad stdout {out!r}")
        if err != "":
            failures.append(f"no-assert: unexpected stderr {err!r}")

    elif mode == "zero-cases":
        # An empty suite must not be reported as a passing run.
        if rc != 1:
            failures.append(f"zero-cases: exit {rc} != 1")
        if out != "1..0\n":
            failures.append(f"zero-cases: bad stdout {out!r}")
        if err != "":
            failures.append(f"zero-cases: unexpected stderr {err!r}")

    elif mode == "mixed":
        # Three cases, each with a different number of passing assertions.
        expected = (
            "1..3\n"
            "ok 1 - mixed_one\n"
            "ok 2 - mixed_two\n"
            "ok 3 - mixed_three\n"
        )
        if rc != 0:
            failures.append(f"mixed: exit {rc} != 0")
        if out != expected:
            failures.append(f"mixed: bad stdout {out!r}")
        if err != "":
            failures.append(f"mixed: unexpected stderr {err!r}")

    elif mode == "poison":
        # Case A leaks a non-zero global into case B. Both cases must be
        # reported as failures (A failed its assert, B observed the leak).
        if rc != 1:
            failures.append(f"poison: exit {rc} != 1")
        expected = (
            "1..2\n"
            "not ok 1 - poison_set\n"
            "not ok 2 - poison_check\n"
        )
        if out != expected:
            failures.append(f"poison: bad stdout {out!r}")
        if err.count("\n") < 2:
            failures.append(f"poison: expected at least two diagnostics, got {err!r}")

    elif mode == "crash":
        # Case 2 calls _exit(3). The harness must detect the truncated TAP
        # stream (plan says 3, only one result line) and return non-zero.
        if rc != 3:
            failures.append(f"crash: exit {rc} != 3")
        if out != "1..3\nok 1 - crash_first\n":
            failures.append(f"crash: bad stdout {out!r}")
        if err != "":
            failures.append(f"crash: unexpected stderr {err!r}")

    elif mode == "trunc-high":
        # 0x100000000 truncates to 0 as an int; the harness must compare the
        # original 64-bit values, so the assertion must fail.
        if rc != 1:
            failures.append(f"trunc-high: exit {rc} != 1 (value truncated before compare)")
        if out != "1..1\nnot ok 1 - trunc_high\n":
            failures.append(f"trunc-high: bad stdout {out!r}")
        if err.count("\n") != 1 or "assertion failed at " not in err:
            failures.append(f"trunc-high: expected exactly one diagnostic, got {err!r}")

    else:
        failures.append(f"unknown mode: {mode}")

    return failures


MODES = (
    "fail-once",
    "no-assert",
    "zero-cases",
    "mixed",
    "poison",
    "crash",
    "trunc-high",
)


def main():
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <probe-binary>", file=sys.stderr)
        return 2

    report = {"probe": PROBE, "results": {}, "failures": []}
    for mode in MODES:
        failures = run_mode(mode)
        report["results"][mode] = "fail" if failures else "pass"
        report["failures"].extend(failures)

    report["status"] = "fail" if report["failures"] else "pass"
    print(json.dumps(report, sort_keys=True))

    if report["failures"]:
        for failure in report["failures"]:
            print(f"FAIL: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
