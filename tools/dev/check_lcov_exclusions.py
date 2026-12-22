#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Gate for LCOV_EXCL_* coverage-exclusion markers.

Every marker needs an inline justification::

    /* LCOV_EXCL_XXX: <reason>[, test:<name>] */

where <reason> is ``impossible``, ``fault-injection`` or ``compiler-artifact``
and an optional ``test:<name>`` names a test in a meson.build file.

Modes: ``--check`` (default), ``--json``, ``--allowed-new`` (grandfather
markers in tools/dev/lcov-exclusions.baseline). Scans tracked C/H files.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path


MARKER_RE = re.compile(r"LCOV_EXCL_(?:LINE|BR_LINE|START|STOP)\b")
ALLOWED_REASONS = ("impossible", "fault-injection", "compiler-artifact")
BASELINE_PATH = Path("tools/dev/lcov-exclusions.baseline")


@dataclass
class Marker:
    """A single LCOV_EXCL_* occurrence with its parsed justification."""

    path: str
    line: int
    marker: str
    raw: str
    bare: bool
    reason: str | None
    test: str | None

    def signature(self) -> str:
        return f"{self.path}:{self.line}:{self.marker}"


@dataclass
class Finding:
    """A validation problem attached to a marker."""

    path: str
    line: int
    marker: str
    category: str
    message: str

    def as_dict(self) -> dict:
        return {
            "path": self.path,
            "line": self.line,
            "marker": self.marker,
            "category": self.category,
            "message": self.message,
        }


def tracked_source_files() -> list[str]:
    """Return tracked *.c / *.h files, NUL-separator safe."""
    out = subprocess.check_output(
        ["git", "ls-files", "-z", "*.c", "*.h"]
    ).decode("utf-8", errors="replace")
    return [p for p in out.split("\0") if p]


def collect_test_names() -> set[str]:
    """Collect test names declared via test('name', ...) in meson.build files."""
    names: set[str] = set()
    for meson in Path(".").rglob("meson.build"):
        try:
            text = meson.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for match in re.finditer(r"\btest\(\s*(['\"])([^'\"]+)\1", text):
            names.add(match.group(2))
    return names


def parse_marker_line(path: str, lineno: int, line: str) -> list[Marker]:
    """Parse all LCOV_EXCL_* markers found on one source line."""
    markers: list[Marker] = []
    for match in MARKER_RE.finditer(line):
        marker = match.group(0)
        rest = line[match.end() :]
        close = rest.find("*/")
        comment = rest if close < 0 else rest[:close]
        stripped = comment.strip()

        if not stripped.startswith(":"):
            markers.append(
                Marker(path, lineno, marker, stripped, True, None, None)
            )
            continue

        body = stripped[1:].strip()
        if not body:
            markers.append(
                Marker(path, lineno, marker, body, False, None, None)
            )
            continue

        fields = [f.strip() for f in body.split(",")]
        reason = fields[0]
        reason_token = reason.split()[0] if reason else ""
        test = None
        for field in fields[1:]:
            if field.startswith("test:"):
                test = field[len("test:") :].strip()
                break
        markers.append(
            Marker(path, lineno, marker, body, False, reason_token, test)
        )
    return markers


def scan_markers(files: list[str]) -> list[Marker]:
    """Scan all tracked source files for exclusion markers."""
    markers: list[Marker] = []
    for path in files:
        try:
            with open(path, encoding="utf-8", errors="replace") as handle:
                for lineno, line in enumerate(handle, 1):
                    if MARKER_RE.search(line):
                        markers.extend(parse_marker_line(path, lineno, line))
        except OSError:
            continue
    return markers


def load_baseline() -> set[str]:
    """Read grandfathered marker signatures from the baseline, if present."""
    if not BASELINE_PATH.is_file():
        return set()
    signatures: set[str] = set()
    for line in BASELINE_PATH.read_text(
        encoding="utf-8", errors="replace"
    ).splitlines():
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        signatures.add(entry)
    return signatures


def validate(
    markers: list[Marker],
    test_names: set[str],
    baseline: set[str],
    allowed_new: bool,
) -> list[Finding]:
    """Validate markers and return all findings."""
    findings: list[Finding] = []
    for item in markers:
        if allowed_new and item.signature() in baseline:
            continue

        if item.bare:
            findings.append(
                Finding(
                    item.path,
                    item.line,
                    item.marker,
                    "bare",
                    "marker has no inline justification "
                    "(expected '/* LCOV_EXCL_...: <reason> */')",
                )
            )
        elif not item.reason:
            findings.append(
                Finding(
                    item.path,
                    item.line,
                    item.marker,
                    "empty-reason",
                    "marker has an empty reason after ':'",
                )
            )
        elif item.reason not in ALLOWED_REASONS:
            findings.append(
                Finding(
                    item.path,
                    item.line,
                    item.marker,
                    "unknown-reason",
                    f"reason '{item.reason}' is not one of "
                    f"{', '.join(ALLOWED_REASONS)}",
                )
            )

        if item.test is not None and item.test not in test_names:
            findings.append(
                Finding(
                    item.path,
                    item.line,
                    item.marker,
                    "unknown-test",
                    f"test '{item.test}' is not declared in any meson.build",
                )
            )
    return findings


def print_human_report(
    markers: list[Marker], findings: list[Finding], allowed_new: bool
) -> None:
    print(f"LCOV exclusion markers: {len(markers)}")
    if allowed_new:
        state = "enabled" if BASELINE_PATH.is_file() else "enabled (no baseline file)"
        print(f"baseline: {state} ({BASELINE_PATH})")
    print(f"findings: {len(findings)}")
    for finding in findings:
        print(
            f"{finding.path}:{finding.line}: "
            f"[{finding.category}] {finding.marker}: {finding.message}"
        )
    if findings:
        print("FAILED: LCOV exclusion justification gate")
    else:
        print("OK: all LCOV exclusion markers are justified")


def print_json_report(
    markers: list[Marker], findings: list[Finding], allowed_new: bool
) -> None:
    categories: dict[str, int] = {}
    for finding in findings:
        categories[finding.category] = categories.get(finding.category, 0) + 1
    report = {
        "markers": len(markers),
        "findings": len(findings),
        "categories": categories,
        "allowed_new": allowed_new,
        "baseline_present": BASELINE_PATH.is_file(),
        "details": [finding.as_dict() for finding in findings],
    }
    print(json.dumps(report, indent=2, sort_keys=True))


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate inline justifications on LCOV_EXCL_* markers."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="validate every marker (default mode)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit a JSON report",
    )
    parser.add_argument(
        "--allowed-new",
        action="store_true",
        help=(
            "grandfather markers listed in "
            f"{BASELINE_PATH} and only fail on new unjustified markers"
        ),
    )
    args = parser.parse_args()

    files = tracked_source_files()
    markers = scan_markers(files)
    test_names = collect_test_names() if any(
        item.test is not None for item in markers
    ) else set()
    baseline = load_baseline() if args.allowed_new else set()
    findings = validate(markers, test_names, baseline, args.allowed_new)

    if args.json:
        print_json_report(markers, findings, args.allowed_new)
    else:
        print_human_report(markers, findings, args.allowed_new)

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
