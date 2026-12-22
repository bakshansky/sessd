#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Gate for NOLINT suppressions in tracked C/H sources.

Scans ``git ls-files '*.c' '*.h'`` for ``NOLINT``, ``NOLINTNEXTLINE``,
``NOLINTBEGIN`` and ``NOLINTEND`` comments and enforces the repository policy:

* A plain clang-tidy suppression carrying a category from the
  ``bugprone-*`` / ``cert-*`` (except ``cert-err33-c``) /
  ``clang-analyzer-*`` families is legitimate as-is and needs no link.
* A suppression of an insecure system API (``insecureAPI``,
  ``cert-err33-c`` or ``-Wunused-result``) must reference the canonical
  issue URL ``https://github.com/llvm/llvm-project/issues/64027`` on the
  same line or within one adjacent line (line +/- 1), documenting why the
  unsafe API is intentionally used.
* A bare ``NOLINT`` (no category) is an unbounded suppression and is
  rejected.

Modes: ``--check`` (default) validates every occurrence, ``--json`` emits a
JSON report. Any finding makes the process exit 1.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

# The one and only URL accepted as justification for insecure-API suppressions.
REQUIRED_URL = "https://github.com/llvm/llvm-project/issues/64027"

# Order matters: NOLINTNEXTLINE / NOLINTBEGIN / NOLINTEND must be matched
# before the bare NOLINT token.
NOLINT_RE = re.compile(r"\b(NOLINTNEXTLINE|NOLINTBEGIN|NOLINTEND|NOLINT)\b")
# clang-tidy categories are a comma-separated list inside parentheses, e.g.
# (bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp).
CATEGORIES_RE = re.compile(r"\(\s*([^)]*?)\s*\)")


@dataclass
class Finding:
    """A policy violation attached to a NOLINT occurrence."""

    path: str
    line: int
    kind: str
    message: str
    detail: str = ""

    def as_dict(self) -> dict:
        return {
            "path": self.path,
            "line": self.line,
            "kind": self.kind,
            "message": self.message,
            "detail": self.detail,
        }


@dataclass
class Occurrence:
    """A single NOLINT token with its parsed category list."""

    path: str
    line: int
    kind: str
    categories: tuple[str, ...]

    def signature(self) -> str:
        return f"{self.path}:{self.line}:{self.kind}"


def tracked_source_files() -> list[str]:
    """Return tracked *.c / *.h files (NUL-separator safe), repo-root relative."""
    root = subprocess.check_output(
        ["git", "rev-parse", "--show-toplevel"], stderr=subprocess.DEVNULL
    ).decode("utf-8", errors="replace").strip()
    out = subprocess.check_output(
        ["git", "-C", root, "ls-files", "-z", "*.c", "*.h"]
    ).decode("utf-8", errors="replace")
    return [str(Path(root) / p) for p in out.split("\0") if p]


def parse_line(path: str, lineno: int, line: str) -> list[Occurrence]:
    """Parse all NOLINT tokens found on one source line."""
    found: list[Occurrence] = []
    for match in NOLINT_RE.finditer(line):
        kind = match.group(1)
        # Categories live in the first parenthesised group after the token.
        rest = line[match.end() :]
        cat_match = CATEGORIES_RE.search(rest)
        categories: tuple[str, ...] = ()
        if cat_match is not None:
            categories = tuple(
                c.strip()
                for c in cat_match.group(1).split(",")
                if c.strip()
            )
        found.append(Occurrence(path, lineno, kind, categories))
    return found


def scan(files: list[str]) -> tuple[list[Occurrence], dict[str, list[str]]]:
    """Scan tracked files; return occurrences and the source lines per file."""
    occurrences: list[Occurrence] = []
    lines_by_file: dict[str, list[str]] = {}
    for path in files:
        try:
            with open(path, encoding="utf-8", errors="replace") as handle:
                lines = handle.read().splitlines()
        except OSError:
            continue
        lines_by_file[path] = lines
        for lineno, line in enumerate(lines, 1):
            if NOLINT_RE.search(line):
                occurrences.extend(parse_line(path, lineno, line))
    return occurrences, lines_by_file


def is_system_api_category(category: str) -> bool:
    """True for insecure/system-API checks that require an issue link."""
    token = category.lower().lstrip("-")
    if category == "insecureAPI":
        return True
    if category == "cert-err33-c":
        return True
    if "unused-result" in token:
        return True
    return False


def has_nearby_url(lines: list[str], lineno: int) -> bool:
    """Check the line and +/-1 neighbours for the canonical issue URL."""
    for offset in (-1, 0, 1):
        idx = lineno - 1 + offset
        if 0 <= idx < len(lines) and REQUIRED_URL in lines[idx]:
            return True
    return False


def validate(
    occurrences: list[Occurrence], lines_by_file: dict[str, list[str]]
) -> list[Finding]:
    """Validate occurrences against the NOLINT policy."""
    findings: list[Finding] = []
    for item in occurrences:
        if not item.categories:
            findings.append(
                Finding(
                    item.path,
                    item.line,
                    "bare-nolint",
                    f"bare {item.kind} suppression has no category",
                    "name check(s) explicitly, e.g. NOLINTNEXTLINE(bugprone-...)",
                )
            )
            continue

        system_categories = [c for c in item.categories if is_system_api_category(c)]
        if system_categories:
            if not has_nearby_url(lines_by_file.get(item.path, []), item.line):
                findings.append(
                    Finding(
                        item.path,
                        item.line,
                        "missing-issue-link",
                        "insecure-API suppression "
                        f"({', '.join(system_categories)}) must reference "
                        f"{REQUIRED_URL} on the same or adjacent line",
                    )
                )
        # All other categories (bugprone-*, cert-* except err33-c,
        # clang-analyzer-*) are ordinary clang-tidy suppressions: no link
        # required, no finding emitted.
    return findings


def print_human_report(occurrences: list[Occurrence], findings: list[Finding]) -> None:
    print(f"NOLINT occurrences: {len(occurrences)}")
    print(f"findings: {len(findings)}")
    for finding in findings:
        location = f"{finding.path}:{finding.line}"
        message = f"{location}: [{finding.kind}] {finding.message}"
        if finding.detail:
            message += f" ({finding.detail})"
        print(message)
    if findings:
        print("FAILED: NOLINT policy gate")
    else:
        print("OK: all NOLINT suppressions comply with policy")


def print_json_report(occurrences: list[Occurrence], findings: list[Finding]) -> None:
    report = {
        "occurrences": len(occurrences),
        "findings": len(findings),
        "required_url": REQUIRED_URL,
        "details": [finding.as_dict() for finding in findings],
    }
    print(json.dumps(report, indent=2, sort_keys=True))


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate NOLINT suppressions in tracked C/H sources."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="validate every NOLINT occurrence (default mode)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit a JSON report",
    )
    args = parser.parse_args()

    files = tracked_source_files()
    occurrences, lines_by_file = scan(files)
    findings = validate(occurrences, lines_by_file)

    if args.json:
        print_json_report(occurrences, findings)
    else:
        print_human_report(occurrences, findings)

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
