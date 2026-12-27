#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Per-file coverage ratchet and diff-gate for gcovr Cobertura reports.

The project average gates on 85% line / 50% branch coverage, but that can hide
a regression in one file. This checker keeps a per-file memory so a file never
loses a covered line or branch, and applies the floors to changed files too.

Inputs: coverage.xml (gcovr) and tests/coverage-baseline.json (created from the
current report if absent). Emits one JSON report on stdout; exits 1 on failure.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

SCHEMA_VERSION = 1
GENERATOR = "check_coverage_ratchet.py"
DEFAULT_COVERAGE = "coverage.xml"
DEFAULT_BASELINE = "tests/coverage-baseline.json"
DEFAULT_BUILD_DIR = "build-cov"
LINE_FLOOR = 85.0
BRANCH_FLOOR = 50.0
DIFF_LINE_FLOOR = 85.0
DIFF_BRANCH_FLOOR = 60.0

REPO_ROOT = Path(__file__).resolve().parents[2]

CONDITION_COUNTS = re.compile(r"\((\d+)\s*/\s*(\d+)\)")
CONDITION_TEXT_COUNTS = re.compile(r"(\d+)\s*/\s*(\d+)")


@dataclass(frozen=True)
class FileStats:
    """Coverage counters for one translation unit."""

    line_percent: float
    branch_percent: float
    lines_covered: int
    lines_valid: int
    branches_covered: int
    branches_valid: int

    def as_dict(self) -> dict[str, float | int]:
        return {
            "line_percent": self.line_percent,
            "branch_percent": self.branch_percent,
            "lines_covered": self.lines_covered,
            "lines_valid": self.lines_valid,
            "branches_covered": self.branches_covered,
            "branches_valid": self.branches_valid,
        }


def local_name(tag: str) -> str:
    """Strip an optional XML namespace from an element tag."""

    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def percent(covered: int, valid: int) -> float:
    if valid <= 0:
        return 0.0
    return round(100.0 * covered / valid, 2)


def normalize_filename(name: str) -> str:
    """Map a gcovr filename to a stable repository-relative key."""

    name = name.replace("\\", "/").strip()
    while name.startswith("./"):
        name = name[2:]
    path = Path(name)
    if path.is_absolute():
        try:
            name = path.resolve().relative_to(REPO_ROOT).as_posix()
        except ValueError:
            name = path.as_posix().lstrip("/")
    return name


def parse_condition_coverage(value: str) -> tuple[int, int]:
    """Parse a Cobertura condition-coverage string such as ``66% (2/3)``."""

    match = CONDITION_COUNTS.search(value)
    if match:
        return int(match.group(1)), int(match.group(2))
    return 0, 0


def parse_condition_element(element: ET.Element) -> tuple[int, int]:
    """Parse a ``<condition coverage="...">`` child as a (covered, total) pair."""

    value = element.get("coverage", "")
    match = CONDITION_TEXT_COUNTS.search(value)
    if match:
        return int(match.group(1)), int(match.group(2))
    number = re.search(r"\d+(?:\.\d+)?", value)
    if number and float(number.group(0)) >= 100.0:
        return 1, 1
    return 0, 1


def parse_coverage(path: Path) -> dict[str, FileStats]:
    """Read per-file counters from a gcovr Cobertura report."""

    tree = ET.parse(path)
    root = tree.getroot()
    if local_name(root.tag) != "coverage":
        raise ValueError("root element of %s is not <coverage>" % path)

    stats: dict[str, FileStats] = {}
    for element in root.iter():
        if local_name(element.tag) != "class":
            continue
        filename = element.get("filename")
        if not filename:
            continue
        key = normalize_filename(filename)

        lines_covered = 0
        lines_valid = 0
        branches_covered = 0
        branches_valid = 0
        # Count only the class-level <lines> element. gcovr 7.x puts lines
        # only in <class>, while gcovr 8.x repeats them inside <methods> too;
        # iterating over every descendant would double-count on 8.x and make
        # the baseline incompatible with the CI 7.x report.
        lines_element = None
        for child in element:
            if local_name(child.tag) == "lines":
                lines_element = child
                break
        for line in lines_element if lines_element is not None else ():
            if local_name(line.tag) != "line":
                continue
            lines_valid += 1
            try:
                hits = int(line.get("hits", "0"))
            except ValueError:
                hits = 0
            if hits > 0:
                lines_covered += 1

            if line.get("branch", "false").lower() != "true":
                continue
            covered, total = parse_condition_coverage(line.get("condition-coverage", ""))
            if total == 0:
                for condition in line:
                    if local_name(condition.tag) != "condition":
                        continue
                    sub_covered, sub_total = parse_condition_element(condition)
                    covered += sub_covered
                    total += sub_total
            branches_covered += covered
            branches_valid += total

        stats[key] = FileStats(
            line_percent=percent(lines_covered, lines_valid),
            branch_percent=percent(branches_covered, branches_valid),
            lines_covered=lines_covered,
            lines_valid=lines_valid,
            branches_covered=branches_covered,
            branches_valid=branches_valid,
        )
    return stats


def empty_snapshot() -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "generator": GENERATOR,
        "files": {},
    }


def load_baseline(path: Path) -> dict | None:
    """Return the baseline document, or None when it does not exist yet."""

    if not path.exists():
        return None
    with path.open(encoding="utf-8") as stream:
        document = json.load(stream)
    if not isinstance(document, dict) or not isinstance(document.get("files"), dict):
        raise ValueError("%s has no 'files' object" % path)
    return document


def snapshot(stats: dict[str, FileStats]) -> dict:
    document = empty_snapshot()
    document["files"] = {key: value.as_dict() for key, value in sorted(stats.items())}
    return document


def write_baseline(path: Path, document: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as stream:
        json.dump(document, stream, indent=2, sort_keys=True)
        stream.write("\n")


def stats_from_document(document: dict, key: str) -> FileStats | None:
    entry = document.get("files", {}).get(key)
    if not isinstance(entry, dict):
        return None

    def as_int(name: str) -> int:
        try:
            return int(entry.get(name, 0))
        except (TypeError, ValueError):
            return 0

    def as_float(name: str) -> float:
        try:
            return float(entry.get(name, 0.0))
        except (TypeError, ValueError):
            return 0.0

    return FileStats(
        line_percent=as_float("line_percent"),
        branch_percent=as_float("branch_percent"),
        lines_covered=as_int("lines_covered"),
        lines_valid=as_int("lines_valid"),
        branches_covered=as_int("branches_covered"),
        branches_valid=as_int("branches_valid"),
    )


def run_ratchet(
    current: dict[str, FileStats],
    baseline_document: dict,
    baseline_created: bool,
    report: dict,
) -> None:
    result: dict = {
        "baseline_created": baseline_created,
        "regressions": [],
        "new_zero_branch": [],
        "missing_files": [],
    }
    report["check"] = result

    if baseline_created:
        result["note"] = "baseline was absent; snapshot created from current report"
        return

    for key in sorted(baseline_document.get("files", {})):
        previous = stats_from_document(baseline_document, key)
        if previous is None:
            continue
        now = current.get(key)
        if now is None:
            if previous.lines_covered or previous.branches_covered:
                result["missing_files"].append(key)
                report["failures"].append(
                    "coverage ratchet: %s disappeared from the report (had %d covered "
                    "lines, %d covered branches)"
                    % (key, previous.lines_covered, previous.branches_covered)
                )
            continue
        if now.lines_covered < previous.lines_covered:
            message = (
                "coverage ratchet: %s lost covered lines (%d -> %d)"
                % (key, previous.lines_covered, now.lines_covered)
            )
            result["regressions"].append(message)
            report["failures"].append(message)
        if now.branches_covered < previous.branches_covered:
            message = (
                "coverage ratchet: %s lost covered branches (%d -> %d)"
                % (key, previous.branches_covered, now.branches_covered)
            )
            result["regressions"].append(message)
            report["failures"].append(message)

    for key in sorted(current):
        if key in baseline_document.get("files", {}):
            continue
        now = current[key]
        if now.branches_valid == 0:
            result.setdefault("no_branches", []).append(key)
            continue
        if now.branch_percent == 0.0:
            message = (
                "coverage ratchet: new file %s has 0%% branch coverage (%d branches)"
                % (key, now.branches_valid)
            )
            result["new_zero_branch"].append(message)
            report["failures"].append(message)


def changed_c_files(base_ref: str, report: dict) -> list[str]:
    command = [
        "git",
        "-C",
        str(REPO_ROOT),
        "diff",
        "--name-only",
        base_ref,
    ]
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        report["failures"].append(
            "diff-gate: git diff --name-only %s failed: %s"
            % (base_ref, completed.stderr.strip())
        )
        return []
    return [
        line.strip()
        for line in completed.stdout.splitlines()
        if line.strip().endswith(".c")
    ]


def run_diff_gate(
    base_ref: str,
    current: dict[str, FileStats],
    baseline_document: dict,
    report: dict,
) -> None:
    changed = changed_c_files(base_ref, report)
    result: dict = {
        "base_ref": base_ref,
        "changed_c_files": changed,
        "results": [],
        "skipped_no_coverage": [],
    }
    report["diff_gate"] = result

    for key in changed:
        normalized = normalize_filename(key)
        now = current.get(normalized)
        if now is None:
            result["skipped_no_coverage"].append(normalized)
            continue
        previous = stats_from_document(baseline_document, normalized)
        line_target = max(DIFF_LINE_FLOOR, previous.line_percent if previous else 0.0)
        branch_target = max(DIFF_BRANCH_FLOOR, previous.branch_percent if previous else 0.0)
        line_ok = now.line_percent >= line_target
        branch_ok = now.branch_percent >= branch_target
        entry = {
            "file": normalized,
            "line_percent": now.line_percent,
            "line_target": line_target,
            "line_ok": line_ok,
            "branch_percent": now.branch_percent,
            "branch_target": branch_target,
            "branch_ok": branch_ok,
        }
        result["results"].append(entry)
        if not line_ok:
            report["failures"].append(
                "diff-gate: %s line coverage %.2f%% < %.2f%%"
                % (normalized, now.line_percent, line_target)
            )
        if not branch_ok:
            report["failures"].append(
                "diff-gate: %s branch coverage %.2f%% < %.2f%%"
                % (normalized, now.branch_percent, branch_target)
            )


def find_binary(build_dir: Path, explicit: str | None) -> Path | None:
    if explicit:
        candidate = Path(explicit)
        return candidate if candidate.is_file() else None
    candidates = [
        build_dir / "sessd-test",
        build_dir / "sessd",
        build_dir / "tests" / "sessd-test",
    ]
    existing = [candidate for candidate in candidates if candidate.is_file()]
    if existing:
        return max(existing, key=lambda item: item.stat().st_mtime)
    return None


def run_freshness(build_dir: Path, binary: str | None, report: dict) -> None:
    result: dict = {
        "build_dir": str(build_dir),
        "gcda_count": 0,
        "stale": [],
        "binary": None,
    }
    report["freshness"] = result

    if not build_dir.is_dir():
        report["failures"].append(
            "freshness: build directory %s does not exist" % build_dir
        )
        return

    selected = find_binary(build_dir, binary)
    if selected is None:
        report["failures"].append(
            "freshness: no test binary found in %s (use --binary)" % build_dir
        )
        return
    result["binary"] = str(selected)
    binary_mtime = selected.stat().st_mtime

    gcda_files = sorted(build_dir.rglob("*.gcda"))
    result["gcda_count"] = len(gcda_files)
    if not gcda_files:
        report["failures"].append(
            "freshness: no .gcda files found under %s" % build_dir
        )
        return

    for gcda in gcda_files:
        gcda_mtime = gcda.stat().st_mtime
        if gcda_mtime >= binary_mtime:
            continue
        entry = {
            "gcda": str(gcda),
            "gcda_mtime": gcda_mtime,
            "binary_mtime": binary_mtime,
        }
        result["stale"].append(entry)
        report["failures"].append(
            "freshness: %s is older than %s (stale coverage)"
            % (gcda, selected)
        )


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Per-file coverage ratchet and diff-gate for gcovr Cobertura XML.",
    )
    parser.add_argument(
        "--coverage",
        default=DEFAULT_COVERAGE,
        help="Cobertura XML from gcovr (default: %(default)s)",
    )
    parser.add_argument(
        "--baseline",
        default=DEFAULT_BASELINE,
        help="per-file baseline JSON (default: %(default)s)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="fail on a per-file covered-line/branch regression or a new 0%% branch file",
    )
    parser.add_argument(
        "--diff-gate",
        metavar="BASE_REF",
        help="require changed *.c files to meet max(baseline, 85)%% line and "
        "max(baseline, 60)%% branch coverage",
    )
    parser.add_argument(
        "--update-baseline",
        action="store_true",
        help="write the current per-file snapshot to the baseline file",
    )
    parser.add_argument(
        "--verify-freshness",
        action="store_true",
        help="fail when any .gcda is older than the test binary",
    )
    parser.add_argument(
        "--build-dir",
        default=DEFAULT_BUILD_DIR,
        help="build directory holding .gcda files (default: %(default)s)",
    )
    parser.add_argument(
        "--binary",
        help="explicit test binary for --verify-freshness (auto-detected by default)",
    )
    parser.add_argument(
        "--json-out",
        help="also write the JSON report to this path",
    )
    args = parser.parse_args(argv)
    if not (
        args.check
        or args.diff_gate
        or args.update_baseline
        or args.verify_freshness
    ):
        parser.error(
            "select at least one action: --check, --diff-gate, "
            "--update-baseline, --verify-freshness"
        )
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    report: dict = {
        "schema_version": SCHEMA_VERSION,
        "generator": GENERATOR,
        "ok": False,
        "failures": [],
        "warnings": [],
        "coverage_path": args.coverage,
        "baseline_path": args.baseline,
        "actions": {
            "check": bool(args.check),
            "diff_gate": args.diff_gate,
            "update_baseline": bool(args.update_baseline),
            "verify_freshness": bool(args.verify_freshness),
        },
    }

    coverage_path = Path(args.coverage)
    baseline_path = Path(args.baseline)

    try:
        current = parse_coverage(coverage_path)
        report["files"] = {key: value.as_dict() for key, value in sorted(current.items())}

        baseline_document = load_baseline(baseline_path)
        baseline_created = baseline_document is None
        if baseline_created:
            baseline_document = snapshot(current)
            write_baseline(baseline_path, baseline_document)
            report["warnings"].append(
                "baseline %s was missing; created from current coverage" % baseline_path
            )

        if args.check:
            run_ratchet(current, baseline_document, baseline_created, report)
        if args.diff_gate:
            run_diff_gate(args.diff_gate, current, baseline_document, report)
        if args.update_baseline:
            write_baseline(baseline_path, snapshot(current))
            report["baseline_updated"] = True
        if args.verify_freshness:
            run_freshness(Path(args.build_dir), args.binary, report)
    except Exception as exc:  # noqa: BLE001 - a gate must always emit its report
        report["failures"].append(
            "%s: %s" % (type(exc).__name__, exc)
        )

    report["ok"] = not report["failures"]
    rendered = json.dumps(report, indent=2, sort_keys=True)
    print(rendered)
    if args.json_out:
        Path(args.json_out).write_text(rendered + "\n", encoding="utf-8")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
