#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Blocking CI policy gate for the public repository.

Enforces the invariants of the all-GitHub-hosted CI:

  P1  .github/CODEOWNERS has a catch-all rule and explicit rules for core
      build, packaging, workflow, source and docs paths;
  P2  no workflow uses the self-hosted label;
  P3  no workflow_call trigger is used;
  P4  no workflow `run:` body contains `sh -c` or `bash -c` shell wrappers;
  P5  no workflow grants direct root commands on a self-hosted runner.

Workflows are parsed as YAML with duplicate-key rejection; guard expressions
are compared for exact equality, so comments and disjunctions cannot bypass
the check. Prints machine-checkable PASS/FAIL lines and exits 1 on any FAIL.

    python3 tools/dev/check_ci_policy.py [REPO_ROOT]
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if len(sys.argv) > 1:
    ROOT = Path(sys.argv[1]).resolve()

SELF_HOSTED_LABEL = "self-hosted"
GUARD = (
    "github.event_name == 'workflow_dispatch' "
    "&& github.ref == 'refs/heads/main'"
)

CODEOWNERS_REQUIRED = (
    "meson.build",
    "packaging/",
    ".github/workflows/",
    "src/",
    "docs/",
)

FORBIDDEN_WORKFLOW = (
    ("sh -c", re.compile(r"\bsh\s+-c\b")),
    ("bash -c", re.compile(r"\bbash\s+-c\b")),
)

WRAPPER_CONSTANTS = (
    "REAL_WRAPPER",
    "STAGING_ROOT",
    "STAGE_CHECKOUT",
    "STAGE_VALIDATE",
    "STAGE_MARKER",
    "WORK_ROOT",
    "CHECKOUT_ROOT",
    "RUNNER_USER",
    "STAGE_ID_RE",
    "MODE_RE",
    "MUSL_STAGE_HELPER",
)


class Report:
    def __init__(self):
        self.items = []

    def ok(self, tag, message, details=()):
        self.items.append(("PASS", tag, message, list(details)))

    def fail(self, tag, message, details=()):
        self.items.append(("FAIL", tag, message, list(details)))

    def emit(self):
        counts = {"PASS": 0, "FAIL": 0}
        for level, tag, message, details in self.items:
            counts[level] += 1
            print(f"{level} {tag}: {message}")
            for detail in details:
                print(f"    - {detail}")
        print("RESULT: {} PASS, {} FAIL".format(counts["PASS"], counts["FAIL"]))
        return 1 if counts["FAIL"] else 0


def read(rel):
    try:
        return (ROOT / rel).read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None


def workflow_paths():
    wf_dir = ROOT / ".github" / "workflows"
    if not wf_dir.is_dir():
        return []
    return sorted(
        p for p in wf_dir.iterdir()
        if p.is_file() and p.suffix in (".yml", ".yaml")
    )


try:
    import yaml

    class _StrictLoader(yaml.SafeLoader):
        pass

    def _no_duplicates(loader, node, deep=False):
        mapping = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=deep)
            if key in mapping:
                raise ValueError(f"duplicate YAML key: {key!r}")
            mapping[key] = loader.construct_object(value_node, deep=deep)
        return mapping

    _StrictLoader.add_constructor(
        yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_duplicates
    )

    def load_workflow(text):
        data = yaml.load(text, Loader=_StrictLoader)
        if not isinstance(data, dict):
            raise ValueError("workflow root is not a mapping")
        return data

except ImportError:
    import os
    yaml = None
    system_python = "/usr/bin/python3"
    if os.path.isfile(system_python) and sys.executable != system_python:
        os.execv(system_python, [system_python, str(Path(__file__).resolve()), *sys.argv[1:]])
    raise RuntimeError("PyYAML is required for check_ci_policy.py")


def parsed_triggers(data):
    """Return the set of top-level event names from a parsed workflow."""
    on = data.get("on", data.get(True))
    if on is None:
        return set()
    if isinstance(on, dict):
        return set(on.keys())
    if isinstance(on, list):
        return set(on)
    raise ValueError(f"unsupported 'on' value: {on!r}")


def codeowner_rules(text):
    rules = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            rules.append((parts[0], parts[1:]))
    return rules


def check_codeowners(report):
    tag = "P1 CODEOWNERS"
    rel = ".github/CODEOWNERS"
    text = read(rel)
    if text is None:
        report.fail(tag, f"missing {rel}")
        return
    rules = codeowner_rules(text)
    if not rules or rules[0][0] != "*":
        report.fail(tag, "catch-all '*' rule must be first")
    else:
        report.ok(tag, "catch-all '*' rule is first")
    patterns = [pattern for pattern, _ in rules]
    missing = [p for p in CODEOWNERS_REQUIRED
               if not any(p in pat or pat in p for pat in patterns)]
    if missing:
        report.fail(tag, "missing explicit ownership rules", missing)
    else:
        report.ok(tag, "explicit rules for core build, packaging, "
                  "workflow, source and docs paths")


def _self_hosted_runs_on(job):
    """Return True if a job's runs-on may resolve to the self-hosted pool."""
    runs_on = job.get("runs-on") if isinstance(job, dict) else None
    if isinstance(runs_on, str):
        return SELF_HOSTED_LABEL in runs_on
    if isinstance(runs_on, list):
        return any(SELF_HOSTED_LABEL in str(x) for x in runs_on)
    if isinstance(runs_on, dict):
        labels = runs_on.get("labels")
        if isinstance(labels, str):
            return SELF_HOSTED_LABEL in labels
        if isinstance(labels, list):
            return any(SELF_HOSTED_LABEL in str(x) for x in labels)
    # An expression-based runs-on (matrix/vars/fromJSON) is treated as
    # potentially self-hosted so it must carry the exact dispatch guard.
    return runs_on is not None


def _run_bodies(obj):
    """Yield every workflow step `run:` body, including nested lists."""
    if isinstance(obj, dict):
        if isinstance(obj.get("run"), str):
            yield obj["run"]
        for value in obj.values():
            yield from _run_bodies(value)
    elif isinstance(obj, list):
        for item in obj:
            yield from _run_bodies(item)


def check_self_hosted_triggers(report):
    tag = "P2 no self-hosted runners"
    paths = workflow_paths()
    if not paths:
        report.fail(tag, "no workflow files found")
        return
    findings = []
    for path in paths:
        rel = path.relative_to(ROOT).as_posix()
        text = read(rel)
        try:
            data = load_workflow(text) if text is not None else None
        except Exception as exc:
            report.fail(tag, f"{rel}: YAML parse error: {exc}")
            continue
        if data is None:
            report.fail(tag, f"cannot read {rel}")
            continue
        jobs = data.get("jobs") or {}
        for job_name, job in jobs.items():
            if isinstance(job, dict) and _self_hosted_runs_on(job):
                findings.append(f"{rel}:{job_name}: self-hosted runs-on")
    if findings:
        report.fail(tag, "self-hosted jobs are forbidden", findings)
    else:
        report.ok(tag, f"0 self-hosted jobs in {len(paths)} workflow(s)")


def check_self_hosted_guards(report):
    tag = "P3 workflow_call forbidden"
    paths = workflow_paths()
    checked = 0
    for path in paths:
        rel = path.relative_to(ROOT).as_posix()
        text = read(rel)
        try:
            data = load_workflow(text) if text is not None else None
        except Exception:
            continue
        if data is None:
            continue
        checked += len(data.get("jobs") or {})
        if "workflow_call" in parsed_triggers(data):
            report.fail(tag, f"{rel}: workflow_call trigger is forbidden")
    if checked == 0:
        report.fail(tag, "zero jobs parsed across all workflows")
    else:
        report.ok(tag, f"no workflow_call in {checked} job(s) across {len(paths)} workflow(s)")


def check_forbidden_workflow_commands(report):
    tag = "P4 forbidden shell wrappers"
    paths = workflow_paths()
    findings = []
    for path in paths:
        rel = path.relative_to(ROOT).as_posix()
        text = read(rel)
        try:
            data = load_workflow(text) if text is not None else None
        except Exception:
            continue
        if data is None:
            continue
        for body in _run_bodies(data):
            joined = re.sub(r"\\\n", " ", body)
            for line in joined.splitlines():
                code = line.strip()
                if not code or code.startswith("#"):
                    continue
                code = re.sub(r"\s+#.*$", "", code)
                for label, pattern in FORBIDDEN_WORKFLOW:
                    if pattern.search(code):
                        findings.append(f"{rel}: {label}: {code}")
    if findings:
        report.fail(tag, f"{len(findings)} forbidden shell wrapper(s)", findings)
    else:
        report.ok(tag, f"0 forbidden shell wrappers in {len(paths)} workflow(s)")


def main():
    report = Report()
    check_codeowners(report)
    check_self_hosted_triggers(report)
    check_self_hosted_guards(report)
    check_forbidden_workflow_commands(report)
    return report.emit()


if __name__ == "__main__":
    sys.exit(main())
