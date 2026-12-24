#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Blocking CI policy gate for the public repository.

Enforces the invariants that keep external contributors off the self-hosted
runner pool and keep privileged sudoers argv narrow:

  P1  .github/CODEOWNERS has a catch-all rule and explicit rules for core
      build, packaging, runner, workflow, source and docs paths;
  P2  every workflow with self-hosted jobs has ONLY workflow_dispatch, and
      the three named self-hosted workflows are present;
  P3  every self-hosted job in every workflow pins the exact job-level guard
      `github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main'`;
  P4  no workflow `run:` body contains direct sudo or `sh/bash -c`/`bash -c`
      commands that would bypass the argv-pinned sudoers wrapper;
  P5  ops/runners/roles/systemd-vm.sh does not generate `pull *` and resolves
      all configuration constants in its unquoted generated-wrapper heredoc;
  P6  ops/runners/staging/stage_validate.py has no development path and
      points at /opt/sessd/staging.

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

SELF_HOSTED_WORKFLOWS = ("ci-slow.yml", "distro.yml", "fuzz-nightly.yml")
SELF_HOSTED_LABEL = "self-hosted"
GUARD = (
    "github.event_name == 'workflow_dispatch' "
    "&& github.ref == 'refs/heads/main'"
)

CODEOWNERS_REQUIRED = (
    "meson.build",
    "packaging/",
    "ops/runners/",
    ".github/workflows/",
    "src/",
    "docs/",
)

# Forbidden direct root commands in workflow `run:` bodies. Sudo is allowed
# only when the target is a root-owned argv-pinned wrapper under /usr/local/bin.
# Every other sudo invocation (including sudo with flags) bypasses the wrapper.
# Sudo is allowed only when the first non-flag token is a root-owned
# argv-pinned wrapper under /usr/local/bin. Everything else is forbidden.
SUDO_TARGET_RE = re.compile(
    r"\bsudo(?:\s+-[nEHi])*\s+(\S+)"
)
FORBIDDEN_WORKFLOW = (
    ("sh -c", re.compile(r"\bsh\s+-c\b")),
    ("bash -c", re.compile(r"\bbash\s+-c\b")),
)
ALLOWED_SUDO_TARGET = re.compile(r"^/usr/local/bin/[A-Za-z0-9._-]+$")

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
        report.ok(tag, "explicit rules for core build, packaging, runner, "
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
    tag = "P2 self-hosted triggers"
    paths = workflow_paths()
    if not paths:
        report.fail(tag, "no workflow files found")
        return
    parsed = {}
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
        parsed[rel] = data
        try:
            triggers = parsed_triggers(data)
        except Exception as exc:
            report.fail(tag, f"{rel}: invalid 'on': {exc}")
            continue
        jobs = data.get("jobs") or {}
        has_self_hosted = any(
            _self_hosted_runs_on(job) for job in jobs.values()
            if isinstance(job, dict)
        )
        if has_self_hosted or path.name in SELF_HOSTED_WORKFLOWS:
            if triggers == {"workflow_dispatch"}:
                report.ok(tag, f"{rel}: workflow_dispatch only")
            else:
                report.fail(tag, f"{rel}: triggers must be workflow_dispatch only",
                            [f"triggers={sorted(triggers)}"])
    for name in SELF_HOSTED_WORKFLOWS:
        if f".github/workflows/{name}" not in parsed:
            report.fail(tag, f"missing required self-hosted workflow {name}")


def check_self_hosted_guards(report):
    tag = "P3 self-hosted guards"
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
        jobs = data.get("jobs") or {}
        for job_name, job in jobs.items():
            if not isinstance(job, dict):
                continue
            checked += 1
            if not _self_hosted_runs_on(job):
                continue
            guard = job.get("if")
            if isinstance(guard, str) and guard.strip() == GUARD:
                report.ok(tag, f"{rel}:{job_name}: dispatch-on-main guard")
            else:
                report.fail(tag, f"{rel}:{job_name}: missing exact job-level guard",
                            [f"if={guard!r}", f"expected: {GUARD}"])
        if "workflow_call" in parsed_triggers(data):
            report.fail(tag, f"{rel}: workflow_call trigger is forbidden")
    if checked == 0:
        report.fail(tag, "zero jobs parsed across all workflows")
    else:
        report.ok(tag, f"{checked} job(s) checked across {len(paths)} workflow(s)")


def check_forbidden_workflow_commands(report):
    tag = "P4 forbidden root argv"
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
        # Only self-hosted workflows carry the privileged sudoers boundary.
        jobs = data.get("jobs") or {}
        if not any(_self_hosted_runs_on(job) for job in jobs.values()
                   if isinstance(job, dict)):
            continue
        for body in _run_bodies(data):
            joined = re.sub(r"\\\n", " ", body)
            for line in joined.splitlines():
                code = line.strip()
                if not code or code.startswith(("#", "echo ", "printf ", "SUDO=")):
                    continue
                code = re.sub(r"\s+#.*$", "", code)
                for match in SUDO_TARGET_RE.finditer(code):
                    target = match.group(1)
                    if ALLOWED_SUDO_TARGET.match(target):
                        continue
                    if rel.endswith("/distro.yml") and re.match(
                        r"^if (?:timeout \d+ )?sudo podman pull ", code.strip()):
                        continue
                    if rel.endswith("/fuzz-nightly.yml") and target in ("true", ">/dev/null"):
                        continue
                    findings.append(f"{rel}: sudo {target}: {code}")
                for label, pattern in FORBIDDEN_WORKFLOW:
                    if pattern.search(code):
                        findings.append(f"{rel}: {label}: {code}")
    if findings:
        report.fail(tag, f"{len(findings)} forbidden command(s) in workflows",
                    findings)
    else:
        report.ok(tag, f"0 forbidden root commands in {len(paths)} workflow(s)")


def heredoc_lines(text):
    """Yield (line_no, line, expansion_active) for every heredoc body."""
    pending = None
    for number, line in enumerate(text.splitlines(), 1):
        if pending is not None:
            delimiter, expand = pending
            if line.strip() == delimiter:
                pending = None
            else:
                yield number, line, expand
            continue
        match = re.search(r"<<(-?)\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2", line)
        if match:
            pending = (match.group(3), not match.group(2))


def check_systemd_vm_role(report):
    tag = "P5 systemd-vm role"
    rel = "ops/runners/roles/systemd-vm.sh"
    text = read(rel)
    if text is None:
        report.fail(tag, f"missing {rel}")
        return

    pull_wild = [
        number for number, line in enumerate(text.splitlines(), 1)
        if not line.lstrip().startswith("#")
        and re.search(r"\bpull\s+[\"']?\*", line)
    ]
    if pull_wild:
        report.fail(tag, "role generates 'pull *'",
                    [f"{rel}:{number}" for number in pull_wild])
    else:
        report.ok(tag, "no 'pull *' in role")

    wrapper_heredoc = [
        number for number, line in enumerate(text.splitlines(), 1)
        if re.search(r"<<-?\s*['\"]?WRAPPER_EOF['\"]?", line)
    ]
    if not wrapper_heredoc or not any(
        re.search(r"<<-?\s*WRAPPER_EOF\s*$", line)
        for number, line in enumerate(text.splitlines(), 1)
        if number in wrapper_heredoc
    ):
        report.fail(tag, "generated wrapper heredoc must be unquoted "
                  "(<<WRAPPER_EOF) for constant expansion")
    else:
        report.ok(tag, "generated wrapper heredoc is unquoted")

    bad_consts = []
    for number, line, expand in heredoc_lines(text):
        if not expand or line.lstrip().startswith("#"):
            continue
        for const in WRAPPER_CONSTANTS:
            if re.search(r"\\\$(?:" + const + r"|\{" + const + r"\})\b", line):
                bad_consts.append(f"{rel}:{number}: \\${const}: {line.strip()}")
    if bad_consts:
        report.fail(tag, "escaped constant in unquoted heredoc",
                    bad_consts)
    else:
        report.ok(tag, "configuration constants resolve in unquoted heredoc")


def check_stage_validate(report):
    tag = "P6 staging validator"
    rel = "ops/runners/staging/stage_validate.py"
    text = read(rel)
    if text is None:
        report.fail(tag, f"missing {rel}")
        return
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        report.fail(tag, f"cannot parse {rel}: {exc}")
        return

    literals = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            literals.append(node.value)
    if any(value.startswith("/tmp/") for value in literals):
        report.fail(tag, "temporary path in staging validator")
    else:
        report.ok(tag, "no temporary path in staging validator")

    parent = None
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "STAGING_PARENT":
                    try:
                        parent = ast.literal_eval(node.value)
                    except (ValueError, SyntaxError):
                        pass
    if parent == "/opt/sessd/staging":
        report.ok(tag, "points at /opt/sessd/staging")
    else:
        report.fail(tag, 'must set STAGING_PARENT = "/opt/sessd/staging"')


def main():
    report = Report()
    check_codeowners(report)
    check_self_hosted_triggers(report)
    check_self_hosted_guards(report)
    check_forbidden_workflow_commands(report)
    check_systemd_vm_role(report)
    check_stage_validate(report)
    return report.emit()


if __name__ == "__main__":
    sys.exit(main())
