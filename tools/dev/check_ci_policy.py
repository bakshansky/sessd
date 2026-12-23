#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Blocking CI policy gate for the public-repository handoff (stdlib only).

Enforces the invariants that keep external contributors off the self-hosted
runner pool and keep privileged sudoers argv narrow:

  P1  .github/CODEOWNERS has a catch-all `*` rule first and explicit rules
      for core build, packaging, runner, workflow, source and docs paths;
  P2  ci-slow.yml, distro.yml and fuzz-nightly.yml have ONLY workflow_dispatch;
  P3  every self-hosted job in every workflow pins the job-level guard
      `github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main'`;
  P4  no workflow contains direct sudo systemctl/userdel/podman run/exec or
      `sh -c` in root argv;
  P5  ops/runners/roles/systemd-vm.sh does not generate `pull *` and does not
      leave `$VAR` escapes for configuration constants in an unquoted heredoc
      (regression 0c67657);
  P6  ops/runners/staging/stage_validate.py has no /tmp/opencode path and
      points at /opt/sessd/staging.

Prints machine-checkable `PASS <ID>: ...` / `FAIL <ID>: ...` lines followed by
`RESULT: ... PASS, ... FAIL`. Exit 1 on any FAIL. Run from anywhere:

    python3 tools/dev/check_ci_policy.py [REPO_ROOT]
"""

from __future__ import annotations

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

# Direct privileged commands in workflow YAML that must never bypass the
# argv-pinned sudoers wrapper.
FORBIDDEN_WORKFLOW = (
    ("sudo systemctl", re.compile(r"\bsudo\s+systemctl\b")),
    ("sudo userdel", re.compile(r"\bsudo\s+userdel\b")),
    ("sudo podman run", re.compile(r"\bsudo\s+podman\s+run\b")),
    ("sudo podman exec", re.compile(r"\bsudo\s+podman\s+exec\b")),
    ("sh -c", re.compile(r"\bsh\s+-c\b")),
)

# Constants baked into the generated wrapper by the unquoted heredoc in
# ops/runners/roles/systemd-vm.sh (fix for 0c67657); they must NOT be escaped
# as literal `$NAME` in the generated script.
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
    """Collect ordered, machine-checkable PASS/FAIL records."""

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
        print(
            "RESULT: {} PASS, {} FAIL".format(counts["PASS"], counts["FAIL"])
        )
        return 1 if counts["FAIL"] else 0


def read(rel):
    """Return UTF-8 text for a repository-relative path, or None if absent."""
    try:
        return (ROOT / rel).read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None


def codeowner_rules(text):
    """Return (pattern, owners) pairs from non-comment CODEOWNERS lines."""
    rules = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        if len(parts) < 2:
            continue
        rules.append((parts[0], parts[1:]))
    return rules


def rule_covers(pattern, path, explicit_root=False):
    """Whether a CODEOWNERS pattern owns `path` (GitHub semantics, simplified)."""
    if pattern == "*":
        return True
    if explicit_root and not pattern.startswith("/"):
        return False
    core = pattern.lstrip("/")
    if core.endswith("/"):
        return path.startswith(core) or ("/" + core) in path
    if pattern.startswith("/"):
        return path == core
    if "**/" in pattern:
        suffix = core.split("**/", 1)[1]
        return path == suffix or path.endswith("/" + suffix)
    return path == core or path.endswith("/" + core)


def check_codeowners(report):
    tag = "P1 CODEOWNERS"
    text = read(".github/CODEOWNERS")
    if text is None:
        report.fail(tag, "missing .github/CODEOWNERS")
        return

    rules = codeowner_rules(text)
    if not rules:
        report.fail(tag, "no ownership rules found")
        return

    first_pattern, first_owners = rules[0]
    if first_pattern == "*" and first_owners:
        report.ok(tag, "catch-all '*' is the first rule")
    else:
        report.fail(tag, "catch-all '*' must be the first rule",
                    [f"first rule: {first_pattern} {' '.join(first_owners)}"])

    for required in CODEOWNERS_REQUIRED:
        owner_rules = [
            pattern for pattern, owners in rules
            if owners and pattern in (required, "/" + required)
        ]
        if owner_rules:
            report.ok(tag, f"explicit rule for {required}")
        else:
            report.fail(tag, f"missing explicit rule for {required}")

    # Root-level explicit rules catch-all cannot cover by directory semantics.
    for required in ("meson.options", "README.md", "CHANGELOG.md", "NOTICE"):
        if any(pattern in (required, "/" + required) for pattern, _ in rules):
            report.ok(tag, f"explicit rule for {required}")
        else:
            report.fail(tag, f"missing explicit rule for {required}")


def on_block(text):
    """Return the lines of the workflow's top-level `on` / `"on"` block."""
    lines = text.splitlines()
    start = None
    for index, line in enumerate(lines):
        if re.match(r'^"?on"?:\s*(?:#.*)?$', line):
            start = index + 1
            break
    if start is None:
        return None
    collected = []
    for line in lines[start:]:
        if line.strip() and not line.startswith((" ", "\t")):
            break
        if line.strip() and not line.lstrip().startswith("#"):
            # Keep indentation so callers can distinguish event names from
            # nested `workflow_dispatch.inputs` keys.
            collected.append(line)
    return collected


def check_self_hosted_triggers(report):
    tag = "P2 self-hosted triggers"
    for name in SELF_HOSTED_WORKFLOWS:
        rel = f".github/workflows/{name}"
        text = read(rel)
        if text is None:
            report.fail(tag, f"missing {rel}")
            continue
        block = on_block(text)
        if block is None:
            report.fail(tag, f"{rel}: no 'on' block")
            continue
        # Event keys share the smallest indentation in the `on` block;
        # `workflow_dispatch.inputs` keys are strictly deeper.
        key_lines = [(len(line) - len(line.lstrip(" ")), line.strip())
                     for line in block
                     if re.match(r"^\s*[A-Za-z_][\w-]*:\s*(?:#.*)?$", line)]
        if not key_lines:
            report.fail(tag, f"{rel}: no trigger keys in 'on' block")
            continue
        depth = min(indent for indent, _ in key_lines)
        triggers = [re.match(r"^([A-Za-z_][\w-]*):", text).group(1)
                    for indent, text in key_lines if indent == depth]
        forbidden = [t for t in ("push", "schedule", "pull_request",
                                 "workflow_call") if t in triggers]
        if triggers == ["workflow_dispatch"]:
            report.ok(tag, f"{rel}: workflow_dispatch only")
        else:
            report.fail(tag, f"{rel}: triggers must be workflow_dispatch only",
                        [f"triggers={triggers}", f"forbidden={forbidden}"])


def check_self_hosted_guards(report):
    tag = "P3 self-hosted guards"
    wf_dir = ROOT / ".github" / "workflows"
    paths = sorted(wf_dir.glob("*.yml")) if wf_dir.is_dir() else []
    if not paths:
        report.fail(tag, "no workflow files found")
        return

    checked = 0
    for path in paths:
        rel = path.relative_to(ROOT).as_posix()
        text = read(rel)
        if text is None:
            report.fail(tag, f"cannot read {rel}")
            continue
        lines = text.splitlines()
        job_name = None
        job_indent = 2
        job_body = []
        for index, line in enumerate(lines, 1):
            match = re.match(r"^  ([A-Za-z0-9_-]+):\s*(?:#.*)?$", line)
            if match:
                if job_name is not None:
                    _check_job_guard(report, tag, rel, job_name, job_body)
                    checked += 1
                job_name = match.group(1)
                job_indent = 2
                job_body = []
                continue
            if job_name is not None:
                if line.strip() and not line.startswith(" " * (job_indent + 1)):
                    _check_job_guard(report, tag, rel, job_name, job_body)
                    checked += 1
                    job_name = None
                    job_body = []
                else:
                    job_body.append((index, line))
        if job_name is not None:
            _check_job_guard(report, tag, rel, job_name, job_body)
            checked += 1
    report.ok(tag, f"{checked} job(s) checked across {len(paths)} workflow(s)")


def _check_job_guard(report, tag, rel, job_name, body):
    """A job is self-hosted if its `runs-on` mentions the self-hosted label."""
    joined = "\n".join(line for _, line in body)
    runs_on = [
        line for _, line in body
        if re.match(r"^\s+runs-on:", line) and SELF_HOSTED_LABEL in line
    ]
    if not runs_on:
        return
    ifs = [line.strip() for _, line in body if re.match(r"^\s+if:", line)]
    guards = [
        cond for cond in ifs
        if "github.event_name == 'workflow_dispatch'" in cond
        and "github.ref == 'refs/heads/main'" in cond
    ]
    if guards:
        report.ok(tag, f"{rel}:{job_name}: dispatch-on-main guard")
    else:
        report.fail(tag, f"{rel}:{job_name}: missing job-level guard",
                    [f"if={ifs or 'absent'}", f"expected: {GUARD}"])
    if "workflow_call" in joined:
        report.fail(tag, f"{rel}:{job_name}: unexpected workflow_call usage")


def check_forbidden_workflow_commands(report):
    tag = "P4 forbidden root argv"
    wf_dir = ROOT / ".github" / "workflows"
    paths = sorted(wf_dir.glob("*.yml")) if wf_dir.is_dir() else []
    findings = []
    for path in paths:
        rel = path.relative_to(ROOT).as_posix()
        for number, line in enumerate(read(rel).splitlines(), 1):
            code = line.lstrip()
            if code.startswith("#"):
                continue
            for label, pattern in FORBIDDEN_WORKFLOW:
                if pattern.search(code):
                    findings.append(f"{rel}:{number}: {label}: {line.strip()}")
    if findings:
        report.fail(tag, f"{len(findings)} forbidden command(s) in workflows",
                    findings)
    else:
        report.ok(tag, f"0 forbidden root commands in {len(paths)} workflow(s)")


def unquoted_heredoc_lines(text):
    """Yield (line_no, line) inside unquoted heredocs (expansion active)."""
    pending = None
    for number, line in enumerate(text.splitlines(), 1):
        if pending is not None:
            if line.strip() == pending:
                pending = None
            else:
                yield number, line
            continue
        match = re.search(r"<<-?\s*([A-Za-z_][A-Za-z0-9_]*)", line)
        if match:
            pending = match.group(1)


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
        and re.search(r"\bpull\s+\*", line)
    ]
    if pull_wild:
        report.fail(tag, "role generates 'pull *'",
                    [f"{rel}:{number}" for number in pull_wild])
    else:
        report.ok(tag, "no 'pull *' in role")

    bad_consts = []
    for number, line in unquoted_heredoc_lines(text):
        if line.lstrip().startswith("#"):
            continue
        for const in WRAPPER_CONSTANTS:
            # In an unquoted heredoc, '\$NAME' is a literal "$NAME" in the
            # generated script: the constant was NOT resolved at provisioning
            # time. '$NAME' (unescaped) is the desired expansion.
            if re.search(r"\\\$" + const + r"\b", line):
                bad_consts.append(f"{rel}:{number}: \\${const}: {line.strip()}")
    if bad_consts:
        report.fail(tag, "escaped constant in unquoted heredoc (0c67657)",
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

    if "/tmp/opencode" in text:
        lines = [
            f"{rel}:{number}"
            for number, line in enumerate(text.splitlines(), 1)
            if "/tmp/opencode" in line
        ]
        report.fail(tag, "leftover /tmp/opencode development path", lines)
    else:
        report.ok(tag, "no /tmp/opencode path")

    if 'STAGING_PARENT = "/opt/sessd/staging"' in text:
        report.ok(tag, "points at /opt/sessd/staging")
    else:
        report.fail(tag, 'must set STAGING_PARENT = "/opt/sessd/staging"')


def main():
    report = Report()
    for check in (
        check_codeowners,
        check_self_hosted_triggers,
        check_self_hosted_guards,
        check_forbidden_workflow_commands,
        check_systemd_vm_role,
        check_stage_validate,
    ):
        try:
            check(report)
        except Exception as error:  # keep the rest of the gate running
            report.fail(check.__name__,
                        f"unexpected {type(error).__name__}: {error}")
    return report.emit()


if __name__ == "__main__":
    sys.exit(main())
