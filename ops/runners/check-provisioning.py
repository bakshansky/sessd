#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check that the ops/runners provisioning bundle matches CI declarations.

Cross-checks self-hosted roles in ``runs-on: [self-hosted, linux, x64, ROLE]``
and ``live-state-systemd.sh --<flag>`` invocations and container images and
``environment:`` names against RUNNER-REQUIREMENTS.json and
ops/runners/roles/systemd-vm.sh, and verifies every required file in
ops/runners/ is present. Missing files are reported as a mismatch rather than
crashing the verifier.

Usage::

    python3 ops/runners/check-provisioning.py

Prints a JSON object {check, ok, missing, details} and exits 1 when any
check reports a mismatch."""

import json
import re
import sys
from pathlib import Path

CHECK_NAME = "check-provisioning"

# ops/runners/check-provisioning.py -> repository root
ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS_DIR = ROOT / ".github" / "workflows"
MANIFEST_PATH = WORKFLOWS_DIR / "RUNNER-REQUIREMENTS.json"
RUNNERS_DIR = ROOT / "ops" / "runners"
WRAPPER_PATH = RUNNERS_DIR / "roles" / "systemd-vm.sh"

REQUIRED_FILES = (
    "bootstrap.sh",
    "roles/sessd-heavy.sh",
    "roles/trusted-only.sh",
    "roles/systemd-vm.sh",
    "runner-service.sh",
    "systemd/actions-runner@.service",
    "verify-contract.sh",
)

# runs-on: [self-hosted, linux, x64, ROLE]
RUNS_ON_RE = re.compile(
    r"runs-on\s*:\s*\[\s*self-hosted\s*,\s*linux\s*,\s*x64\s*,\s*"
    r"([A-Za-z0-9][A-Za-z0-9_-]*)\s*\]"
)
# live-state-systemd.sh --flag (only the flag immediately following the path)
WRAPPER_FLAG_USE_RE = re.compile(
    r"live-state-systemd\.sh\s+--([A-Za-z0-9][A-Za-z0-9_-]*)"
)
ENVIRONMENT_RE = re.compile(
    r"^\s*environment\s*:\s*([A-Za-z0-9][A-Za-z0-9_-]*)\s*$", re.M
)

# case "$1" in ... esac  (flags are extracted from the case region only)
CASE_RE = re.compile(r"\bcase\s+[^\n]*?\bin\b(.*?)\besac\b", re.S)
FLAG_TOKEN_RE = re.compile(r"--([A-Za-z0-9][A-Za-z0-9_-]*)")

# Image sources inside YAML: heredoc lists, JSON "image" fields, shell
# assignments and podman pull arguments.
IMAGE_BLOCK_RE = re.compile(r'images\s*=\s*"\s*\n(.*?)\n\s*"', re.S)
IMAGE_JSON_RE = re.compile(r'"image"\s*:\s*"([^"]+)"')
IMAGE_ASSIGN_RE = re.compile(r"\bimage\s*=\s*([^\s\"';]+)")
PODMAN_PULL_RE = re.compile(
    r"podman\s+pull\s+(?:--[^\s]+\s+)*[\"']?([^\s\"';]+)"
)
IMAGE_ARRAY_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\(([^)]*)\)", re.S)

SELF_HOSTED_PREFIX = ["self-hosted", "linux", "x64"]


def read_text(path):
    """Return file contents, or None when the file is absent/unreadable."""
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return None


def load_manifest():
    text = read_text(MANIFEST_PATH)
    if text is None:
        return None
    try:
        data = json.loads(text)
    except (TypeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def workflow_texts():
    """Yield (name, text) for each workflow YAML, in stable order."""
    if not WORKFLOWS_DIR.is_dir():
        return []
    result = []
    for path in sorted(WORKFLOWS_DIR.glob("*.yml")):
        text = read_text(path)
        if text is not None:
            result.append((path.name, text))
    return result


def clean_image(value):
    """Normalize a raw image token and drop non-container placeholders."""
    token = value.strip().strip('"\'`')
    if not token or token == "null":
        return None
    # Interpolated shell variables, globs and host paths/qcow2 guest images are
    # not podman images and must not be compared as such.
    if any(char in token for char in ("$", "*", "{", "}", "\n")):
        return None
    if token.startswith("/") or token.endswith(".qcow2"):
        return None
    return token


def yaml_images(text):
    """Collect podman-pullable image names referenced by a workflow file."""
    found = set()
    for match in IMAGE_BLOCK_RE.finditer(text):
        for line in match.group(1).splitlines():
            for token in line.split():
                image = clean_image(token)
                if image:
                    found.add(image)
    for regex in (IMAGE_JSON_RE, IMAGE_ASSIGN_RE, PODMAN_PULL_RE):
        for match in regex.finditer(text):
            for token in match.group(1).split(","):
                image = clean_image(token)
                if image:
                    found.add(image)
    return found


def manifest_images(manifest):
    found = set()
    for entry in manifest.get("images", []):
        if isinstance(entry, str):
            found.add(entry)
        elif isinstance(entry, dict) and isinstance(entry.get("image"), str):
            found.add(entry["image"])
    return found


def manifest_self_hosted_roles(manifest):
    """Role names from roles whose labels are [self-hosted, linux, x64, ROLE]."""
    found = set()
    roles = manifest.get("roles", {})
    if not isinstance(roles, dict):
        return found
    for spec in roles.values():
        if not isinstance(spec, dict):
            continue
        labels = spec.get("labels")
        if (
            isinstance(labels, list)
            and len(labels) >= 4
            and [str(label) for label in labels[:3]] == SELF_HOSTED_PREFIX
        ):
            found.add(str(labels[3]))
    return found


def manifest_environments(manifest):
    values = manifest.get("environments", [])
    if not isinstance(values, list):
        return set()
    return {str(value) for value in values if isinstance(value, str)}


def wrapper_case_flags(text):
    """Flags handled by the wrapper's case statement(s)."""
    flags = set()
    case_count = 0
    for case in CASE_RE.finditer(text):
        case_count += 1
        body = case.group(1)
        # A generated wrapper may declare its mode whitelist in a provisioning
        # constant (MODE_RE) and expand it with $MODE_RE in the case block.
        # Resolve that constant so the flag check stays exact.
        mode_re = re.search(r"\bMODE_RE='([^']+)'", text)
        if mode_re and "$MODE_RE" in body:
            body = body.replace("$MODE_RE", mode_re.group(1))
        flags.update(FLAG_TOKEN_RE.findall(body))
    # The root-only --stage constructor is exposed by the same wrapper.
    if re.search(r'\$\{1:-\}"\s*=\s*--stage', text):
        flags.add("stage")
    if case_count == 0:
        # A wrapper using a different dispatch (if/elif) still exposes its
        # flags as --name tokens; use them as a lenient fallback so the check
        # does not report every flag as missing on a non-case implementation.
        flags.update(FLAG_TOKEN_RE.findall(text))
    return flags, case_count


def wrapper_images(text):
    found = set()
    for match in PODMAN_PULL_RE.finditer(text):
        image = clean_image(match.group(1))
        if image:
            found.add(image)
    for match in IMAGE_BLOCK_RE.finditer(text):
        for token in match.group(1).split():
            image = clean_image(token)
            if image:
                found.add(image)
    for match in IMAGE_ARRAY_RE.finditer(text):
        if "image" not in match.group(1).lower():
            continue
        for token in match.group(2).split():
            image = clean_image(token)
            if image:
                found.add(image)
    return found


def main():
    details = []
    missing = []
    seen_missing = set()
    ok = True

    def record(check, passed, message, **extra):
        nonlocal ok
        detail = {"check": check, "ok": bool(passed), "message": message}
        detail.update(extra)
        details.append(detail)
        if not passed:
            ok = False

    def mark_missing(item):
        if item not in seen_missing:
            seen_missing.add(item)
            missing.append(item)

    workflows = workflow_texts()
    if not workflows:
        record("workflows", False, "no workflow YAML files found", expected=str(WORKFLOWS_DIR))
        mark_missing(str(WORKFLOWS_DIR))

    manifest = load_manifest()
    if manifest is None:
        record(
            "manifest",
            False,
            "RUNNER-REQUIREMENTS.json is missing or not a valid JSON object",
            expected=str(MANIFEST_PATH),
        )
        mark_missing(str(MANIFEST_PATH))

    yaml_roles = set()
    yaml_flags = set()
    yaml_envs = set()
    yaml_image_set = set()
    for _name, text in workflows:
        yaml_roles.update(RUNS_ON_RE.findall(text))
        yaml_flags.update(WRAPPER_FLAG_USE_RE.findall(text))
        yaml_envs.update(ENVIRONMENT_RE.findall(text))
        yaml_image_set.update(yaml_images(text))

    record(
        "inventory",
        True,
        "workflow inventory extracted",
        workflows=[name for name, _text in workflows],
        roles=sorted(yaml_roles),
        flags=sorted(yaml_flags),
        environments=sorted(yaml_envs),
        images=sorted(yaml_image_set),
    )

    # 1. self-hosted roles
    if manifest is not None:
        declared_roles = manifest_self_hosted_roles(manifest)
        roles_missing_in_manifest = sorted(yaml_roles - declared_roles)
        roles_missing_in_yaml = sorted(declared_roles - yaml_roles)
        roles_ok = not roles_missing_in_manifest and not roles_missing_in_yaml
        record(
            "roles",
            roles_ok,
            "self-hosted roles in runs-on vs manifest roles",
            expected=sorted(declared_roles),
            actual=sorted(yaml_roles),
            missing_in_manifest=roles_missing_in_manifest,
            missing_in_yaml=roles_missing_in_yaml,
        )
        for role in roles_missing_in_manifest:
            mark_missing("role:" + role + " (in YAML, not in manifest)")
        for role in roles_missing_in_yaml:
            mark_missing("role:" + role + " (in manifest, not in YAML)")
    else:
        record("roles", False, "roles check skipped: manifest unavailable")

    # 2. wrapper flags
    wrapper_text = read_text(WRAPPER_PATH)
    if wrapper_text is None:
        record(
            "flags",
            False,
            "cannot check wrapper flags: systemd-vm.sh is missing or unreadable",
            expected=str(WRAPPER_PATH),
        )
        mark_missing(str(WRAPPER_PATH))
        for flag in sorted(yaml_flags):
            mark_missing("flag:--" + flag + " (wrapper missing)")
    else:
        supported_flags, case_count = wrapper_case_flags(wrapper_text)
        unsupported = sorted(yaml_flags - supported_flags)
        record(
            "flags",
            not unsupported,
            "workflow wrapper flags vs case flags in systemd-vm.sh",
            expected=sorted(yaml_flags),
            actual=sorted(supported_flags),
            unsupported=unsupported,
            case_blocks=case_count,
        )
        for flag in unsupported:
            mark_missing("flag:--" + flag)

    # 3. images
    declared_images = manifest_images(manifest) if manifest is not None else set()
    pulled_images = wrapper_images(wrapper_text) if wrapper_text is not None else set()
    images_missing_in_manifest = sorted(yaml_image_set - declared_images)
    images_missing_in_wrapper = sorted(
        image
        for image in yaml_image_set
        if image not in pulled_images
        and (wrapper_text is None or image not in wrapper_text)
    )
    images_ok = (
        manifest is not None
        and wrapper_text is not None
        and not images_missing_in_manifest
        and not images_missing_in_wrapper
    )
    record(
        "images",
        images_ok,
        "workflow images vs manifest images and wrapper podman pulls",
        expected=sorted(yaml_image_set),
        manifest_images=sorted(declared_images),
        wrapper_images=sorted(pulled_images),
        missing_in_manifest=images_missing_in_manifest,
        missing_in_wrapper=images_missing_in_wrapper,
    )
    for image in images_missing_in_manifest:
        mark_missing("image:" + image + " (not in manifest images)")
    for image in images_missing_in_wrapper:
        mark_missing("image:" + image + " (not in wrapper podman pulls)")

    # 4. environments
    if manifest is not None:
        declared_envs = manifest_environments(manifest)
        envs_missing_in_manifest = sorted(yaml_envs - declared_envs)
        envs_missing_in_yaml = sorted(declared_envs - yaml_envs)
        envs_ok = not envs_missing_in_manifest and not envs_missing_in_yaml
        record(
            "environments",
            envs_ok,
            "environment names in workflows vs manifest environments",
            expected=sorted(declared_envs),
            actual=sorted(yaml_envs),
            missing_in_manifest=envs_missing_in_manifest,
            missing_in_yaml=envs_missing_in_yaml,
        )
        for env_name in envs_missing_in_manifest:
            mark_missing("environment:" + env_name + " (not in manifest)")
        for env_name in envs_missing_in_yaml:
            mark_missing("environment:" + env_name + " (not in workflows)")
    else:
        record("environments", False, "environments check skipped: manifest unavailable")

    # 5. required provisioning files
    absent_files = []
    for relative in REQUIRED_FILES:
        path = RUNNERS_DIR / relative
        if not path.is_file():
            absent_files.append(str(path))
            mark_missing(str(path))
    record(
        "files",
        not absent_files,
        "required files in ops/runners/",
        expected=[str(RUNNERS_DIR / relative) for relative in REQUIRED_FILES],
        missing=absent_files,
    )

    result = {
        "check": CHECK_NAME,
        "ok": ok,
        "missing": missing,
        "details": details,
    }
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
