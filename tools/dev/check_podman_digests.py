#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Emit and check digest-pinned podman images for the systemd-vm runner.

The authoritative sources are:

  * ``PODMAN_IMAGES`` in ``ops/runners/roles/systemd-vm.sh``
  * the ``images=`` heredoc of ``pre-pull-images`` in ``.github/workflows/distro.yml``
  * ``images`` and ``sudoers_rules`` in ``.github/workflows/RUNNER-REQUIREMENTS.json``

An image entry is either a mutable tag REFERENCE (until infra publishes the
exact digests) or ``REFERENCE@sha256:<64 lowercase hex>``. Podman accepts both
forms of ``podman pull``; the digest form pins the exact manifest regardless of
subsequent tag moves. The sudoers rule pins the argv regex over the exact
entries, so every ``:`` (including ``@sha256:``) must be escaped as ``\\:`` and
regex metacharacters (``.``, ``+``, ``*``, ``?``, ``(``, ``)``, ``^``, ``$``,
``|``, ``\\``) must be escaped too: ``[.]`` for dots, ``\\<char>`` for the rest.

Modes:

  emit    On a provisioned systemd-vm (root podman store), run
          ``podman inspect --format '{{.Digest}}' <reference>`` for every
          PODMAN_IMAGES entry and print the ready-to-paste pinned image list,
          matrix-manifest "image"/"distro" pairs, and sudoers regex/rule.
          ``--from-digests FILE`` builds the same output from a simple
          ``REFERENCE <digest>`` (or ``REFERENCE@sha256:<digest>``) file
          instead of calling podman, so the emit path is testable offline.
  check   Verify that PODMAN_IMAGES, distro.yml pre-pull-images and
          RUNNER-REQUIREMENTS.json agree on the exact same ordered list, that
          the sudoers regex matches exactly those entries (and no extra argv),
          and that any digest present has the exact ``@sha256:<64 hex>`` shape.
          ``--require-digests`` additionally requires every entry to be pinned.

Usage::

    python3 tools/dev/check_podman_digests.py check
    python3 tools/dev/check_podman_digests.py emit --from-digests digests.txt
    python3 tools/dev/check_podman_digests.py emit --sudo-user git --podman-bin /usr/bin/podman

Prints a JSON report on stdout; exit 0 on success, 1 on mismatch.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ROLE_SCRIPT = ROOT / "ops" / "runners" / "roles" / "systemd-vm.sh"
DISTRO_YAML = ROOT / ".github" / "workflows" / "distro.yml"
MANIFEST_JSON = ROOT / ".github" / "workflows" / "RUNNER-REQUIREMENTS.json"

DIGEST_RE = re.compile(r"@sha256:([0-9a-f]{64})$")
IMAGE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@:-]*$")
PULL_RULE_RE = re.compile(
    r'^(?P<user>[A-Za-z0-9_.-]+) ALL=\(root\) NOPASSWD: '
    r'(?P<bin>\S+) pull "(?P<regex>\^\((?P<body>.*)\)\$)"$'
)
PODMAN_IMAGES_RE = re.compile(
    r"^readonly PODMAN_IMAGES=\((?P<body>[^)]*)\)", re.M | re.S
)
PULL_IMAGES_RE = re.compile(
    r'images="\s*\n(?P<body>.*?)\n\s*"', re.S
)
MATRIX_MANIFEST_RE = re.compile(
    r'"distro": "(?P<distro>[^"]+)",\s*\n\s*"image": "(?P<image>[^"]+)"'
)


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise RuntimeError(f"cannot read {path}: {exc}") from exc


def split_ref(entry: str) -> tuple[str, str | None]:
    """Return (reference, digest_or_None) for a tag or digest-pinned entry."""
    match = DIGEST_RE.search(entry)
    if match:
        return entry[: match.start()], match.group(1)
    if "@" in entry:
        return entry, None
    return entry, None


def validate_entry(entry: str, where: str) -> str | None:
    if not IMAGE_TOKEN_RE.fullmatch(entry):
        return f"{where}: invalid image reference {entry!r}"
    ref, digest = split_ref(entry)
    if not ref or ("@" in entry and digest is None):
        return f"{where}: malformed digest pin {entry!r} (expected @sha256:<64 lowercase hex>)"
    return None


def escape_sudoers_regex(image: str) -> str:
    """Escape one image ref for a sudoers C-quoted POSIX ERE argv regex."""
    out: list[str] = []
    for ch in image:
        if ch == ":":
            # sudoers rejects an unescaped ':' inside a C-quoted regex arg.
            out.append(r"\:")
        elif ch == ".":
            out.append("[.]")
        elif ch in "+*?()^$|\\":
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def podman_images_regex(images: list[str]) -> str:
    return "|".join(escape_sudoers_regex(image) for image in images)


def sudoers_pull_rule(images: list[str], sudo_user: str, podman_bin: str) -> str:
    return (
        f'{sudo_user} ALL=(root) NOPASSWD: {podman_bin} pull '
        f'"^({podman_images_regex(images)})$"'
    )


def role_images(text: str) -> list[str]:
    match = PODMAN_IMAGES_RE.search(text)
    if match is None:
        raise RuntimeError("cannot find readonly PODMAN_IMAGES=(...) in systemd-vm.sh")
    return shlex.split(match.group("body").replace("\n", " "))


def distro_pull_images(text: str) -> list[str]:
    match = PULL_IMAGES_RE.search(text)
    if match is None:
        raise RuntimeError("cannot find pre-pull-images images= heredoc in distro.yml")
    return match.group("body").split()


def manifest_images(manifest: dict) -> list[str]:
    images = manifest.get("images", [])
    if not isinstance(images, list):
        raise RuntimeError("RUNNER-REQUIREMENTS.json images is not a list")
    out: list[str] = []
    for entry in images:
        if isinstance(entry, str) and not entry.startswith("/"):
            out.append(entry)
        elif isinstance(entry, dict) and entry.get("pulled") is not False:
            value = entry.get("image")
            if isinstance(value, str) and not value.startswith("/"):
                out.append(value)
    return out


def manifest_pull_rule(manifest: dict) -> str | None:
    rules = manifest.get("sudoers_rules", [])
    if not isinstance(rules, list):
        return None
    for rule in rules:
        if isinstance(rule, str) and "podman pull" in rule:
            return rule
    return None


def matrix_image_pairs(text: str) -> list[tuple[str, str]]:
    return [(m.group("distro"), m.group("image")) for m in MATRIX_MANIFEST_RE.finditer(text)]


def check(require_digests: bool = False) -> dict:
    errors: list[str] = []
    role_text = read_text(ROLE_SCRIPT)
    distro_text = read_text(DISTRO_YAML)
    manifest = json.loads(read_text(MANIFEST_JSON))

    role = role_images(role_text)
    distro = distro_pull_images(distro_text)
    manifest_list = manifest_images(manifest)
    rule = manifest_pull_rule(manifest)

    for label, entries in (("PODMAN_IMAGES", role),
                           ("distro.yml pre-pull-images", distro),
                           ("RUNNER-REQUIREMENTS.json images", manifest_list)):
        for entry in entries:
            err = validate_entry(entry, label)
            if err:
                errors.append(err)

    if role != distro:
        errors.append(f"PODMAN_IMAGES != distro.yml pre-pull-images: {role} vs {distro}")
    if role != manifest_list:
        errors.append(f"PODMAN_IMAGES != RUNNER-REQUIREMENTS.json images: {role} vs {manifest_list}")

    if require_digests:
        for entry in role:
            if not DIGEST_RE.search(entry):
                errors.append(f"not digest-pinned: {entry}")

    # Compare against the exact regex derived from the role list, not a
    # substring search, so a broadened or loosened regex is rejected.
    expected_body = podman_images_regex(role)
    expected_regex = "^(" + expected_body + ")$"
    expected_rule = sudoers_pull_rule(role, "git", "/usr/bin/podman")
    if rule is None:
        errors.append("RUNNER-REQUIREMENTS.json sudoers_rules has no podman pull rule")
    else:
        match = PULL_RULE_RE.fullmatch(rule)
        if match is None:
            errors.append(f"unexpected podman pull rule shape: {rule!r}")
        elif match.group("regex") != expected_regex:
            errors.append(
                f"sudoers regex mismatch: expected {expected_regex!r}, got {match.group('regex')!r}"
            )
        elif match.group("body") != expected_body:
            errors.append("sudoers regex does not match PODMAN_IMAGES exactly")

    # The generated sudoers rule must stay derived from podman_images_regex()
    # rather than a hardcoded alternative list; the exact regex is checked above.
    if 'pull \\"^($(podman_images_regex))$\\""' not in role_text:
        errors.append("systemd-vm.sh install_sudoers() no longer generates the pinned pull rule")

    # distro-manifest.json container entries must carry the same pinned image
    # strings (the final entry is the aarch64 qcow2 guest path, not a podman image).
    pairs = matrix_image_pairs(distro_text)
    pair_images = [image for _distro, image in pairs if not image.startswith("/")]
    if pair_images != role:
        errors.append(f"distro.yml matrix-manifest image list != PODMAN_IMAGES: {pair_images} vs {role}")

    pinned = sum(1 for entry in role if DIGEST_RE.search(entry))
    return {
        "tool": "check_podman_digests",
        "mode": "check",
        "ok": not errors,
        "images": role,
        "pinned": pinned,
        "total": len(role),
        "require_digests": require_digests,
        "sudoers_regex": expected_regex,
        "sudoers_pull_rule": expected_rule,
        "errors": errors,
    }


def inspect_digest(reference: str) -> str:
    """Read the local manifest digest via podman inspect (root store)."""
    try:
        proc = subprocess.run(
            ["podman", "inspect", "--format", "{{.Digest}}", reference],
            capture_output=True, text=True, timeout=60, check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"podman inspect failed for {reference}: {exc}") from exc
    digest = proc.stdout.strip().splitlines()[0] if proc.stdout.strip() else ""
    # podman inspect returns "sha256:<hex>" (or "@sha256:<hex>" on some
    # versions); normalize to the bare 64-hex digest expected by callers.
    normalized = digest.lstrip("@")
    if normalized.startswith("sha256:"):
        normalized = normalized[len("sha256:"):]
    if proc.returncode != 0 or not re.fullmatch(r"[0-9a-f]{64}", normalized):
        raise RuntimeError(
            f"podman inspect --format '{{{{.Digest}}}}' {reference} returned "
            f"{digest!r}: {proc.stderr.strip()}"
        )
    return normalized


def load_digest_file(path: Path) -> dict[str, str]:
    """Parse 'REFERENCE <digest>' or 'REFERENCE@sha256:<digest>' lines."""
    out: dict[str, str] = {}
    for number, raw in enumerate(read_text(path).splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) == 1:
            ref, digest = split_ref(parts[0])
            if digest is None:
                raise RuntimeError(f"{path}:{number}: missing @sha256:<64 hex> digest for {parts[0]}")
        elif len(parts) == 2:
            ref = parts[0]
            candidate = parts[1].lstrip("@")
            if not candidate.startswith("sha256:"):
                candidate = "sha256:" + candidate
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", candidate):
                raise RuntimeError(f"{path}:{number}: invalid digest {parts[1]!r}")
            digest = candidate[len("sha256:"):]
        else:
            raise RuntimeError(f"{path}:{number}: expected 'REFERENCE <digest>'")
        out[ref] = digest
    return out


def emit(from_digests: Path | None, sudo_user: str, podman_bin: str) -> dict:
    role = role_images(read_text(ROLE_SCRIPT))
    provided = load_digest_file(from_digests) if from_digests else None
    pinned: list[str] = []
    errors: list[str] = []
    for entry in role:
        ref, existing = split_ref(entry)
        if provided is not None:
            digest = provided.get(ref) or provided.get(entry)
            if digest is None:
                errors.append(f"no digest supplied for {ref}")
                continue
        elif existing:
            digest = existing
        else:
            try:
                digest = inspect_digest(ref).lstrip("@")
            except RuntimeError as exc:
                errors.append(str(exc))
                continue
        pinned.append(f"{ref}@sha256:{digest}")
    report = {
        "tool": "check_podman_digests",
        "mode": "emit",
        "ok": not errors,
        "images": pinned,
        "pinned": len(pinned),
        "total": len(role),
        "sudoers_regex": "^(" + podman_images_regex(pinned) + ")$",
        "sudoers_pull_rule": sudoers_pull_rule(pinned, sudo_user, podman_bin),
        "errors": errors,
    }
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("check", "emit"),
                        help="check source sync, or emit digest-pinned entries")
    parser.add_argument("--from-digests", type=Path, default=None,
                        help="emit: read 'REFERENCE <digest>' lines instead of calling podman")
    parser.add_argument("--require-digests", action="store_true",
                        help="check: fail while any entry is still a mutable tag")
    parser.add_argument("--sudo-user", default="git",
                        help="emit: sudoers user (default: git)")
    parser.add_argument("--podman-bin", default="/usr/bin/podman",
                        help="emit: sudoers podman binary path (default: /usr/bin/podman)")
    args = parser.parse_args(argv)

    if args.mode == "emit" and args.require_digests:
        parser.error("--require-digests applies to check mode only")

    try:
        report = (check(args.require_digests) if args.mode == "check"
                  else emit(args.from_digests, args.sudo_user, args.podman_bin))
    except (RuntimeError, ValueError, json.JSONDecodeError) as exc:
        print(json.dumps({
            "tool": "check_podman_digests", "mode": args.mode,
            "ok": False, "errors": [str(exc)],
        }, indent=2, sort_keys=True))
        return 1

    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
