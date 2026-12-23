#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Fail-closed verifier for a signed dist tarball (stdlib only, ASCII).

Verifies, in order, and stops at the first failing check:

  1. tarball exists, is a regular file, and its SHA-256 matches the
     single-exact-entry ``.sha256sum`` sidecar;
  2. detached GPG signature (``.sig``) is valid against the root-owned
     ``gpgv`` keyring (``gpgv --keyring <keyring> <sig> <tarball>``);
  3. optional root-owned ``keyring.json`` allowlist admits the exact
     ``(tag, sha256, recipe_ref)`` triple, with a pinned public-key
     fingerprint and tag regex;
  4. tar member policy on every member: regular file or directory only,
     no ``..``, no absolute path, no symlink/hardlink, no device/FIFO,
     no setuid/setgid/sticky bits, no ``.git`` metadata, no owner/group
     other than root (uid/gid 0), no duplicate member names.

Every verdict is printed as one JSON object on stdout (``ok`` true/false,
``checks`` list with ``name``/``ok``/``detail``, ``sha256``, ``tag``,
``recipe_ref``, ``errors``). Exit 0 only when all checks pass; exit 2 on any
failure or missing prerequisite. Never falls back to an unsigned or
unpinned artifact.

Typical use from the root-only importer::

    python3 tools/dev/verify-dist-artifact.py \
        --tarball /var/lib/sessd/inbox/<sha>/sessd-0.1.0.tar.gz \
        --sumfile /var/lib/sessd/inbox/<sha>/sessd-0.1.0.tar.gz.sha256sum \
        --sig /var/lib/sessd/inbox/<sha>/sessd-0.1.0.tar.gz.sig \
        --keyring /etc/sessd/keyring/release.gpg \
        --keyring-json /etc/sessd/keyring/keyring.json \
        --tag v0.1.0 --recipe-ref <sha256-or-git-sha> --json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
from pathlib import Path

CHECKSUM_RE = re.compile(r"^([0-9a-f]{64}) [ *](.+)$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
HEX_REF_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
DEFAULT_TAG_RE = r"^v[0-9]+\.[0-9]+\.[0-9]+$"
DENY_NAMES = frozenset({".git", ".gitmodules", ".gitignore", ".gitattributes", ".ssh", ".gnupg"})
MAX_TARBALL_BYTES = 512 * 1024 * 1024
MAX_MEMBERS = 100000
MAX_MEMBER_BYTES = 512 * 1024 * 1024


class VerifyError(Exception):
    """Any fail-closed verification violation."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def check_exact_file(path: Path, label: str, max_bytes: int = MAX_TARBALL_BYTES) -> None:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise VerifyError("%s missing or unreadable: %s" % (label, exc))
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise VerifyError("%s must be a single-link regular file" % label)
    if st.st_size <= 0 or st.st_size > max_bytes:
        raise VerifyError("%s has invalid size %d" % (label, st.st_size))
    if st.st_mode & 0o022:
        raise VerifyError("%s must not be group/world writable" % label)


def check_keyring_file(path: Path, label: str) -> None:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise VerifyError("%s missing or unreadable: %s" % (label, exc))
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise VerifyError("%s must be a single-link regular file" % label)
    if st.st_uid != 0 or st.st_gid != 0 or (st.st_mode & 0o022):
        raise VerifyError("%s must be root:root and not group/world writable "
                          "(run as root on a provisioned runner)" % label)


def verify_checksum(tarball: Path, sumfile: Path) -> str:
    check_exact_file(tarball, "tarball")
    check_exact_file(sumfile, "checksum sidecar", 64 * 1024)
    try:
        lines = sumfile.read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeError) as exc:
        raise VerifyError("cannot read checksum sidecar: %s" % exc)
    if len(lines) != 1:
        raise VerifyError("checksum sidecar must contain exactly one entry")
    match = CHECKSUM_RE.match(lines[0].strip())
    if not match:
        raise VerifyError("checksum sidecar has invalid format")
    expected, name = match.group(1), match.group(2)
    if name != tarball.name:
        raise VerifyError("checksum sidecar names '%s', expected '%s'" % (name, tarball.name))
    actual = sha256_file(tarball)
    if actual != expected:
        raise VerifyError("tarball SHA-256 mismatch: expected %s, got %s" % (expected, actual))
    return actual


def verify_gpg_signature(tarball: Path, sig: Path, keyring: Path,
                         keyring_json: Path | None) -> str:
    check_exact_file(sig, "signature", 1024 * 1024)
    check_keyring_file(keyring, "gpgv keyring")
    cmd = ["gpgv", "--keyring", str(keyring), "--status-fd", "1",
           str(sig), str(tarball)]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        raise VerifyError("gpgv failed to execute: %s" % exc)
    if proc.returncode != 0:
        raise VerifyError("gpgv rejected the detached signature")
    fpr = None
    for line in proc.stdout.splitlines():
        if line.startswith("[GNUPG:] VALIDSIG "):
            parts = line.split()
            if len(parts) >= 3:
                fpr = parts[2].upper()
                break
    if not fpr or not re.match(r"^[0-9A-F]{40,}$", fpr):
        raise VerifyError("gpgv did not report a valid signing fingerprint")
    if keyring_json is not None:
        policy = load_keyring_json(keyring_json)
        expected = policy.get("fingerprint")
        if not isinstance(expected, str) or not expected:
            raise VerifyError("keyring.json has no fingerprint")
        norm = expected.upper()
        if norm.startswith("0X"):
            norm = norm[2:]
        if not re.fullmatch(r"[0-9A-F]{40,}", norm):
            raise VerifyError("keyring.json fingerprint is not valid hex")
        if norm != fpr:
            raise VerifyError("signing fingerprint %s is not pinned in keyring.json" % fpr)
        return fpr
    return fpr


def load_keyring_json(path: Path) -> dict:
    check_keyring_file(path, "keyring.json")
    try:
        policy = json.loads(path.read_text(encoding="ascii"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise VerifyError("cannot parse keyring.json: %s" % exc)
    if not isinstance(policy, dict):
        raise VerifyError("keyring.json must be a JSON object")
    return policy


def verify_allowlist(keyring_json: Path, tag: str, sha256: str, recipe_ref: str) -> dict:
    policy = load_keyring_json(keyring_json)
    tag_re = policy.get("tag_regex", DEFAULT_TAG_RE)
    if not isinstance(tag_re, str):
        raise VerifyError("keyring.json tag_regex must be a string")
    if len(tag_re) > 128 or len(tag) > 64:
        raise VerifyError("keyring.json tag_regex or tag is too long")
    # Reject nested quantifiers that enable catastrophic backtracking.
    if re.search(r"\([^)]*[+*][^)]*\)\s*[+*]", tag_re):
        raise VerifyError("keyring.json tag_regex contains nested quantifiers")
    try:
        compiled = re.compile(tag_re)
    except re.error as exc:
        raise VerifyError("keyring.json tag_regex is invalid: %s" % exc)
    if not compiled.fullmatch(tag):
        raise VerifyError("tag '%s' does not match pinned tag_regex" % tag)
    if not HEX_REF_RE.fullmatch(recipe_ref):
        raise VerifyError("recipe_ref must be a hex commit SHA")
    pinned_recipe = policy.get("pinned_recipe_ref")
    if pinned_recipe is not None:
        if not isinstance(pinned_recipe, str) or pinned_recipe.lower() != recipe_ref.lower():
            raise VerifyError("recipe_ref does not match pinned_recipe_ref")
    entries = policy.get("pinned_artifacts")
    if not isinstance(entries, list) or not entries:
        raise VerifyError("keyring.json has no pinned_artifacts allowlist")
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if (entry.get("tag") == tag and entry.get("sha256") == sha256
                and isinstance(entry.get("recipe_ref"), str)
                and entry["recipe_ref"].lower() == recipe_ref.lower()):
            return {"fingerprint": policy.get("fingerprint"),
                    "tag_regex": tag_re,
                    "pinned_recipe_ref": pinned_recipe}
    raise VerifyError("(tag, sha256, recipe_ref) is not in the keyring.json allowlist")


def verify_tar_members(tarball: Path) -> int:
    try:
        with tarfile.open(tarball, "r:gz") as archive:
            members = archive.getmembers()
    except (OSError, tarfile.TarError, EOFError) as exc:
        raise VerifyError("tarball cannot be read as gzip tar: %s" % exc)
    if not members:
        raise VerifyError("tarball has no members")
    if len(members) > MAX_MEMBERS:
        raise VerifyError("tarball exceeds member limit")
    seen = set()
    for member in members:
        name = member.name
        if not name or name.startswith("/") or name.startswith("\\"):
            raise VerifyError("absolute tar member path: %s" % name)
        parts = name.rstrip("/").split("/")
        if ".." in parts or any(part in DENY_NAMES or part.startswith(".git") for part in parts):
            raise VerifyError("forbidden tar member path: %s" % name)
        if name in seen:
            raise VerifyError("duplicate tar member: %s" % name)
        seen.add(name)
        if not (member.isfile() or member.isdir()):
            raise VerifyError("non-regular tar member (link/device/fifo): %s" % name)
        if member.issym() or member.islnk() or member.isdev() or member.isfifo():
            raise VerifyError("link/special tar member: %s" % name)
        if member.mode & 0o7000:
            raise VerifyError("setuid/setgid/sticky tar member: %s" % name)
        if member.uid != 0 or member.gid != 0:
            raise VerifyError("non-root owner in tar member: %s" % name)
        if member.isfile() and (member.size < 0 or member.size > MAX_MEMBER_BYTES):
            raise VerifyError("invalid tar member size: %s" % name)
        if member.isfile() and (member.mode & 0o022):
            raise VerifyError("group/world writable tar member: %s" % name)
    file_members = set()
    for member in members:
        if member.isfile():
            file_members.add(member.name.rstrip("/"))
    for member in members:
        parts = member.name.rstrip("/").split("/")
        for i in range(1, len(parts)):
            if "/".join(parts[:i]) in file_members:
                raise VerifyError("tar member under a file path: %s" % member.name)
    return len(members)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Fail-closed verifier for a signed dist tarball."
    )
    parser.add_argument("--tarball", required=True, help="dist tarball path")
    parser.add_argument("--sumfile", required=True, help="sha256sum sidecar path")
    parser.add_argument("--sig", required=True, help="detached GPG signature path")
    parser.add_argument("--keyring", required=True, help="root-owned gpgv keyring")
    parser.add_argument("--keyring-json", help="root-owned keyring.json allowlist")
    parser.add_argument("--tag", help="release tag (required with --keyring-json)")
    parser.add_argument("--recipe-ref", help="pinned recipe commit SHA (required with --keyring-json)")
    parser.add_argument("--json", action="store_true", help="emit JSON verdict (default)")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    checks = []
    errors = []
    sha256 = None
    fpr = None
    allowlist = None
    members = None
    tarball = Path(args.tarball)
    sumfile = Path(args.sumfile)
    sig = Path(args.sig)
    keyring = Path(args.keyring)
    keyring_json = Path(args.keyring_json) if args.keyring_json else None

    def run_check(name, fn):
        nonlocal sha256, fpr, allowlist, members
        try:
            result = fn()
            checks.append({"name": name, "ok": True, "detail": "ok"})
            return result
        except VerifyError as exc:
            reason = str(exc)
            checks.append({"name": name, "ok": False, "detail": reason})
            errors.append("%s: %s" % (name, reason))
            return None

    def do_checksum():
        nonlocal sha256
        sha256 = verify_checksum(tarball, sumfile)
        if keyring_json is not None:
            # Verify the allowlist hash before invoking gpgv: the pinned digest
            # is the authorization anchor, not just a post-signature check.
            if not args.tag or not args.recipe_ref:
                raise VerifyError("--tag and --recipe-ref are required with --keyring-json")
            verify_allowlist(keyring_json, args.tag, sha256, args.recipe_ref)
        return sha256

    def do_gpg():
        nonlocal fpr
        fpr = verify_gpg_signature(tarball, sig, keyring, keyring_json)
        return fpr

    def do_allowlist():
        nonlocal allowlist
        if keyring_json is None:
            raise VerifyError("--keyring-json is required for allowlist enforcement")
        if not args.tag or not args.recipe_ref:
            raise VerifyError("--tag and --recipe-ref are required with --keyring-json")
        allowlist = verify_allowlist(keyring_json, args.tag, sha256, args.recipe_ref)
        return allowlist

    def do_members():
        nonlocal members
        members = verify_tar_members(tarball)
        return members

    if run_check("checksum", do_checksum) is None:
        errors.append("aborted: checksum failed; refusing to run downstream checks")
    elif run_check("gpgv", do_gpg) is None:
        errors.append("aborted: gpgv failed; refusing to run downstream checks")
    elif run_check("allowlist", do_allowlist) is None:
        errors.append("aborted: allowlist failed; refusing to run downstream checks")
    else:
        run_check("tar_members", do_members)

    report = {
        "tool": "verify-dist-artifact",
        "ok": not errors,
        "checks": checks,
        "sha256": sha256,
        "fingerprint": fpr,
        "tag": args.tag,
        "recipe_ref": args.recipe_ref,
        "tar_members": members,
        "allowlist": allowlist,
        "errors": errors,
    }
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        for item in checks:
            print("%s %s: %s" % ("PASS" if item["ok"] else "FAIL",
                                 item["name"], item["detail"]))
        if errors:
            for err in errors:
                print("ERROR: %s" % err, file=sys.stderr)
    return 0 if not errors else 2


if __name__ == "__main__":
    sys.exit(main())
