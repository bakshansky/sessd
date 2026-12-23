#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Fail-closed validator for a root-owned staging directory.

Run by the generated /usr/local/bin/live-state-systemd.sh before any root
dispatch. Verifies:

  * euid == 0, single-component stage id under /opt/sessd/staging;
  * no symlink in any path component; 0700 root:root on parent and stage;
  * every entry under stage is a regular file or directory, root:root,
    st_nlink == 1, no group/other write, no setuid/setgid/sticky;
  * no .git metadata, no hardlinks, no symlinks;
  * receipt.json exists, verified == True, and its SHA-256 manifest matches
    the current byte content of every staged file (exact set, no extras).

Exits 2 on any violation, 0 on success. Prints the canonical stage path.
"""

import hashlib
import json
import os
import stat
import sys

STAGING_PARENT = "/tmp/opencode/a56-stage-root"
ID_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")
DENY_NAMES = frozenset({".git", ".gitmodules", ".gitattributes", ".gitignore", ".ssh", ".gnupg"})


class ValidateError(Exception):
    pass


def _open_dir(path):
    if not path.startswith("/"):
        raise ValidateError("path must be absolute")
    parts = [p for p in path.split("/") if p]
    if not parts or ".." in parts:
        raise ValidateError("invalid path: %s" % path)
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in parts:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                          | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return fd
    except BaseException:
        os.close(fd)
        raise


def main(argv=None):
    if argv is None:
        argv = sys.argv
    if len(argv) != 2:
        print("usage: stage_validate.py STAGE_DIR", file=sys.stderr)
        return 2
    stage = argv[1]
    try:
        if os.geteuid() != 0:
            raise ValidateError("must run as root")
        parent, _, stage_id = stage.rpartition("/")
        if parent != STAGING_PARENT or not stage_id or stage_id in (".", "..") \
                or any(c not in ID_CHARS for c in stage_id):
            raise ValidateError("stage must be a single component under %s" % STAGING_PARENT)
        pfd = _open_dir(parent)
        try:
            st = os.fstat(pfd)
            if st.st_uid != 0 or st.st_gid != 0 or (st.st_mode & 0o777) != 0o700:
                raise ValidateError("staging parent must be 0700 root:root")
            try:
                sfd = os.open(stage_id, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                              | os.O_CLOEXEC, dir_fd=pfd)
            except OSError as exc:
                raise ValidateError("cannot open stage directory: %s" % exc)
        finally:
            os.close(pfd)
        try:
            st = os.fstat(sfd)
            if st.st_uid != 0 or st.st_gid != 0 or (st.st_mode & 0o777) != 0o700:
                raise ValidateError("stage must be 0700 root:root")
            for sub in ("src", "build", "receipt.json"):
                try:
                    os.lstat(sub, dir_fd=sfd)
                except FileNotFoundError:
                    raise ValidateError("missing required stage entry: %s" % sub)
            rfd = os.open("receipt.json", os.O_RDONLY | os.O_NOFOLLOW
                          | os.O_CLOEXEC, dir_fd=sfd)
            try:
                rst = os.fstat(rfd)
                if not stat.S_ISREG(rst.st_mode) or rst.st_nlink != 1 \
                        or rst.st_uid != 0 or rst.st_gid != 0 or (rst.st_mode & 0o022):
                    raise ValidateError("receipt.json violates ownership/link/mode invariants")
                with os.fdopen(rfd, "rb", closefd=False) as f:
                    receipt = json.load(f)
            finally:
                os.close(rfd)
        finally:
            os.close(sfd)

        if not isinstance(receipt, dict) or receipt.get("verified") is not True \
                or receipt.get("stage") != stage \
                or not isinstance(receipt.get("manifest_sha256"), str):
            raise ValidateError("receipt.json is missing verified=True or stage mismatch")

        # Walk the entire stage by fd: reject every symlink/special/hardlink/g+w.
        manifest = {}
        seen = set()

        def walk(dir_fd, prefix=""):
            for name in sorted(os.listdir(dir_fd)):
                if name in DENY_NAMES or name.startswith(".git"):
                    raise ValidateError("forbidden git metadata: %s%s" % (prefix, name))
                rel = prefix + name
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                             dir_fd=dir_fd)
                try:
                    st = os.fstat(fd)
                    if st.st_uid != 0 or st.st_gid != 0 or (st.st_mode & 0o022) != 0 \
                            or (st.st_mode & 0o7000) != 0 \
                            or (stat.S_ISREG(st.st_mode) and st.st_nlink != 1):
                        raise ValidateError("ownership/mode/link violation: %s" % rel)
                    if stat.S_ISDIR(st.st_mode):
                        walk(fd, rel + "/")
                    elif stat.S_ISREG(st.st_mode):
                        h = hashlib.sha256()
                        while True:
                            chunk = os.read(fd, 1024 * 1024)
                            if not chunk:
                                break
                            h.update(chunk)
                        if rel == "receipt.json":
                            continue
                        seen.add(rel)
                        manifest[rel] = h.hexdigest()
                    else:
                        raise ValidateError("non-regular staged entry: %s" % rel)
                finally:
                    os.close(fd)

        root_fd = _open_dir(stage)
        try:
            walk(root_fd)
        finally:
            os.close(root_fd)

        if seen != set(manifest.keys()):
            raise ValidateError("internal manifest mismatch")
        digest = hashlib.sha256(
            json.dumps(manifest, sort_keys=True).encode("utf-8")
        ).hexdigest()
        if digest != receipt["manifest_sha256"]:
            raise ValidateError("staged content does not match receipt SHA-256")
        print(stage)
        return 0
    except (ValidateError, OSError, ValueError, KeyError) as exc:
        print("stage_validate: %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
