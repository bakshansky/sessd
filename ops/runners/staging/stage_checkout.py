#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Root-only fd-based staging bridge for the systemd-vm sudoers wrapper.

Creates a fresh root-owned (0700 root:root) staging directory under
/opt/sessd/staging, copies a whitelisted tree from an unprivileged checkout
using O_NOFOLLOW/openat fd handles only (S_ISREG, st_nlink == 1, no g+w),
verifies SHA-256 of every staged byte, and writes a root-owned receipt.json.
The path is printed on stdout; on any failure the stage is removed.

Usage (root only)::

    stage_checkout.py --source DIR --build DIR --out PARENT --id ID \
                      [--marker FILE]

``--source`` is the unprivileged checkout; ``--build`` is the unprivileged build
directory. Both are treated as untrusted DATA: no file from them is opened for
execution by this program. Every copied file is created fresh
(O_CREAT|O_EXCL|O_NOFOLLOW) with root:root ownership and 0644/0755 mode, so
neither symlinks nor hardlinks in the source can redirect a write or change the
mode of a host file.
"""

import argparse
import contextlib
import hashlib
import json
import os
import stat
import sys
from datetime import datetime, timezone

STAGING_PARENT = "/opt/sessd/staging"
STAGE_ID_MAX = 64
FILE_COUNT_MAX = 60000
TOTAL_BYTES_MAX = 8 * 1024 ** 3
FILE_BYTES_MAX = 512 * 1024 ** 2
CHUNK = 1024 * 1024
ID_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")

# Never stage git metadata, git-controlled hooks/config, or sandbox routing
# markers: root git must not read them and root must not dispatch on them.
DENY_NAMES = frozenset({
    ".git",
    ".gitmodules",
    ".gitattributes",
    ".gitignore",
    ".ssh",
    ".gnupg",
    ".env",
})


class StageError(Exception):
    pass


@contextlib.contextmanager
def _open_root_dir(path):
    """Open a directory by its absolute path verifying no symlink components."""
    if not path.startswith("/"):
        raise StageError("source path must be absolute: %s" % path)
    parts = [p for p in path.split("/") if p]
    if not parts or ".." in parts:
        raise StageError("invalid source path: %s" % path)
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in parts:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                          | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = nxt
        yield fd
    finally:
        os.close(fd)


def _open_entry(dir_fd, name, extra_flags=0, mode=0o644):
    return os.open(name, os.O_NOFOLLOW | os.O_CLOEXEC | extra_flags, mode,
                   dir_fd=dir_fd)


def _check_source_stat(st, label, dir_fd, name):
    if stat.S_ISDIR(st.st_mode):
        if st.st_uid != 0 and (st.st_mode & 0o022) != 0:
            raise StageError("group/world-writable source directory: %s" % label)
        return "dir"
    if stat.S_ISREG(st.st_mode):
        if st.st_nlink != 1:
            raise StageError("hardlinked source file (nlink=%d): %s" % (st.st_nlink, label))
        if (st.st_mode & 0o022) != 0:
            raise StageError("group/world-writable source file: %s" % label)
        if st.st_size > FILE_BYTES_MAX:
            raise StageError("file too large: %s" % label)
        return "file"
    raise StageError("non-regular source entry (symlink/fifo/device): %s" % label)


@contextlib.contextmanager
def _mkdir_at(parent_fd, name):
    """Create a fresh destination directory (or open an existing clean one).

    O_DIRECTORY is omitted from the creation flags because combining it with
    O_CREAT is invalid on Linux; S_ISDIR is verified via fstat afterwards.
    """
    try:
        os.mkdir(name, mode=0o755, dir_fd=parent_fd)
    except FileExistsError:
        pass
    fd = _open_entry(parent_fd, name, os.O_RDONLY | os.O_DIRECTORY)
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_gid != 0 \
                or (st.st_mode & 0o022) != 0:
            raise StageError("unsafe destination directory: %s (mode %o)" %
                             (name, st.st_mode & 0o7777))
        os.fchmod(fd, 0o755)
        yield fd
    finally:
        os.close(fd)


def _copy_file(src_fd, dst_dir_fd, name, mode, counters, label):
    """Copy src_fd into a fresh inode in dst_dir_fd, hashing every written byte."""
    try:
        _open_entry(dst_dir_fd, name)
    except FileNotFoundError:
        pass
    else:
        raise StageError("destination entry already exists: %s" % label)
    dst_fd = _open_entry(dst_dir_fd, name,
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode=0o644)
    try:
        os.fchmod(dst_fd, mode)
        h = hashlib.sha256()
        os.lseek(src_fd, 0, os.SEEK_SET)
        while True:
            chunk = os.read(src_fd, CHUNK)
            if not chunk:
                break
            h.update(chunk)
            view = memoryview(chunk)
            while view:
                view = view[os.write(dst_fd, view):]
        st = os.fstat(dst_fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise StageError("staged entry is not a fresh regular file: %s" % label)
        if st.st_uid != 0 or st.st_gid != 0 or (st.st_mode & 0o022) != 0:
            raise StageError("staged file ownership/mode violation: %s" % label)
        counters["sha256"][label] = h.hexdigest()
    finally:
        os.close(dst_fd)


def _copy_tree(src_dir_fd, dst_dir_fd, counters, prefix=""):
    """Recursively copy regular files/dirs by fd, rejecting all links/specials."""
    names = sorted(os.listdir(src_dir_fd))
    for name in names:
        if name in DENY_NAMES or name.startswith(".git"):
            raise StageError("forbidden git metadata in source: %s%s" % (prefix, name))
        label = prefix + name
        src_fd = _open_entry(src_dir_fd, name, os.O_RDONLY)
        try:
            st = os.fstat(src_fd)
            kind = _check_source_stat(st, label, src_dir_fd, name)
            if kind == "dir":
                with _mkdir_at(dst_dir_fd, name) as dst_child:
                    _copy_tree(src_fd, dst_child, counters, label + "/")
                continue
            counters["files"] += 1
            if counters["files"] > FILE_COUNT_MAX:
                raise StageError("too many files in source")
            counters["bytes"] += st.st_size
            if counters["bytes"] > TOTAL_BYTES_MAX:
                raise StageError("staged tree too large")
            mode = 0o755 if (st.st_mode & 0o111) else 0o644
            _copy_file(src_fd, dst_dir_fd, name, mode, counters, label)
        finally:
            os.close(src_fd)


def _create_stage(parent, stage_id):
    if os.geteuid() != 0:
        raise StageError("must run as root")
    if not stage_id or len(stage_id) > STAGE_ID_MAX \
            or any(c not in ID_CHARS for c in stage_id) \
            or stage_id in (".", ".."):
        raise StageError("invalid stage id")
    with _open_root_dir(parent) as parent_fd:
        st = os.fstat(parent_fd)
        if st.st_uid != 0 or st.st_gid != 0 or (st.st_mode & 0o777) != 0o700:
            raise StageError("staging parent must be 0700 root:root")
        try:
            _open_entry(parent_fd, stage_id)
        except FileNotFoundError:
            pass
        else:
            raise StageError("stage already exists: %s" % stage_id)
        os.mkdir(stage_id, mode=0o700, dir_fd=parent_fd)
        stage_fd = _open_entry(parent_fd, stage_id, os.O_RDONLY | os.O_DIRECTORY)
        try:
            st = os.fstat(stage_fd)
            if st.st_uid != 0 or st.st_gid != 0 or (st.st_mode & 0o777) != 0o700:
                raise StageError("stage must be 0700 root:root")
        finally:
            os.close(stage_fd)
    return os.path.join(parent, stage_id)


def _write_receipt(stage_fd, receipt):
    try:
        _open_entry(stage_fd, "receipt.json")
    except FileNotFoundError:
        pass
    else:
        raise StageError("receipt.json already exists")
    fd = _open_entry(stage_fd, "receipt.json",
                     os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode=0o600)
    try:
        os.fchmod(fd, 0o600)
        data = (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8")
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
        st = os.fstat(fd)
        if st.st_nlink != 1 or st.st_uid != 0 or st.st_gid != 0:
            raise StageError("receipt ownership/link violation")
    finally:
        os.close(fd)


def _remove_stage(stage):
    """Remove a freshly created stage without following symlinks."""
    try:
        for dirpath, dirnames, filenames in os.walk(stage, topdown=False, followlinks=False):
            for name in filenames:
                p = os.path.join(dirpath, name)
                try:
                    st = os.lstat(p)
                    if stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
                        os.unlink(p)
                except OSError:
                    pass
            for name in dirnames:
                p = os.path.join(dirpath, name)
                try:
                    st = os.lstat(p)
                    if stat.S_ISDIR(st.st_mode) and st.st_nlink == 2:
                        os.rmdir(p)
                except OSError:
                    pass
        os.rmdir(stage)
    except OSError:
        pass


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source", required=True, help="unprivileged checkout root")
    ap.add_argument("--build", required=True, help="unprivileged build root")
    ap.add_argument("--out", default=STAGING_PARENT, help="root-owned staging parent")
    ap.add_argument("--id", required=True, help="single-component stage id")
    ap.add_argument("--marker", default=None, help="optional root-owned marker to copy")
    args = ap.parse_args(argv)

    stage = None
    try:
        stage = _create_stage(args.out, args.id)
        counters = {"files": 0, "bytes": 0, "sha256": {}}
        with _open_root_dir(stage) as stage_fd:
            with _mkdir_at(stage_fd, "src") as src_fd:
                with _open_root_dir(args.source) as copy_fd:
                    _copy_tree(copy_fd, src_fd, counters, prefix="src/")
            with _mkdir_at(stage_fd, "build") as build_fd:
                with _open_root_dir(args.build) as copy_fd:
                    _copy_tree(copy_fd, build_fd, counters, prefix="build/")

            marker_sha = None
            if args.marker:
                with _open_root_dir(os.path.dirname(args.marker)) as marker_dir_fd:
                    marker_fd = _open_entry(marker_dir_fd,
                                            os.path.basename(args.marker), os.O_RDONLY)
                try:
                    st = _fd_stat_marker(marker_fd, args.marker)
                    counters["files"] += 1
                    counters["bytes"] += st.st_size
                    mode = 0o755 if (st.st_mode & 0o111) else 0o644
                    _copy_file(marker_fd, stage_fd, "sandbox.marker", mode,
                               counters, "sandbox.marker")
                    marker_sha = counters["sha256"]["sandbox.marker"]
                finally:
                    os.close(marker_fd)

            manifest_bytes = json.dumps(counters["sha256"], sort_keys=True).encode("utf-8")
            receipt = {
                "schema_version": 1,
                "stage": stage,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "verified": True,
                "files": counters["files"],
                "bytes": counters["bytes"],
                "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
                "marker_sha256": marker_sha,
            }
            _write_receipt(stage_fd, receipt)
        print(stage)
        return 0
    except (StageError, OSError) as exc:
        print("stage_checkout: %s" % exc, file=sys.stderr)
        if stage:
            _remove_stage(stage)
        return 2


def _fd_stat_marker(fd, label):
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise StageError("marker must be a non-hardlinked regular file: %s" % label)
    if st.st_uid != 0 or st.st_gid != 0 or (st.st_mode & 0o022) != 0:
        raise StageError("marker must be root-owned and 0o22-clean: %s" % label)
    if st.st_size > FILE_BYTES_MAX:
        raise StageError("marker too large: %s" % label)
    return st


if __name__ == "__main__":
    sys.exit(main())
