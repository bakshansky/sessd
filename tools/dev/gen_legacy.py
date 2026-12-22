#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Property-based generator for legacy wtmp/btmp/lastlog/wtmpdb/lastlog2 fixtures.

The files produced here are the byte-level inputs sessd-migrate, last2 -f and
lastb2 -f consume.  Every layout is written from an explicit little-endian
struct instead of a host struct: the legacy on-disk ABI is x86_64 glibc (384
bytes), while musl pads utmp to 400 and lastlog to 296, so trusting the host
headers would silently produce fixtures that only decode on the machine that
created them.

The generator is deterministic: the same seed and the same flags always yield
byte-identical files, which is recorded in a machine-checkable manifest with a
sha256 per file.  Each flag injects one class of malformed or adversarial input
that maps to a warning kind in src/util_wtmp.c:

    skew      logout earlier than login (CLOCK_REGRESSION)
    collision same (user, tty, pid, time) login in wtmp and btmp
    oversize  non-NUL-terminated 256-byte host field (OVERSIZED)
    truncate  short final record (TRUNCATED)
    y2038     unsigned tv_sec of 0x80000000 (post-2038 widening)
    neg_usec  negative tv_usec that pulls a timestamp <= 0 (INVALID_TIME)
    esc       ESC/C0 bytes in user/host (sanitized on copy)
    userless  empty ut_user (USERLESS)
    orphan    logout with no matching login (ORPHAN_LOGOUT)
    noise     BOOT_TIME/RUN_LVL/unknown record types (ignored)
    race      out-of-order logouts keyed by (user, tty, pid)

Usage:
    gen_legacy.py [--seed N] [--OUT DIR] [FLAGS] [-n N]

With no --out, a fresh temporary directory is created and printed as the single
stdout line (the manifest is written there as manifest.json).  With --out the
files are written into that directory and the machine-checkable manifest is
printed to stdout instead.  Either way --manifest PATH overrides where the JSON
manifest is written.
"""

import argparse
import hashlib
import json
import os
import random
import sqlite3
import struct
import sys
import tempfile

# ---- On-disk layouts -------------------------------------------------------

# The x86_64 glibc legacy utmp ABI.  This is NOT a portable utmp: the widths and
# signedness are pinned by src/util_wtmp.c static assertions.  In particular
# tv_sec (field 9) is unsigned u32, so 0x80000000 is 2038, not 1901.
WTMP = struct.Struct("<h2xi32s4s32s256s2hiii4i20s")
WTMP_RECORD = 384
LASTLOG = struct.Struct("<I32s256s")
LASTLOG_RECORD = 292

USER_PROCESS = 7
DEAD_PROCESS = 8
BOOT_TIME = 1
RUN_LVL = 2
INIT_PROCESS = 5
LOGIN_PROCESS = 6
ACCOUNTING = 9

# wtmpdb upstream types: EMPTY=0, BOOT_TIME=1, RUNLEVEL=2, USER_PROCESS=3.
WTMPDB_EMPTY = 0
WTMPDB_BOOT_TIME = 1
WTMPDB_RUNLEVEL = 2
WTMPDB_USER_PROCESS = 3

WTMPDB_SCHEMA = (
    "CREATE TABLE wtmp("
    "ID INTEGER PRIMARY KEY,"
    "Type INTEGER,"
    "User TEXT NOT NULL,"
    "Login INTEGER,"
    "Logout INTEGER,"
    "TTY TEXT,"
    "RemoteHost TEXT,"
    "Service TEXT"
    ") STRICT;"
)

# lastlog2 upstream layout: Time is in seconds, not microseconds.
LASTLOG2_SCHEMA = (
    "CREATE TABLE Lastlog2("
    "Name TEXT PRIMARY KEY,"
    "Time INTEGER,"
    "TTY TEXT,"
    "RemoteHost TEXT,"
    "Service TEXT"
    ");"
)

BASE_SEC = 1_705_314_600
BASE_US = 1_705_314_600_000_000
MAX_RECORDS = 10_000

FLAG_NAMES = (
    "skew",
    "collision",
    "oversize",
    "truncate",
    "y2038",
    "neg_usec",
    "esc",
    "userless",
    "orphan",
    "noise",
    "race",
)

# Lengths must stay below SESSD_MAX_USER_LEN(256), SESSD_MAX_TTY_LEN(64),
# SESSD_MAX_HOST_LEN(256) and SESSD_MAX_SERVICE_LEN(64) from common.h, except
# where a flag deliberately violates the legacy fixed-width field contract.
USER_NAMES = ("alice", "bob", "carol", "dave", "mallory", "trent", "user0", "user1")
HOSTS = ("192.0.2.1", "198.51.100.7", "203.0.113.9", "localhost", "")


def wtmp_record(kind, user, line, host, pid, sec, usec=0, host_full=False):
    """Pack one 384-byte utmp record with the pinned field widths."""
    if isinstance(user, str):
        user = user.encode()
    if isinstance(line, str):
        line = line.encode()
    if isinstance(host, str):
        host = host.encode()
    # A full-width, non-terminated host is the oversized-field case: the C
    # reader uses strnlen and rejects a value that does not fit its destination.
    if host_full:
        host = (host + b"h" * 256)[:256]
    host = host[:256]
    user = user[:31]
    line = line[:31]
    # The on-disk tv_sec is an unsigned u32 (0x80000000 is 2038), but the
    # pinned struct format uses signed 'i' for that slot.  Reinterpret a value
    # >= 2^31 as its two's-complement signed twin so the same four bytes land
    # on disk; the C reader widens the field as unsigned again.
    sec = sec & 0xFFFFFFFF
    if sec >= 0x80000000:
        sec -= 0x100000000
    return WTMP.pack(
        kind,
        pid,
        line,
        b"",
        user,
        host,
        0,
        0,
        0,
        sec,
        usec,
        0,
        0,
        0,
        0,
        b"",
    )


def lastlog_record(sec, line, host):
    """Pack one 292-byte little-endian lastlog record (time is u32)."""
    if isinstance(line, str):
        line = line.encode()
    if isinstance(host, str):
        host = host.encode()
    return LASTLOG.pack(sec & 0xFFFFFFFF, line[:32], host[:256])


def empty_db(path, schema):
    if os.path.exists(path):
        os.unlink(path)
    connection = sqlite3.connect(path)
    try:
        connection.execute(schema)
        connection.commit()
    finally:
        connection.close()


def write_db(path, schema, statement, rows):
    empty_db(path, schema)
    connection = sqlite3.connect(path)
    try:
        connection.executemany(statement, rows)
        connection.commit()
    finally:
        connection.close()


def write_bytes(path, chunks):
    with open(path, "wb") as handle:
        for chunk in chunks:
            handle.write(chunk)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


# ---- Fixture generation ----------------------------------------------------

def generate(options):
    """Generate all five fixture families; return (files, properties).

    files maps relative fixture names to absolute paths.  properties is the
    machine-checkable description of what the seed and flags were asked to
    inject, so a caller can assert the generator did what it was told.
    """
    rng = random.Random(options.seed)
    flags = set(options.flags)
    n = options.count

    files = {}
    properties = {
        "seed": options.seed,
        "count": n,
        "flags": sorted(flags),
        "records": {},
        "injected": {},
    }

    def add(name, kind, chunks):
        path = os.path.join(options.out, name)
        write_bytes(path, chunks)
        files[name] = path
        return path

    # ---- wtmp ----------------------------------------------------------
    wtmp = []
    wtmp_pairs = 0
    for index in range(n):
        user = USER_NAMES[index % len(USER_NAMES)]
        line = f"pts/{index % 1000}"
        pid = 1000 + index
        sec = BASE_SEC + index * 60
        usec = 0
        host = HOSTS[index % len(HOSTS)]

        if "userless" in flags and index == 0:
            user = ""
            properties["injected"]["userless_wtmp"] = 1
        if "esc" in flags and index == 1:
            # ESC then "[31m", and DEL: last2 -f must not interpret these.
            user = "esc\x1b[31m\x7f"
            host = "\x1b]0;pwn\x07"
            properties["injected"]["esc_wtmp"] = 1
        if "y2038" in flags and index == 0:
            sec = 0x80000000
            properties["injected"]["y2038_wtmp_sec"] = sec
        if "neg_usec" in flags and index == 0:
            usec = -1_000_000
            properties["injected"]["neg_usec_wtmp"] = usec
        if "oversize" in flags and index == 0:
            host_full = True
        else:
            host_full = False
        if "oversize" in flags and index == 0:
            properties["injected"]["oversize_wtmp"] = 1

        wtmp.append(wtmp_record(USER_PROCESS, user, line, host, pid, sec, usec,
                                 host_full=host_full))

        # A normal session is closed at a later time.  With --skew the logout
        # is before the login; with --race logouts are emitted out of order but
        # still keyed to the right (user, tty, pid) pair.
        if "userless" not in flags or index != 0:
            logout_sec = sec + 30
            logout_usec = 0
            if "skew" in flags and index == 0:
                logout_sec = sec - 3600
                properties["injected"]["skew_wtmp"] = 1
            if "y2038" in flags and index == 0:
                logout_sec = 0x80000001
            # Keep the logout even for neg_usec logins: the login is rejected by
            # the reader, so this becomes an orphan logout, which is intentional.
            wtmp.append(wtmp_record(DEAD_PROCESS, user, line, host, pid,
                                     logout_sec, logout_usec))
            wtmp_pairs += 1

        if "collision" in flags and index == 0:
            # The same identity is placed in btmp below (a different file), so
            # the two imports derive the same UUIDv5 name and must dedupe.
            properties["injected"]["collision_user"] = user
            properties["injected"]["collision_pid"] = pid

        if "noise" in flags and index < 4:
            # Non-session types are counted in records_read and otherwise
            # ignored.  A mix of known and unknown types exercises both paths.
            noise_kind = (BOOT_TIME, RUN_LVL, INIT_PROCESS, LOGIN_PROCESS,
                          ACCOUNTING, 1234)[index % 6]
            wtmp.append(wtmp_record(noise_kind, "system", "~", "6.1.0-test", 0,
                                     BASE_SEC + index))
            properties["injected"]["noise_records"] = 4

    if "race" in flags and wtmp_pairs >= 2:
        # Swap the last two DEAD_PROCESS records.  The pairing rule keys on
        # (user, tty, pid), so order must not attach a logout to the wrong
        # session; the reader clamps any resulting regression to login time.
        dead_indices = [i for i, rec in enumerate(wtmp)
                        if rec[:2] == struct.pack("<h", DEAD_PROCESS)]
        if len(dead_indices) >= 2:
            a, b = dead_indices[-2], dead_indices[-1]
            wtmp[a], wtmp[b] = wtmp[b], wtmp[a]
            properties["injected"]["race_swapped_logouts"] = 1

    if "orphan" in flags:
        # A logout with no matching login.  The user/tty/pid identify it in the
        # ORPHAN_LOGOUT diagnostic.
        wtmp.append(wtmp_record(DEAD_PROCESS, "ghost", "tty9", "", 4242,
                                 BASE_SEC + n * 60 + 30))
        properties["injected"]["orphan_logout"] = 1

    if "truncate" in flags:
        # A short final record: the reader counts it as corrupted and skips it.
        wtmp.append(bytes(rng.randrange(1, WTMP_RECORD)))
        properties["injected"]["truncate_wtmp_tail"] = True

    add("legacy.wtmp", "wtmp", wtmp)
    properties["records"]["legacy.wtmp"] = len(wtmp) // WTMP_RECORD + (
        1 if "truncate" in flags else 0)

    # ---- btmp ----------------------------------------------------------
    btmp = []
    failed = 0
    for index in range(n):
        user = USER_NAMES[index % len(USER_NAMES)]
        line = f"ssh/{index % 1000}"
        pid = 5000 + index
        sec = BASE_SEC + index * 60 + 5
        usec = 0
        host = HOSTS[index % len(HOSTS)]

        if "userless" in flags and index == 0:
            user = ""
        if "esc" in flags and index == 1:
            user = "esc\x1b[31m\x7f"
            host = "\x1b]0;pwn\x07"
        if "y2038" in flags and index == 0:
            sec = 0x80000000
        if "neg_usec" in flags and index == 0:
            usec = -1_000_000
        host_full = "oversize" in flags and index == 0
        if host_full:
            properties["injected"]["oversize_btmp"] = 1

        btmp.append(wtmp_record(USER_PROCESS, user, line, host, pid, sec, usec,
                                 host_full=host_full))
        failed += 1

    if "collision" in flags:
        # Deliberately identical to the first wtmp login: (user, tty, pid, time)
        # and host all match so the two files collide on the UUIDv5 event name.
        user = properties["injected"].get("collision_user", "collision")
        pid = properties["injected"].get("collision_pid", 1000)
        btmp[0] = wtmp_record(USER_PROCESS, user, "pts/0", "collision.example",
                               pid, 0x80000000 if "y2038" in flags else BASE_SEC,
                               0)
        properties["injected"]["collision_btmp"] = 1

    if "noise" in flags:
        btmp.append(wtmp_record(DEAD_PROCESS, "noise", "ssh", "", 0, BASE_SEC))
        properties["injected"]["btmp_unsupported"] = 1

    if "truncate" in flags:
        btmp.append(bytes(rng.randrange(1, WTMP_RECORD)))
        properties["injected"]["truncate_btmp_tail"] = True

    add("legacy.btmp", "btmp", btmp)
    properties["records"]["legacy.btmp"] = failed + (1 if "noise" in flags else 0)

    # ---- lastlog -------------------------------------------------------
    # Records are indexed by UID starting at 0.  A zero time is a never-logged-in
    # entry and is skipped by the importer; the first slot is kept live so the
    # UID-0 root fixture is not degenerate.
    lastlog = []
    for uid in range(n):
        sec = BASE_SEC + uid * 3600
        line = f"tty{uid % 100}"
        host = HOSTS[uid % len(HOSTS)]
        if "y2038" in flags and uid == 0:
            sec = 0x80000000
        lastlog.append(lastlog_record(sec, line, host))
    if "truncate" in flags:
        lastlog.append(bytes(rng.randrange(1, LASTLOG_RECORD)))
        properties["injected"]["truncate_lastlog_tail"] = True
    add("legacy.lastlog", "lastlog", lastlog)
    properties["records"]["legacy.lastlog"] = n

    # ---- wtmpdb --------------------------------------------------------
    wtmpdb_rows = []
    wtmpdb_id = 1
    for index in range(n):
        user = USER_NAMES[index % len(USER_NAMES)]
        login = BASE_US + index * 3_600_000_000
        logout = login + 1_800_000_000
        tty = f"pts/{index % 1000}"
        host = HOSTS[index % len(HOSTS)]
        if "neg_usec" in flags and index == 0:
            logout = login - 3_600_000_000
            properties["injected"]["neg_logout_wtmpdb"] = 1
        if "userless" in flags and index == 0:
            user = ""
        wtmpdb_rows.append((wtmpdb_id, WTMPDB_USER_PROCESS, user, login,
                            logout, tty, host, "sshd"))
        wtmpdb_id += 1

    if "noise" in flags:
        wtmpdb_rows.append((wtmpdb_id, WTMPDB_BOOT_TIME, "reboot",
                            BASE_US - 3_600_000_000, None, "~", "6.1.0-test", None))
        wtmpdb_id += 1
        wtmpdb_rows.append((wtmpdb_id, WTMPDB_RUNLEVEL, "runlevel", BASE_US,
                            None, "~", None, None))
        wtmpdb_id += 1
        wtmpdb_rows.append((wtmpdb_id, WTMPDB_EMPTY, "empty", None, None,
                            None, None, None))
        wtmpdb_id += 1
        # Type 8 is DEAD_PROCESS from legacy wtmp, not a wtmpdb type.
        wtmpdb_rows.append((wtmpdb_id, DEAD_PROCESS, "ghost", BASE_US, None,
                            "tty9", None, None))
        wtmpdb_id += 1
        properties["injected"]["noise_wtmpdb"] = 4
    if "orphan" in flags:
        wtmpdb_rows.append((wtmpdb_id, WTMPDB_USER_PROCESS, "orphan", BASE_US,
                            None, "pts/9", "", "login"))
        wtmpdb_id += 1
        properties["injected"]["orphan_wtmpdb"] = 1
    if "skew" in flags:
        # USER_PROCESS with an explicit logout before login: using login time.
        wtmpdb_rows.append((wtmpdb_id, WTMPDB_USER_PROCESS, "clock", BASE_US,
                            BASE_US - 3_600_000_000, "tty7", "", "login"))
        wtmpdb_id += 1
        properties["injected"]["skew_wtmpdb"] = 1

    path = os.path.join(options.out, "legacy_wtmpdb.db")
    write_db(
        path,
        WTMPDB_SCHEMA,
        "INSERT INTO wtmp (ID,Type,User,Login,Logout,TTY,RemoteHost,Service) "
        "VALUES (?,?,?,?,?,?,?,?)",
        wtmpdb_rows,
    )
    files["legacy_wtmpdb.db"] = path
    properties["records"]["legacy_wtmpdb.db"] = len(wtmpdb_rows)

    # ---- lastlog2 ------------------------------------------------------
    lastlog2_rows = []
    seen_names = set()
    for index in range(n):
        base = USER_NAMES[index % len(USER_NAMES)]
        # Name is a PRIMARY KEY, so every row needs a unique name even when
        # -n exceeds the pool of friendly names.
        name = f"{base}{index}"
        while name in seen_names:
            name += "_"
        seen_names.add(name)
        sec = BASE_SEC + index * 3600
        tty = f"pts/{index % 1000}"
        host = HOSTS[index % len(HOSTS)]
        if "neg_usec" in flags and index == 0:
            sec = 0  # 0 means "never"
            properties["injected"]["zero_time_lastlog2"] = 1
        if "y2038" in flags and index == 0:
            sec = 0x80000000
        lastlog2_rows.append((name, sec, tty, host, "sshd"))
    if "orphan" in flags:
        lastlog2_rows.append(("notty", BASE_SEC, None, None, None))
        properties["injected"]["null_fields_lastlog2"] = 1

    path = os.path.join(options.out, "legacy_lastlog2.db")
    write_db(
        path,
        LASTLOG2_SCHEMA,
        "INSERT INTO Lastlog2 (Name,Time,TTY,RemoteHost,Service) VALUES (?,?,?,?,?)",
        lastlog2_rows,
    )
    files["legacy_lastlog2.db"] = path
    properties["records"]["legacy_lastlog2.db"] = len(lastlog2_rows)

    return files, properties


def build_manifest(files, properties, options):
    entries = []
    for name in sorted(files):
        path = files[name]
        entries.append({
            "path": name,
            "bytes": os.path.getsize(path),
            "sha256": sha256_file(path),
        })
    return {
        "generator": "gen_legacy.py",
        "schema": 1,
        "seed": options.seed,
        "count": options.count,
        "flags": sorted(set(options.flags)),
        "formats": {
            "legacy.wtmp": {"bytes_per_record": WTMP_RECORD,
                            "layout": WTMP.format, "endian": "little"},
            "legacy.btmp": {"bytes_per_record": WTMP_RECORD,
                            "layout": WTMP.format, "endian": "little"},
            "legacy.lastlog": {"bytes_per_record": LASTLOG_RECORD,
                               "layout": LASTLOG.format, "endian": "little"},
            "legacy_wtmpdb.db": {"schema": "STRICT", "table": "wtmp"},
            "legacy_lastlog2.db": {"schema": "STRICT-compatible",
                                   "table": "Lastlog2", "time_unit": "seconds"},
        },
        "properties": properties,
        "files": entries,
    }


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Generate deterministic legacy wtmp/btmp/lastlog/wtmpdb/lastlog2 fixtures."
    )
    parser.add_argument("--seed", type=int, default=0,
                        help="PRNG seed; identical seed+flags give identical bytes (default: 0)")
    parser.add_argument("--out", metavar="DIR", default=None,
                        help="output directory (default: a fresh temp dir)")
    parser.add_argument("--manifest", metavar="PATH", default=None,
                        help="write the JSON manifest here (default: <out>/manifest.json)")
    parser.add_argument("-n", "--count", type=int, default=10,
                        help=f"login/failure/user records per file, 1..{MAX_RECORDS} (default: 10)")
    for flag in FLAG_NAMES:
        parser.add_argument(f"--{flag}", action="append_const", dest="flags",
                            const=flag, help=f"inject the {flag} edge case")
    parser.set_defaults(flags=[])
    args = parser.parse_args(argv)
    if not 1 <= args.count <= MAX_RECORDS:
        parser.error(f"--count/-n must be between 1 and {MAX_RECORDS}")
    return args


def main(argv=None):
    options = parse_args(sys.argv[1:] if argv is None else argv)
    owns_directory = options.out is None
    if options.out is None:
        options.out = tempfile.mkdtemp(prefix="sessd-gen-legacy-")
    else:
        os.makedirs(options.out, exist_ok=True)

    files, properties = generate(options)
    manifest = build_manifest(files, properties, options)
    manifest_text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"

    manifest_path = options.manifest or os.path.join(options.out, "manifest.json")
    parent = os.path.dirname(os.path.abspath(manifest_path))
    os.makedirs(parent, exist_ok=True)
    with open(manifest_path, "w", encoding="utf-8") as handle:
        handle.write(manifest_text)

    if owns_directory:
        # A tempdir caller needs one line: the directory.
        print(options.out)
    else:
        # An explicit --out caller gets the manifest itself, so stdout is a
        # complete, machine-checkable description of what was generated.
        sys.stdout.write(manifest_text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
