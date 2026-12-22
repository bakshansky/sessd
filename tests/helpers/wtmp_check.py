#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Write or inspect legacy 384-byte utmp records.

Check mode:
    wtmp_check.py FILE USER login|logout|failed MIN [--allow-trailing]

Write mode (regenerates the committed fixtures):
    wtmp_check.py --write DIRECTORY

The 384-byte layout is the x86_64 glibc one, not a portable utmp: musl uses
400 bytes, so a host `last` there cannot read these files. That is why this
tool unpacks raw bytes instead of using the C library struct, which would
silently pick up the layout of whatever host happen to build the fixture.
"""

import os
import struct
import sys

RECORD = 384
LAYOUT = struct.Struct("<h2xi32s4s32s256s2hiii4i20s")
USER_PROCESS = 7
DEAD_PROCESS = 8
LASTLOG_RECORD = 292

ALICE_LOGIN = 1705314600
ALICE_LOGOUT = 1705318200


def utmp(kind, user, line, host, pid, sec, usec=0):
    return LAYOUT.pack(kind, pid, line.encode(), b"", user.encode(), host.encode(), 0, 0, 0, sec,
                       usec, 0, 0, 0, 0, b"")


def lastlog(sec, line, host):
    return struct.pack("<i32s256s", sec, line.encode(), host.encode())


def write_fixtures(directory):
    os.makedirs(directory, exist_ok=True)

    def write(name, chunks):
        path = os.path.join(directory, name)
        with open(path, "wb") as handle:
            for chunk in chunks:
                handle.write(chunk)
        return path

    write("empty.wtmp", [])
    write("one_login.wtmp", [
        utmp(USER_PROCESS, "alice", "pts/0", "192.0.2.1", 100, ALICE_LOGIN),
    ])
    write("login_logout.wtmp", [
        utmp(USER_PROCESS, "alice", "pts/0", "192.0.2.1", 100, ALICE_LOGIN),
        utmp(DEAD_PROCESS, "alice", "pts/0", "192.0.2.1", 100, ALICE_LOGOUT),
    ])

    ten = []
    for index in range(10):
        login = 1705400000 + index * 100
        ten.append(utmp(USER_PROCESS, f"user{index}", f"pts/{index}",
                        f"192.0.2.{index + 1}", 100 + index, login))
        ten.append(utmp(DEAD_PROCESS, f"user{index}", f"pts/{index}",
                        f"192.0.2.{index + 1}", 100 + index, login + 50))
    write("ten_logins.wtmp", ten)

    truncated = []
    for index in range(9):
        truncated.append(utmp(USER_PROCESS, f"user{index}", f"pts/{index}", "",
                              200 + index, 1705500000 + index))
    truncated.append(b"x" * 100)
    write("truncated.wtmp", truncated)

    corrupted = []
    for index in range(9):
        corrupted.append(utmp(USER_PROCESS, f"user{index}", f"pts/{index}", "",
                              300 + index, 1705600000 + index))
    corrupted.append(utmp(USER_PROCESS, "badhost", "pts/9", "h" * 256, 399, 1705600100))
    write("corrupted.wtmp", corrupted)

    write("clock_backwards.wtmp", [
        utmp(USER_PROCESS, "clock", "tty7", "", 700, ALICE_LOGIN),
        utmp(DEAD_PROCESS, "clock", "tty7", "", 700, ALICE_LOGIN - 3600),
    ])

    # The logout timestamps are deliberately out of order. A time-based pairing
    # would close alpha with bravo's earlier logout and bravo with alpha's later
    # logout; the (user, tty, pid) rule must keep them attached to the right
    # sessions and only clamp bravo's negative duration.
    write("clock_backwards_pairing.wtmp", [
        utmp(USER_PROCESS, "alpha", "pts/0", "192.0.2.1", 500, ALICE_LOGIN),
        utmp(USER_PROCESS, "bravo", "pts/1", "192.0.2.2", 600, ALICE_LOGIN + 3600),
        utmp(DEAD_PROCESS, "bravo", "pts/1", "192.0.2.2", 600, ALICE_LOGIN + 1800),
        utmp(DEAD_PROCESS, "alpha", "pts/0", "192.0.2.1", 500, ALICE_LOGIN + 7200),
    ])

    write("btmp_failed.btmp", [
        utmp(USER_PROCESS, "mallory", "ssh", "198.51.100.7", 701, 1705600200),
    ])
    write("collision.wtmp", [
        utmp(USER_PROCESS, "collision", "pts/8", "", 333, 1705314600),
    ])
    write("collision.btmp", [
        utmp(USER_PROCESS, "collision", "pts/8", "", 333, 1705314600),
    ])
    write("lastlog_uid0.lastlog", [
        lastlog(ALICE_LOGIN, "tty1", "lastlog.example"),
    ])


def check_file(path, user, kind, minimum, allow_trailing):
    wanted = {"login": USER_PROCESS, "failed": USER_PROCESS, "logout": DEAD_PROCESS}
    if kind not in wanted:
        raise SystemExit(f"unknown record kind: {kind}")
    with open(path, "rb") as handle:
        data = handle.read()
    # A partial tail is normal for the truncation fixture, but it must be
    # counted here so the loop below never unpacks a short record and reads
    # garbage as a timestamp. Without this, a truncated file would pass as a
    # valid record count and the test would not catch the corruption, so the
    # corruption test would be checking nothing at all.
    trailing = len(data) % RECORD
    if trailing != 0 and not allow_trailing:
        raise SystemExit(f"{path}: size {len(data)} is not a multiple of {RECORD}")
    count = 0
    for offset in range(0, len(data) - trailing, RECORD):
        values = LAYOUT.unpack_from(data, offset)
        record_type = values[0]
        record_user = values[4].split(b"\0", 1)[0].decode(errors="replace")
        record_sec = values[9]
        if record_sec <= 0:
            raise SystemExit(f"{path}: invalid timestamp at offset {offset}")
        if record_type == wanted[kind] and record_user == user:
            count += 1
    print(f"{path}: {count} {kind} record(s) for {user}, trailing={trailing}")
    if count < minimum:
        raise SystemExit(1)


def main():
    if len(sys.argv) >= 3 and sys.argv[1] == "--write":
        write_fixtures(sys.argv[2])
        return
    if len(sys.argv) not in (5, 6):
        raise SystemExit("usage: wtmp_check.py FILE USER login|logout|failed MIN [--allow-trailing]")
    allow_trailing = len(sys.argv) == 6 and sys.argv[5] == "--allow-trailing"
    if len(sys.argv) == 6 and not allow_trailing:
        raise SystemExit(f"unknown option: {sys.argv[5]}")
    check_file(sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), allow_trailing)


if __name__ == "__main__":
    main()
