#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Write small wtmpdb SQLite fixtures.

Usage:
    wtmpdb_write.py --write DIRECTORY

The schema and the Type values are the upstream wtmpdb layout:
EMPTY=0, BOOT_TIME=1, RUNLEVEL=2, USER_PROCESS=3. A user session is one
USER_PROCESS row with an optional Logout column; there is no DEAD_PROCESS row.
We keep the fixture schema identical to wtmpdb rather than use a convenience
table, because the reader under test must see the real column names and STRICT
typing; a simplified schema would hide a mismatch in the migration code until
it meets a real wtmpdb database on a user machine.
"""

import os
import sqlite3
import sys

SCHEMA = (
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

EMPTY = 0
BOOT_TIME = 1
RUNLEVEL = 2
USER_PROCESS = 3

BASE = 1_705_314_600_000_000  # microseconds


def record(record_id, kind, user, login, logout, tty, host, service):
    return (record_id, kind, user, login, logout, tty, host, service)


def write_database(path, rows):
    if os.path.exists(path):
        os.unlink(path)
    connection = sqlite3.connect(path)
    try:
        connection.execute(SCHEMA)
        connection.executemany(
            "INSERT INTO wtmp (ID,Type,User,Login,Logout,TTY,RemoteHost,Service) "
            "VALUES (?,?,?,?,?,?,?,?)",
            rows,
        )
        connection.commit()
    finally:
        connection.close()


def write_fixtures(directory):
    os.makedirs(directory, exist_ok=True)

    write_database(os.path.join(directory, "empty.db"), [])

    write_database(
        os.path.join(directory, "one_user.db"),
        [record(1, USER_PROCESS, "alice", BASE, BASE + 3_600_000_000, "pts/0",
                "192.0.2.1", "sshd")],
    )

    rows = []
    for index in range(10):
        login = BASE + index * 3_600_000_000
        logout = None if index == 9 else login + 1_800_000_000
        rows.append(record(index + 1, USER_PROCESS, f"user{index}", login, logout,
                           f"pts/{index}", f"192.0.2.{index + 1}", "sshd"))
    rows.append(record(11, BOOT_TIME, "reboot", BASE - 3_600_000_000, None, "~",
                       "6.1.0-test", None))
    rows.append(record(12, RUNLEVEL, "runlevel", BASE, None, "~", None, None))
    rows.append(record(13, EMPTY, "empty", None, None, None, None, None))
    # Type 8 is DEAD_PROCESS from legacy wtmp, not part of wtmpdb; it must be
    # skipped with a warning instead of being count as a session. We seed one on
    # purpose, because a reader that silently drops unknown types cannot be
    # told apart from one that quietly miscounts them.
    rows.append(record(14, 8, "ghost", BASE, None, "tty9", None, None))
    write_database(os.path.join(directory, "ten_users_with_reboot.db"), rows)

    write_database(
        os.path.join(directory, "orphan_login.db"),
        [record(1, USER_PROCESS, "orphan", BASE, None, "pts/9", "", "login")],
    )

    write_database(
        os.path.join(directory, "clock_backwards.db"),
        [record(1, USER_PROCESS, "clock", BASE, BASE - 3_600_000_000, "tty7", "", "login")],
    )

    # A database with no wtmp table at all: the reader must report a clear
    # schema error, not crash or silently treat it as an empty history, which
    # would make a user think they have no logins when the database is just
    # half-written or from another tool.
    corrupt = os.path.join(directory, "corrupt_schema.db")
    if os.path.exists(corrupt):
        os.unlink(corrupt)
    connection = sqlite3.connect(corrupt)
    try:
        connection.execute("CREATE TABLE not_wtmp(ID INTEGER PRIMARY KEY)")
        connection.commit()
    finally:
        connection.close()

    # A wtmp table missing most columns: this is the upgrade-in-progress case,
    # where the reader must fail cleanly instead of reading NULL out of columns
    # that happen to be absent from the schema, which would seed an empty
    # migration and quietly lose the real history.
    partial = os.path.join(directory, "partial_schema.db")
    if os.path.exists(partial):
        os.unlink(partial)
    connection = sqlite3.connect(partial)
    try:
        connection.execute("CREATE TABLE wtmp(ID INTEGER PRIMARY KEY, Type INTEGER)")
        connection.commit()
    finally:
        connection.close()


def main():
    if len(sys.argv) != 3 or sys.argv[1] != "--write":
        raise SystemExit("usage: wtmpdb_write.py --write DIRECTORY")
    write_fixtures(sys.argv[2])


if __name__ == "__main__":
    main()
