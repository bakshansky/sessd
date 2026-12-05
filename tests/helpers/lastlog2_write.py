#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Write small lastlog2 SQLite fixtures.

Usage:
    lastlog2_write.py --write DIRECTORY

The schema and Time unit are the upstream util-linux layout:
Lastlog2(Name, Time, TTY, RemoteHost, Service), with Time in seconds. Keep
both exact: the importer reads columns by name and converts Time to microseconds
itself, so a renamed column, or a millisecond typo, would pass the write but
silently produce wrong timestamps in the merged database. Its easy to think
seconds are just a detail; they are not.
"""

import os
import sqlite3
import sys

SCHEMA = (
    "CREATE TABLE Lastlog2("
    "Name TEXT PRIMARY KEY,"
    "Time INTEGER,"
    "TTY TEXT,"
    "RemoteHost TEXT,"
    "Service TEXT"
    ");"
)

BASE = 1_705_314_600  # seconds


def write_database(path, rows):
    if os.path.exists(path):
        os.unlink(path)
    connection = sqlite3.connect(path)
    try:
        connection.execute(SCHEMA)
        connection.executemany(
            "INSERT INTO Lastlog2 (Name,Time,TTY,RemoteHost,Service) "
            "VALUES (?,?,?,?,?)",
            rows,
        )
        connection.commit()
    finally:
        connection.close()


def write_fixtures(directory):
    os.makedirs(directory, exist_ok=True)

    write_database(os.path.join(directory, "empty.db"), [])

    rows = []
    for index in range(5):
        rows.append((f"user{index}", BASE + index * 3600, f"pts/{index}",
                     f"192.0.2.{index + 1}", "sshd"))
    write_database(os.path.join(directory, "five_users.db"), rows)

    write_database(
        os.path.join(directory, "null_tty.db"),
        [("notty", BASE, None, None, None)],
    )

    write_database(
        os.path.join(directory, "zero_time.db"),
        [("never", 0, "pts/0", "", "login")],
    )

    # The binary lastlog fixture maps UID 0 to root at BASE. This entry is
    # newer, so a cross-format merge must keep the lastlog2 value.
    write_database(
        os.path.join(directory, "newer_root.db"),
        [("root", BASE + 3600, "pts/9", "newer.example", "sshd")],
    )
    # This entry is older than the binary lastlog and must not overwrite it,
    # even if it sits later in the file: merge by Time, not by row order. The
    # importer take the newer timestamp, so ordering in the file means nothing
    # at all (wich is why this fixture is deliberately appended last).
    write_database(
        os.path.join(directory, "older_root.db"),
        [("root", BASE - 3600, "pts/8", "older.example", "sshd")],
    )

    corrupt = os.path.join(directory, "corrupt_schema.db")
    if os.path.exists(corrupt):
        os.unlink(corrupt)
    connection = sqlite3.connect(corrupt)
    try:
        connection.execute("CREATE TABLE not_lastlog2(Name TEXT PRIMARY KEY)")
        connection.commit()
    finally:
        connection.close()

    partial = os.path.join(directory, "partial_schema.db")
    if os.path.exists(partial):
        os.unlink(partial)
    connection = sqlite3.connect(partial)
    try:
        connection.execute("CREATE TABLE Lastlog2(Name TEXT PRIMARY KEY)")
        connection.commit()
    finally:
        connection.close()


def main():
    if len(sys.argv) != 3 or sys.argv[1] != "--write":
        raise SystemExit("usage: lastlog2_write.py --write DIRECTORY")
    write_fixtures(sys.argv[2])


if __name__ == "__main__":
    main()
