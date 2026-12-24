#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Exercise sessd-migrate and sessd-inspect with binary fixtures, covering both
legacy utmp files and foreign SQLite schemas without any daemon, so a real
sessd instance is not needed just to parse old formats."""

import hashlib
import json
import os
import sqlite3
import struct
import subprocess
import sys
import tempfile
import uuid

MIGRATE, INSPECT = sys.argv[1:3]
UTMP = struct.Struct("<h2xi32s4s32s256s2hiii4i20s")
LASTLOG = 292


def utmp(kind, user, line, host, pid, sec, usec=0):
    return UTMP.pack(kind, pid, line.encode(), b"", user.encode(), host.encode(), 0, 0, 0, sec,
                     usec, 0, 0, 0, 0, b"")


def lastlog(sec, line, host):
    return struct.pack("<i32s256s", sec, line.encode(), host.encode())


WTMPDB_SCHEMA = (
    "CREATE TABLE wtmp("
    "ID INTEGER PRIMARY KEY,Type INTEGER,User TEXT NOT NULL,Login INTEGER,"
    "Logout INTEGER,TTY TEXT,RemoteHost TEXT,Service TEXT) STRICT"
)

WTMPDB_COLUMNS = [
    ("ID", "ID INTEGER PRIMARY KEY"),
    ("Type", "Type INTEGER"),
    ("User", "User TEXT"),
    ("Login", "Login INTEGER"),
    ("Logout", "Logout INTEGER"),
    ("TTY", "TTY TEXT"),
    ("RemoteHost", "RemoteHost TEXT"),
    ("Service", "Service TEXT"),
]


def make_wtmpdb_without(path, missing):
    columns = ", ".join(definition for name, definition in WTMPDB_COLUMNS if name != missing)
    with sqlite3.connect(path) as connection:
        connection.execute(f"CREATE TABLE wtmp({columns})")


def make_wtmpdb(path, rows):
    with sqlite3.connect(path) as connection:
        connection.execute(WTMPDB_SCHEMA)
        connection.executemany(
            "INSERT INTO wtmp (ID,Type,User,Login,Logout,TTY,RemoteHost,Service) "
            "VALUES (?,?,?,?,?,?,?,?)",
            rows,
        )


LASTLOG2_SCHEMA = (
    "CREATE TABLE Lastlog2(Name TEXT PRIMARY KEY,Time INTEGER,TTY TEXT,"
    "RemoteHost TEXT,Service TEXT)"
)


def make_lastlog2(path, rows):
    with sqlite3.connect(path) as connection:
        connection.execute(LASTLOG2_SCHEMA)
        connection.executemany(
            "INSERT INTO Lastlog2 (Name,Time,TTY,RemoteHost,Service) VALUES (?,?,?,?,?)",
            rows,
        )


def run(binary, *args):
    return subprocess.run([binary, *args], capture_output=True, text=True, timeout=20, check=False)


def inspect(path):
    result = run(INSPECT, "--db", path, "--json")
    if result.returncode != 0:
        raise AssertionError(f"inspect failed: {result.returncode} {result.stderr}")
    return json.loads(result.stdout)


def make_db(path):
    result = run(MIGRATE, "--db", path, "--wtmp", "/dev/null", "--btmp", "/dev/null",
                 "--lastlog", "/dev/null")
    if result.returncode != 0:
        raise AssertionError(f"database init failed: {result.stderr}")


def migrate(path, wtmp=None, btmp=None, lastlog_path=None, dry=False, extra=()):
    args = ["--db", path, "--wtmp", wtmp or "/dev/null", "--btmp", btmp or "/dev/null",
            "--lastlog", lastlog_path or "/dev/null", *extra]
    if dry:
        args.append("--dry-run")
    return run(MIGRATE, *args)


def main():
    directory = tempfile.mkdtemp(prefix="sessd-tools-")
    failures = []

    def check(condition, message):
        if not condition:
            failures.append(message)

    try:
        db = os.path.join(directory, "history.db")
        make_db(db)
        empty = inspect(db)
        check(empty["schema_version"] == 1, "empty schema")
        check(empty["events_total"] == 0 and empty["lastlog_entries"] == 0, "empty counts")
        check(empty["integrity_check"] == "ok", "empty integrity")
        result = run(INSPECT, "--db", db)
        check(result.returncode == 0 and "schema_version = 1" in result.stdout,
              "inspect text output")

        # Complete login/logout pairs: orphan handling is checked separately
        # below, so here every record should pair and close cleanly.
        wtmp = os.path.join(directory, "wtmp")
        with open(wtmp, "wb") as handle:
            for index in range(5):
                handle.write(utmp(7, f"user{index}", f"pts/{index}", f"host{index}",
                                  100 + index, 1700000000 + index * 10))
                handle.write(utmp(8, f"user{index}", f"pts/{index}", f"host{index}",
                                  100 + index, 1700000000 + index * 10 + 5))
        before = hashlib.sha256(open(db, "rb").read()).hexdigest()
        result = migrate(db, wtmp=wtmp, dry=True)
        after = hashlib.sha256(open(db, "rb").read()).hexdigest()
        check(result.returncode == 0, "dry-run rc")
        check("records_read = 10" in result.stdout, "dry-run records")
        check("sessions_paired = 5" in result.stdout, "dry-run sessions")
        check(before == after, "dry-run modified the database")

        result = migrate(db, wtmp=wtmp)
        check(result.returncode == 0, "migrate rc")
        data = inspect(db)
        check(data["events_total"] == 5, "migrated count")
        check(data["events_closed"] == 5, "migrated closed")
        check(data["events_pending"] == 0, "migrated pending")
        check(data["lastlog_entries"] == 5, "migrated lastlog")
        result = migrate(db, wtmp=wtmp)
        data = inspect(db)
        check(result.returncode == 0 and data["events_total"] == 5, "re-run duplicate")

        # Out-of-range tv_usec must not forge a shifted or extra login.
        fidelity_wtmp = os.path.join(directory, "fidelity.wtmp")
        with open(fidelity_wtmp, "wb") as handle:
            handle.write(utmp(7, "good", "pts/0", "", 10, 1700000100))
            handle.write(utmp(7, "badusec", "pts/1", "", 11, 1700000100, -1))
            handle.write(utmp(7, "overusec", "pts/2", "", 12, 1700000100, 1500000))
        fidelity_db = os.path.join(directory, "fidelity.db")
        make_db(fidelity_db)
        result = migrate(fidelity_db, wtmp=fidelity_wtmp)
        check(result.returncode == 0, "fidelity migration rc")
        check("sessions_paired = 1" in result.stdout, "fidelity paired count")
        check("corrupted_records = 2" in result.stdout, "fidelity corrupted count")
        check("invalid microseconds" in result.stderr, "fidelity timeval warning")
        with sqlite3.connect(fidelity_db) as handle:
            fidelity_rows = dict(handle.execute("SELECT user, timestamp_us FROM events"))
        check(fidelity_rows == {"good": 1700000100000000},
              f"fidelity timestamps: {fidelity_rows}")

        # btmp must share the canonical parser with lastb2 -f: non-USER_PROCESS
        # records are not fabricated as FAILED events.
        fidelity_btmp = os.path.join(directory, "fidelity.btmp")
        with open(fidelity_btmp, "wb") as handle:
            handle.write(utmp(8, "faked", "pts/0", "", 10, 1700000100))
            handle.write(utmp(7, "real", "ssh", "", 11, 1700000100))
        fidelity_btmp_db = os.path.join(directory, "fidelity-btmp.db")
        make_db(fidelity_btmp_db)
        result = migrate(fidelity_btmp_db, btmp=fidelity_btmp)
        check(result.returncode == 0, "btmp parser parity rc")
        check("failed_records = 1" in result.stdout, "btmp parser parity count")
        with sqlite3.connect(fidelity_btmp_db) as handle:
            btmp_users = [row[0] for row in handle.execute("SELECT user FROM events")]
        check(btmp_users == ["real"], f"btmp parser parity users: {btmp_users}")

        # A truncated lastlog must fail the whole transaction, never commit a
        # partial import as a clean success.
        truncated_lastlog = os.path.join(directory, "truncated.lastlog")
        with open(truncated_lastlog, "wb") as handle:
            handle.write(lastlog(1700003000, "pts/5", "last.example"))
            handle.write(b"x" * 100)
        trunc_ll_db = os.path.join(directory, "truncated-lastlog.db")
        make_db(trunc_ll_db)
        result = migrate(trunc_ll_db, wtmp=wtmp, lastlog_path=truncated_lastlog)
        check(result.returncode == 1, "truncated lastlog rc")
        check("truncated lastlog record" in result.stderr, "truncated lastlog warning")
        check(inspect(trunc_ll_db)["events_total"] == 0, "truncated lastlog rolled back")

        same_tty = os.path.join(directory, "same-tty.wtmp")
        with open(same_tty, "wb") as handle:
            handle.write(utmp(7, "same", "pts/9", "", 111, 1700000400))
            handle.write(utmp(7, "same", "pts/9", "", 222, 1700000401))
            handle.write(utmp(8, "same", "pts/9", "", 111, 1700000402))
            handle.write(utmp(8, "same", "pts/9", "", 222, 1700000403))
        same_db = os.path.join(directory, "same.db")
        make_db(same_db)
        result = migrate(same_db, wtmp=same_tty)
        check(result.returncode == 0, "same-tty migration rc")
        check(inspect(same_db)["events_total"] == 2, "same-tty session count")
        namespace = uuid.UUID("7d3e9a42-6b1c-5f80-9a2d-4c8e1b7f3a60")
        expected = {
            str(uuid.uuid5(namespace, "wtmp:same:1700000400000000:pts/9:111")): 1700000402000000,
            str(uuid.uuid5(namespace, "wtmp:same:1700000401000000:pts/9:222")): 1700000403000000,
        }
        with sqlite3.connect(same_db) as handle:
            rows = dict(handle.execute("SELECT event_id, logout_us FROM events"))
        check(rows == expected, f"same-tty pairing: {rows}")

        orphan = os.path.join(directory, "orphan.wtmp")
        with open(orphan, "wb") as handle:
            handle.write(utmp(7, "orphan", "tty9", "", 900, 1700000100))
        orphan_db = os.path.join(directory, "orphan.db")
        make_db(orphan_db)
        result = migrate(orphan_db, wtmp=orphan)
        check("orphan_logins = 1" in result.stdout, "orphan login stat")
        data = inspect(orphan_db)
        check(data["events_total"] == 1 and data["events_closed"] == 1, "orphan closed")

        logout_only = os.path.join(directory, "logout.wtmp")
        with open(logout_only, "wb") as handle:
            handle.write(utmp(8, "ghost", "tty8", "", 800, 1700000200))
        logout_db = os.path.join(directory, "logout.db")
        make_db(logout_db)
        result = migrate(logout_db, wtmp=logout_only)
        check("orphan_logouts = 1" in result.stdout, "orphan logout stat")
        check(inspect(logout_db)["events_total"] == 0, "orphan logout inserted")

        truncated = os.path.join(directory, "truncated.wtmp")
        with open(truncated, "wb") as handle:
            for index in range(9):
                handle.write(utmp(7, f"user{index}", f"pts/{index}", "", 100 + index,
                                  1700000300 + index))
            handle.write(b"x" * 100)
        trunc_db = os.path.join(directory, "truncated.db")
        make_db(trunc_db)
        result = migrate(trunc_db, wtmp=truncated)
        check(result.returncode == 0, "truncated rc")
        check("records_read = 9" in result.stdout, "truncated read count")
        check("corrupted_records = 1" in result.stdout, "truncated corruption count")

        backwards = os.path.join(directory, "backwards.wtmp")
        with open(backwards, "wb") as handle:
            handle.write(utmp(7, "clock", "tty7", "", 700, 1700001000))
            handle.write(utmp(8, "clock", "tty7", "", 700, 1700000000))
        back_db = os.path.join(directory, "backwards.db")
        make_db(back_db)
        result = migrate(back_db, wtmp=backwards)
        check("clock_regressions = 1" in result.stdout, "clock regression stat")
        check("clock went backwards" in result.stderr, "clock regression warning")

        collision_wtmp = os.path.join(directory, "collision.wtmp")
        collision_btmp = os.path.join(directory, "collision.btmp")
        with open(collision_wtmp, "wb") as handle:
            handle.write(utmp(7, "same", "pts/8", "", 333, 1700000500))
        with open(collision_btmp, "wb") as handle:
            handle.write(utmp(7, "same", "pts/8", "", 333, 1700000500))
        collision_db = os.path.join(directory, "collision.db")
        make_db(collision_db)
        result = migrate(collision_db, wtmp=collision_wtmp, btmp=collision_btmp)
        check(result.returncode == 0, "source collision migration rc")
        with sqlite3.connect(collision_db) as handle:
            ids = {row[0] for row in handle.execute("SELECT event_id FROM events")}
        expected_wtmp = str(uuid.uuid5(namespace, "wtmp:same:1700000500000000:pts/8:333"))
        expected_btmp = str(uuid.uuid5(namespace, "btmp:same:1700000500000000:pts/8:333"))
        check(ids == {expected_wtmp, expected_btmp}, f"source collision ids: {ids}")
        check(expected_wtmp != expected_btmp, "source collision not disambiguated")

        btmp = os.path.join(directory, "btmp")
        with open(btmp, "wb") as handle:
            handle.write(utmp(7, "baduser", "ssh", "192.0.2.9", 600, 1700002000))
        btmp_db = os.path.join(directory, "btmp.db")
        make_db(btmp_db)
        result = migrate(btmp_db, btmp=btmp)
        check("failed_records = 1" in result.stdout, "btmp count")
        check(inspect(btmp_db)["events_total"] == 1, "btmp inserted")

        userless_btmp = os.path.join(directory, "btmp-userless")
        with open(userless_btmp, "wb") as handle:
            handle.write(utmp(7, "", "ssh", "192.0.2.9", 601, 1700002001))
        userless_db = os.path.join(directory, "btmp-userless.db")
        make_db(userless_db)
        result = migrate(userless_db, btmp=userless_btmp)
        check(result.returncode == 0, f"userless btmp rc: {result.stderr}")
        check("corrupted_records = 1" in result.stdout, "userless btmp corruption count")
        check("userless failed-login record skipped" in result.stderr,
              "userless btmp warning")
        check(inspect(userless_db)["events_total"] == 0, "userless btmp not inserted")

        notime_btmp = os.path.join(directory, "btmp-notime")
        with open(notime_btmp, "wb") as handle:
            handle.write(utmp(7, "notime", "ssh", "192.0.2.9", 602, 0))
        notime_db = os.path.join(directory, "btmp-notime.db")
        make_db(notime_db)
        result = migrate(notime_db, btmp=notime_btmp)
        check(result.returncode == 0, f"btmp invalid time rc: {result.stderr}")
        check("corrupted_records = 1" in result.stdout, "btmp invalid time corruption count")
        check("invalid time skipped" in result.stderr, "btmp invalid time warning")
        check(inspect(notime_db)["events_total"] == 0, "btmp invalid time not inserted")

        lastlog_file = os.path.join(directory, "lastlog")
        with open(lastlog_file, "wb") as handle:
            handle.write(lastlog(1700003000, "pts/5", "last.example"))
        lastlog_db = os.path.join(directory, "lastlog.db")
        make_db(lastlog_db)
        result = migrate(lastlog_db, lastlog_path=lastlog_file)
        check("lastlog_entries = 1" in result.stdout, "lastlog count")
        check(inspect(lastlog_db)["lastlog_entries"] == 1, "lastlog inserted")

        unknown_lastlog = os.path.join(directory, "unknown.lastlog")
        with open(unknown_lastlog, "wb") as handle:
            handle.seek(999999 * LASTLOG)
            handle.write(lastlog(1700004000, "pts/6", "unknown.example"))
        unknown_db = os.path.join(directory, "unknown.db")
        make_db(unknown_db)
        result = migrate(unknown_db, lastlog_path=unknown_lastlog)
        check("unknown_uids = 1" in result.stdout, "unknown uid count")
        check("unknown uid 999999" in result.stderr, "unknown uid warning")

        noresolve_db = os.path.join(directory, "noresolve.db")
        make_db(noresolve_db)
        result = migrate(noresolve_db, lastlog_path=lastlog_file, extra=("--no-resolve",))
        check("lastlog_entries = 0" in result.stdout, "no-resolve lastlog count")
        check("--no-resolve selected" in result.stderr, "no-resolve warning")

        result = run(MIGRATE, "--bogus")
        check(result.returncode == 2, "migrate invalid option")

        result = migrate(db, wtmp=os.path.join(directory, "missing.wtmp"))
        check(result.returncode == 1, "explicit missing wtmp rc")
        check("cannot open" in result.stderr, "explicit missing wtmp message")

        wtmpdb_path = os.path.join(directory, "wtmpdb.db")
        make_wtmpdb(wtmpdb_path, [
            (1, 3, "alice", 1705314600000000, 1705318200000000, "pts/0",
             "192.0.2.1", "sshd"),
        ])
        wtmpdb_db = os.path.join(directory, "wtmpdb.sessd.db")
        make_db(wtmpdb_db)
        result = migrate(wtmpdb_db, extra=("--from-wtmpdb", wtmpdb_path))
        check(result.returncode == 0, f"wtmpdb rc: {result.stderr}")
        check("wtmpdb_sessions = 1" in result.stdout, "wtmpdb session count")
        check("wtmpdb_reboots = 0" in result.stdout, "wtmpdb reboot count")
        data = inspect(wtmpdb_db)
        check(data["events_total"] == 1 and data["events_closed"] == 1, "wtmpdb imported")
        with sqlite3.connect(wtmpdb_db) as handle:
            event_id = handle.execute("SELECT event_id FROM events").fetchone()[0]
        check(event_id == str(uuid.uuid5(namespace, "wtmpdb:1")), "wtmpdb event id")

        result = migrate(wtmpdb_db, extra=("--from-wtmpdb", wtmpdb_path))
        check(result.returncode == 0, "wtmpdb idempotent rc")
        check(inspect(wtmpdb_db)["events_total"] == 1, "wtmpdb idempotent count")

        ten_wtmpdb = os.path.join(directory, "wtmpdb-ten.db")
        ten_rows = []
        for index in range(10):
            login = 1705314600000000 + index * 3600000000
            logout = None if index == 9 else login + 1800000000
            ten_rows.append((index + 1, 3, f"user{index}", login, logout,
                             f"pts/{index}", "192.0.2.1", "sshd"))
        ten_rows.extend([
            (11, 1, "reboot", 1705311000000000, None, "~", "6.1.0-test", None),
            (12, 2, "runlevel", 1705311000000000, None, "~", None, None),
            (13, 0, "empty", None, None, None, None, None),
            (14, 8, "ghost", 1705311000000000, None, "tty9", None, None),
        ])
        make_wtmpdb(ten_wtmpdb, ten_rows)
        ten_db = os.path.join(directory, "wtmpdb-ten.sessd.db")
        make_db(ten_db)
        result = migrate(ten_db, extra=("--from-wtmpdb", ten_wtmpdb))
        check(result.returncode == 0, f"wtmpdb ten rc: {result.stderr}")
        check("wtmpdb_sessions = 10" in result.stdout, "wtmpdb ten sessions")
        check("wtmpdb_reboots = 1" in result.stdout, "wtmpdb reboot")
        check("wtmpdb_skipped = 3" in result.stdout, "wtmpdb skips")
        check("RUNLEVEL record 12 skipped" in result.stderr, "wtmpdb runlevel warning")
        check("unsupported wtmpdb record type 8" in result.stderr, "wtmpdb unknown warning")
        with sqlite3.connect(ten_db) as handle:
            reboots = handle.execute("SELECT COUNT(*) FROM events WHERE type = 3").fetchone()[0]
        check(reboots == 1, "wtmpdb reboot event")

        edge_path = os.path.join(directory, "wtmpdb-edge.db")
        make_wtmpdb(edge_path, [
            (0, 3, "zero", 100, None, "pts/0", "host", "sshd"),
            (1, 3, "", 100, None, "pts/1", "host", "sshd"),
            (2, 1, "", 100, None, "", None, None),
            (3, 3, "oversized", 100, None, "pts/3", "h" * 300, "sshd"),
            (4, 3, "badlogout", 100, 0, "pts/4", "host", "login"),
            (5, 3, "defaultsvc", 100, None, "pts/5", "host", None),
            (6, 3, "notime", 0, None, "pts/6", "host", "sshd"),
        ])
        edge_db = os.path.join(directory, "wtmpdb-edge.sessd.db")
        make_db(edge_db)
        result = migrate(edge_db, extra=("--from-wtmpdb", edge_path))
        check(result.returncode == 0, f"wtmpdb edge rc: {result.stderr}")
        check("wtmpdb_sessions = 2" in result.stdout, "wtmpdb edge sessions")
        check("wtmpdb_reboots = 1" in result.stdout, "wtmpdb edge reboots")
        check("wtmpdb_skipped = 4" in result.stdout, "wtmpdb edge skips")
        check("wtmpdb record with invalid ID skipped" in result.stderr,
              "wtmpdb invalid ID warning")
        check("has no user; skipped" in result.stderr, "wtmpdb empty user warning")
        check("has an oversized field; skipped" in result.stderr,
              "wtmpdb oversized field warning")
        check("has no valid login time; skipped" in result.stderr,
              "wtmpdb missing login warning")
        check("has an invalid logout time; left open" in result.stderr,
              "wtmpdb invalid logout warning")
        with sqlite3.connect(edge_db) as handle:
            users = {row[0] for row in handle.execute("SELECT user FROM events")}
            check(users == {"reboot", "badlogout", "defaultsvc"}, "wtmpdb edge users")
            reboot = handle.execute(
                "SELECT tty, service FROM events WHERE user = 'reboot'"
            ).fetchone()
            check(reboot == ("~", "wtmpdb"), "wtmpdb reboot defaults")
            bad_logout = handle.execute(
                "SELECT logout_us FROM events WHERE user = 'badlogout'"
            ).fetchone()[0]
            check(bad_logout is None, "wtmpdb invalid logout left open")
            service = handle.execute(
                "SELECT service FROM events WHERE user = 'defaultsvc'"
            ).fetchone()[0]
            check(service == "wtmpdb", "wtmpdb service default")

        for missing, _ in WTMPDB_COLUMNS:
            missing_path = os.path.join(directory, f"wtmpdb-missing-{missing}.db")
            make_wtmpdb_without(missing_path, missing)
            missing_db = os.path.join(directory, f"wtmpdb-missing-{missing}.sessd.db")
            make_db(missing_db)
            result = migrate(missing_db, extra=("--from-wtmpdb", missing_path))
            check(result.returncode == 1, f"wtmpdb missing {missing} rc")
            check(f"missing column {missing}" in result.stderr,
                  f"wtmpdb missing {missing} message")

        orphan_path = os.path.join(directory, "wtmpdb-orphan.db")
        make_wtmpdb(orphan_path, [
            (1, 3, "orphan", 1705314600000000, None, "pts/9", "", "login"),
        ])
        orphan_db = os.path.join(directory, "wtmpdb-orphan.sessd.db")
        make_db(orphan_db)
        result = migrate(orphan_db, extra=("--from-wtmpdb", orphan_path))
        check(result.returncode == 0, "wtmpdb orphan rc")
        check(inspect(orphan_db)["events_closed"] == 0, "wtmpdb orphan closed")
        with sqlite3.connect(orphan_db) as handle:
            logout_us = handle.execute("SELECT logout_us FROM events").fetchone()[0]
        check(logout_us is None, "wtmpdb orphan logout null")

        clock_path = os.path.join(directory, "wtmpdb-clock.db")
        make_wtmpdb(clock_path, [
            (1, 3, "clock", 1705314600000000, 1705311000000000, "tty7", "", "login"),
        ])
        clock_db = os.path.join(directory, "wtmpdb-clock.sessd.db")
        make_db(clock_db)
        result = migrate(clock_db, extra=("--from-wtmpdb", clock_path))
        check(result.returncode == 0, "wtmpdb clock rc")
        check("clock_regressions = 1" in result.stdout, "wtmpdb clock count")
        with sqlite3.connect(clock_db) as handle:
            login_us, logout_us = handle.execute(
                "SELECT timestamp_us, logout_us FROM events"
            ).fetchone()
        check(login_us == logout_us, "wtmpdb clock clamp")

        corrupt_wtmpdb = os.path.join(directory, "wtmpdb-corrupt.db")
        with sqlite3.connect(corrupt_wtmpdb) as handle:
            handle.execute("CREATE TABLE not_wtmp(ID INTEGER PRIMARY KEY)")
        bad_db = os.path.join(directory, "wtmpdb-bad.sessd.db")
        make_db(bad_db)
        result = migrate(bad_db, extra=("--from-wtmpdb", corrupt_wtmpdb))
        check(result.returncode == 1, "wtmpdb corrupt schema rc")
        check("wtmpdb schema mismatch: no wtmp table" in result.stderr,
              "wtmpdb corrupt schema message")

        cross_db = os.path.join(directory, "wtmpdb-cross.sessd.db")
        make_db(cross_db)
        result = migrate(cross_db, wtmp=wtmp, extra=("--from-wtmpdb", wtmpdb_path))
        check(result.returncode == 0, "wtmpdb cross-format rc")
        check(inspect(cross_db)["events_total"] == 6, "wtmpdb cross-format count")
        with sqlite3.connect(cross_db) as handle:
            ids = {row[0] for row in handle.execute("SELECT event_id FROM events")}
        check(str(uuid.uuid5(namespace, "wtmpdb:1")) in ids, "wtmpdb cross-format id")
        check(str(uuid.uuid5(namespace, "wtmp:user0:1700000000000000:pts/0:100")) in ids,
              "wtmp cross-format id")

        dry_db = os.path.join(directory, "wtmpdb-dry.sessd.db")
        make_db(dry_db)
        before = hashlib.sha256(open(dry_db, "rb").read()).hexdigest()
        result = migrate(dry_db, dry=True, extra=("--from-wtmpdb", wtmpdb_path))
        after = hashlib.sha256(open(dry_db, "rb").read()).hexdigest()
        check(result.returncode == 0, "wtmpdb dry-run rc")
        check("wtmpdb_sessions = 1" in result.stdout, "wtmpdb dry-run count")
        check(before == after, "wtmpdb dry-run modified the database")

        lastlog2_path = os.path.join(directory, "lastlog2.db")
        make_lastlog2(lastlog2_path, [
            (f"user{index}", 1705314600 + index * 3600, f"pts/{index}",
             f"192.0.2.{index + 1}", "sshd")
            for index in range(5)
        ])
        lastlog2_db = os.path.join(directory, "lastlog2.sessd.db")
        make_db(lastlog2_db)
        result = migrate(lastlog2_db, extra=("--from-lastlog2", lastlog2_path))
        check(result.returncode == 0, f"lastlog2 rc: {result.stderr}")
        check("lastlog2_entries = 5" in result.stdout, "lastlog2 five entries")
        check(inspect(lastlog2_db)["lastlog_entries"] == 5, "lastlog2 imported")
        with sqlite3.connect(lastlog2_db) as handle:
            rows = list(handle.execute(
                "SELECT user,last_timestamp_us,last_tty,last_host,last_service "
                "FROM lastlog ORDER BY user"
            ))
        check(rows[0] == ("user0", 1705314600000000, "pts/0", "192.0.2.1", "sshd"),
              "lastlog2 row values")

        result = migrate(lastlog2_db, extra=("--from-lastlog2", lastlog2_path))
        check(result.returncode == 0, "lastlog2 idempotent rc")
        check("lastlog2_entries = 0" in result.stdout, "lastlog2 idempotent entries")
        check("lastlog2_skipped = 5" in result.stdout, "lastlog2 idempotent skips")
        check(inspect(lastlog2_db)["lastlog_entries"] == 5, "lastlog2 idempotent count")

        zero_lastlog2 = os.path.join(directory, "lastlog2-zero.db")
        make_lastlog2(zero_lastlog2, [("never", 0, "pts/0", "", "login")])
        zero_db = os.path.join(directory, "lastlog2-zero.sessd.db")
        make_db(zero_db)
        result = migrate(zero_db, extra=("--from-lastlog2", zero_lastlog2))
        check(result.returncode == 0, "lastlog2 zero rc")
        check("lastlog2_entries = 0" in result.stdout, "lastlog2 zero entries")
        check("lastlog2_skipped = 1" in result.stdout, "lastlog2 zero skips")
        check("has no login time" in result.stderr, "lastlog2 zero warning")

        null_lastlog2 = os.path.join(directory, "lastlog2-null.db")
        make_lastlog2(null_lastlog2, [("notty", 1705314600, None, None, None)])
        null_db = os.path.join(directory, "lastlog2-null.sessd.db")
        make_db(null_db)
        result = migrate(null_db, extra=("--from-lastlog2", null_lastlog2))
        check(result.returncode == 0, "lastlog2 null tty rc")
        with sqlite3.connect(null_db) as handle:
            null_row = handle.execute("SELECT last_tty,last_service FROM lastlog").fetchone()
        check(null_row == ("", "lastlog2"), "lastlog2 null tty values")

        newer_lastlog2 = os.path.join(directory, "lastlog2-newer.db")
        make_lastlog2(newer_lastlog2, [("root", 1705318200, "pts/9", "newer.example", "sshd")])
        newer_db = os.path.join(directory, "lastlog2-newer.sessd.db")
        make_db(newer_db)
        result = migrate(newer_db, lastlog_path=lastlog_file,
                         extra=("--from-lastlog2", newer_lastlog2))
        check(result.returncode == 0, "lastlog2 newer rc")
        with sqlite3.connect(newer_db) as handle:
            newer_row = handle.execute("SELECT last_timestamp_us,last_tty FROM lastlog").fetchone()
        check(newer_row == (1705318200000000, "pts/9"), "lastlog2 newer wins")

        older_lastlog2 = os.path.join(directory, "lastlog2-older.db")
        make_lastlog2(older_lastlog2, [("root", 1699999000, "pts/8", "older.example", "sshd")])
        older_db = os.path.join(directory, "lastlog2-older.sessd.db")
        make_db(older_db)
        result = migrate(older_db, lastlog_path=lastlog_file,
                         extra=("--from-lastlog2", older_lastlog2))
        check(result.returncode == 0, "lastlog2 older rc")
        check("lastlog2_entries = 0" in result.stdout, "lastlog2 older skip")
        with sqlite3.connect(older_db) as handle:
            older_row = handle.execute("SELECT last_timestamp_us,last_tty FROM lastlog").fetchone()
        check(older_row == (1700003000000000, "pts/5"), "lastlog2 older loses")

        corrupt_lastlog2 = os.path.join(directory, "lastlog2-corrupt.db")
        with sqlite3.connect(corrupt_lastlog2) as handle:
            handle.execute("CREATE TABLE not_lastlog2(Name TEXT PRIMARY KEY)")
        bad_lastlog2_db = os.path.join(directory, "lastlog2-bad.sessd.db")
        make_db(bad_lastlog2_db)
        result = migrate(bad_lastlog2_db, extra=("--from-lastlog2", corrupt_lastlog2))
        check(result.returncode == 1, "lastlog2 corrupt rc")
        check("lastlog2 schema mismatch: no Lastlog2 table" in result.stderr,
              "lastlog2 corrupt message")

        dry_lastlog2 = os.path.join(directory, "lastlog2-dry.sessd.db")
        make_db(dry_lastlog2)
        before = hashlib.sha256(open(dry_lastlog2, "rb").read()).hexdigest()
        result = migrate(dry_lastlog2, dry=True, extra=("--from-lastlog2", lastlog2_path))
        after = hashlib.sha256(open(dry_lastlog2, "rb").read()).hexdigest()
        check(result.returncode == 0, "lastlog2 dry-run rc")
        check("lastlog2_entries = 5" in result.stdout, "lastlog2 dry-run count")
        check(before == after, "lastlog2 dry-run modified the database")

        corrupt_db = os.path.join(directory, "corrupt.db")
        make_db(corrupt_db)
        with open(corrupt_db, "r+b") as handle:
            handle.seek(4096)
            handle.write(b"\xff" * 64)
        result = run(INSPECT, "--db", corrupt_db)
        check(result.returncode == 3, f"corrupt inspect rc={result.returncode}")
        check("corrupt" in result.stderr.lower(), "corrupt inspect message")
        result = run(INSPECT, "--db", corrupt_db, "--json")
        check(result.returncode == 3, "corrupt inspect json rc")
        check(json.loads(result.stdout)["corrupted"] is True, "corrupt inspect json")

        result = run(INSPECT, "--db", os.path.join(directory, "missing.db"))
        check(result.returncode == 1, "missing database rc")
        result = run(INSPECT, "--bogus")
        check(result.returncode == 2, "inspect invalid option")

        for binary, name in ((MIGRATE, "migrate"), (INSPECT, "inspect")):
            result = run(binary, "--help")
            check(result.returncode == 0 and "Usage:" in result.stdout, f"{name} help")
            result = run(binary, "--version")
            check(result.returncode == 0 and "0.1.0" in result.stdout, f"{name} version")
    finally:
        for entry in os.listdir(directory):
            try:
                os.unlink(os.path.join(directory, entry))
            except OSError:
                pass
        os.rmdir(directory)

    if failures:
        for failure in failures:
            print(f"FAIL: {failure}", file=sys.stderr)
        return 1
    print("tools: all checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
