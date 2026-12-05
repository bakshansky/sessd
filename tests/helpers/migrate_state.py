#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Print a deterministic summary of a migrated sessd database.

Golden tests compare this output byte-for-byte. Keep the order of rows sorted
by event_id and the counts printed with sorted keys: unordered SQL rows would
make the same database produce a different summary on each run, and a diff
would then point at the harness instead of a real migration bug. Its not the
kind of bug you want to chase at 3 a.m., so we sort on purpose.
"""

import sqlite3
import sys


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} DB", file=sys.stderr)
        return 2
    connection = sqlite3.connect(sys.argv[1])
    try:
        rows = list(
            connection.execute(
                "SELECT event_id,type,status,user,tty,timestamp_us,logout_us "
                "FROM events ORDER BY event_id"
            )
        )
        counts = {
            "events_total": len(rows),
            "events_login": sum(1 for row in rows if row[1] == 1),
            "events_failed": sum(1 for row in rows if row[1] == 4),
            "events_reboot": sum(1 for row in rows if row[1] == 3),
            "events_closed": sum(1 for row in rows if row[2] == 2),
        }
        lastlog = connection.execute("SELECT COUNT(*) FROM lastlog").fetchone()[0]
    finally:
        connection.close()

    for event_id, event_type, status, user, tty, login_us, logout_us in rows:
        print(
            f"{event_id} type={event_type} status={status} user={user} tty={tty} "
            f"login_us={login_us} logout_us={logout_us}"
        )
    for key in sorted(counts):
        print(f"{key}={counts[key]}")
    print(f"lastlog_entries={lastlog}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
