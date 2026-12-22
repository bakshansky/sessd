#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Count sessions in a sessd SQLite database.

Integration scripts use this instead of parsing last2 output: the number of
rows in the DB is the ground truth, which a CLI's formatting or exit status
cannot give us. The status codes below match the daemon's event enum; keep them
in sync when that enum change.
"""
import sqlite3
import sys

if len(sys.argv) != 5:
    raise SystemExit("usage: db_session_count.py DB USER SERVICE open|closed|total|failed")
path, user, service, state = sys.argv[1:]
connection = sqlite3.connect(path, timeout=5)
try:
    if state == "open":
        query = ("SELECT COUNT(*) FROM events WHERE user = ? AND service = ? "
                 "AND status = 1 AND logout_us IS NULL")
    elif state == "closed":
        query = ("SELECT COUNT(*) FROM events WHERE user = ? AND service = ? "
                 "AND status = 2")
    elif state == "total":
        query = "SELECT COUNT(*) FROM events WHERE user = ? AND service = ?"
    elif state == "failed":
        query = "SELECT COUNT(*) FROM events WHERE user = ? AND service = ? AND type = 4"
    else:
        raise SystemExit("state must be open, closed, total, or failed")
    print(connection.execute(query, (user, service)).fetchone()[0])
finally:
    connection.close()
