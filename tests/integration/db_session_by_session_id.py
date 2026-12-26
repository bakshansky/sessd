#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Wait for one login event by session_id and report its container field.

Usage: db_session_by_session_id.py DB SESSION_ID|latest open|closed [TIMEOUT_SECONDS]

Exit 0 and print "session=<id> container=<value>" when the requested state is
observed. Exit 1 on timeout. The session id is the authoritative kernel-pidfd
binding key: a client in a private PID namespace can report a namespace-local
SO_PEERCRED.pid that is meaningless on the host, so identity is never matched
by pid.
"""
import sqlite3
import sys
import time

if len(sys.argv) not in (3, 4, 5, 6):
    raise SystemExit(
        "usage: db_session_by_session_id.py DB [SESSION_ID|latest] open|closed [TIMEOUT_SECONDS]"
    )

args = sys.argv[1:]
path = args[0]
if args[1] == "latest":
    session_id, state = None, args[2]
    timeout = float(args[3]) if len(args) >= 4 else 20.0
else:
    session_id, state = args[1], args[2]
    timeout = float(args[3]) if len(args) >= 4 else 20.0
if state not in ("open", "closed"):
    raise SystemExit("state must be open or closed")

connection = sqlite3.connect(path, timeout=5)
deadline = time.monotonic() + timeout
try:
    while time.monotonic() < deadline:
        if session_id is None:
            row = connection.execute(
                "SELECT session_id, status, logout_us, container FROM events "
                "WHERE type = 1 AND user = 'root' AND (container IS NULL OR container = '') "
                "ORDER BY id DESC LIMIT 1"
            ).fetchone()
        else:
            row = connection.execute(
                "SELECT session_id, status, logout_us, container FROM events "
                "WHERE type = 1 AND session_id = ? ORDER BY id DESC LIMIT 1",
                (session_id,),
            ).fetchone()
        if row is not None:
            found_id, status, logout_us, container = row
            if state == "open" and status == 1 and logout_us is None:
                print(f"session={found_id} container={container or ''}")
                raise SystemExit(0)
            if state == "closed" and status == 2 and logout_us is not None:
                print(f"session={found_id} container={container or ''}")
                raise SystemExit(0)
        time.sleep(0.1)
finally:
    connection.close()

raise SystemExit(1)
