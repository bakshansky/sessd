#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Wait for one login event by pid and report its container field.

Usage: db_session_by_pid.py DB PID open|closed [TIMEOUT_SECONDS]

Exit 0 and print "container=<value>" when the requested state is observed.
Exit 1 on timeout. The pid is the host pid recorded by the daemon.
"""
import sqlite3
import sys
import time

if len(sys.argv) not in (4, 5):
    raise SystemExit("usage: db_session_by_pid.py DB PID open|closed [TIMEOUT_SECONDS]")

path, pid_text, state = sys.argv[1:4]
timeout = float(sys.argv[4]) if len(sys.argv) == 5 else 20.0
pid = int(pid_text)
if state not in ("open", "closed"):
    raise SystemExit("state must be open or closed")

connection = sqlite3.connect(path, timeout=5)
deadline = time.monotonic() + timeout
try:
    while time.monotonic() < deadline:
        row = connection.execute(
            "SELECT status, logout_us, container FROM events "
            "WHERE type = 1 AND pid = ? ORDER BY id DESC LIMIT 1",
            (pid,),
        ).fetchone()
        if row is not None:
            status, logout_us, container = row
            if state == "open" and status == 1 and logout_us is None:
                print(f"container={container or ''}")
                raise SystemExit(0)
            if state == "closed" and status == 2 and logout_us is not None:
                print(f"container={container or ''}")
                raise SystemExit(0)
        time.sleep(0.1)
finally:
    connection.close()

raise SystemExit(1)
