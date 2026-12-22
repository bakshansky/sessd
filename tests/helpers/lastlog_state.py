#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Print the sessd lastlog rows in a deterministic order.

ORDER BY user is not cosmetic: without it SQLite returns rows in insertion
order, which change from one writer to the next, and the golden fixtures compare
output byte-for-byte. The empty string for NULL keep the pipe format stable too,
so a missing host shows as an empty field rather than the text 'None'.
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
                "SELECT user,last_timestamp_us,last_tty,last_host,last_service "
                "FROM lastlog ORDER BY user"
            )
        )
    finally:
        connection.close()
    print("user|timestamp_us|tty|host|service")
    for row in rows:
        print("|".join("" if value is None else str(value) for value in row))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
