#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Maintenance operations for sessd-inspect: stats, full integrity_check, and
# VACUUM/WAL truncation. These run against a throwaway DB because VACUUM rewrites
# the file and integrity_check must also be exercised on a deliberately corrupt
# copy, neither of which is safe on a real history database.

set -eu

MIGRATE=${1:?usage: inspect_maintenance.sh SESSD-MIGRATE SESSD-INSPECT}
INSPECT=${2:?usage: inspect_maintenance.sh SESSD-MIGRATE SESSD-INSPECT}
TMP=$(mktemp -d /tmp/sessd-inspect-maintenance.XXXXXX)
DB="$TMP/history.db"
CORRUPT="$TMP/corrupt.db"

cleanup() {
	rm -rf "$TMP"
}
trap cleanup 0 1 2 15

fail() {
	echo "inspect-maintenance: $*" >&2
	exit 1
}

"$MIGRATE" --db "$DB" --wtmp /dev/null --btmp /dev/null --lastlog /dev/null >/dev/null 2>&1 ||
	fail "cannot create database"

python3 - "$DB" <<'PY'
import sqlite3
import sys

connection = sqlite3.connect(sys.argv[1])
row = []
for index in range(10000):
	connection.execute(
		"INSERT INTO events (session_id, timestamp_us, type, status, user, tty, host, "
		"service, event_id, created_us) VALUES (?, ?, 1, 1, ?, 'pts/0', ?, 'sshd', ?, ?)",
		(
			f"sandbox-session-{index:06d}",
			1700000000000000 + index,
			f"user-{index:06d}-" + ("x" * 180),
			"host-" + ("y" * 180),
			f"sandbox-event-{index:06d}",
			1700000000000000 + index,
		),
	)
connection.commit()
connection.close()
PY

before=$(stat -c %s "$DB")
"$INSPECT" --db "$DB" --vacuum --json >"$TMP/vacuum.json" ||
	fail "--vacuum failed"
after=$(stat -c %s "$DB")
[ "$after" -lt "$before" ] ||
	fail "VACUUM did not shrink the database ($before -> $after)"
grep -q '"vacuum": "ok"' "$TMP/vacuum.json" || fail "--vacuum JSON lacks status"

# A second writer holding an exclusive lock must make vacuum fail with exit 1
# and a lock diagnostic. Silently succeeding here would mean we ignored
# SQLITE_BUSY, and a vacuum that run while another writer hold the lock can hand
# back a corrupt database.
python3 - "$DB" "$TMP/locked" "$TMP/release" <<'PY' &
import os
import sqlite3
import sys
import time

connection = sqlite3.connect(sys.argv[1])
connection.execute("PRAGMA journal_mode = DELETE")
connection.execute("BEGIN EXCLUSIVE")
open(sys.argv[2], "w").close()
while not os.path.exists(sys.argv[3]):
	time.sleep(0.05)
connection.rollback()
connection.close()
PY
locker=$!
i=0
while [ ! -f "$TMP/locked" ]; do
	[ "$i" -ge 200 ] && fail "locker did not acquire the database lock"
	sleep 0.05
	i=$((i + 1))
done
set +e
"$INSPECT" --db "$DB" --vacuum >"$TMP/vacuum-busy.out" 2>"$TMP/vacuum-busy.err"
status=$?
set -e
touch "$TMP/release"
wait "$locker"
[ "$status" -eq 1 ] || fail "busy vacuum exit $status, expected 1"
grep -qi "lock\|busy" "$TMP/vacuum-busy.err" || fail "busy vacuum did not report a lock"

"$INSPECT" --db "$DB" --integrity-check --json >"$TMP/integrity.json" ||
	fail "--integrity-check failed on a healthy database"
grep -q '"corrupted": false' "$TMP/integrity.json" ||
	fail "healthy integrity JSON did not report corrupted=false"

"$INSPECT" --db "$DB" --stats --json >"$TMP/stats.json" || fail "--stats failed"
for field in db_size_bytes wal_size_bytes events_total lastlog_entries \
	oldest_event_us newest_event_us; do
	grep -q "\"$field\"" "$TMP/stats.json" || fail "--stats JSON lacks $field"
done
grep -q '"events_confirmed": 10000' "$TMP/stats.json" ||
	fail "--stats did not count 10000 confirmed events"

cp "$DB" "$CORRUPT"
python3 - "$CORRUPT" <<'PY'
import sys
with open(sys.argv[1], "r+b") as handle:
	handle.seek(4096)
	handle.write(b"\xff" * 128)
PY
set +e
"$INSPECT" --db "$CORRUPT" --integrity-check --json >"$TMP/corrupt.json" 2>"$TMP/corrupt.err"
status=$?
set -e
[ "$status" -eq 2 ] || fail "corrupt integrity exit $status, expected 2"
grep -q '"corrupted": true' "$TMP/corrupt.json" || fail "corrupt integrity JSON not marked"

echo "inspect-maintenance: ok"
