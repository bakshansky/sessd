#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Client integration: seed the history database directly, start the daemon,
# and compare the session-oriented clients with a 384-byte wtmp and classic
# last where the platform provides util-linux last -f.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
SESSD=$1
LAST2=$2
WHO2=$3
LASTLOG2=$4
LASTB2=$5
WCHECK="$ROOT/tests/helpers/wtmp_check.py"
TMP=$(mktemp -d /tmp/sessd-clients.XXXXXX)
DAEMON_PID=""

fail() {
	echo "clients-integration: $*" >&2
	for file in "$TMP"/*.err "$TMP"/*.out; do
		[ -f "$file" ] && { echo "--- $file" >&2; tail -20 "$file" >&2; }
	done
	exit 1
}

cleanup() {
	[ -n "$DAEMON_PID" ] && kill "$DAEMON_PID" 2>/dev/null || true
	rm -rf "$TMP" 2>/dev/null || true
}
trap cleanup 0 1 2 15

start_daemon() {
	"$ROOT/tests/helpers/daemon_launcher.sh" "$SESSD" --foreground --config "$TMP/sessd.conf" >"$TMP/daemon.out" 2>"$TMP/daemon.err" &
	DAEMON_PID=$!
	i=0
	while [ "$i" -lt 100 ]; do
		[ -S "$TMP/io.sessd" ] && break
		sleep 0.1
		i=$((i + 1))
	done
	[ -S "$TMP/io.sessd" ] || fail "daemon socket did not appear"
}

stop_daemon() {
	[ -n "$DAEMON_PID" ] || return 0
	kill "$DAEMON_PID" 2>/dev/null || true
	i=0
	while kill -0 "$DAEMON_PID" 2>/dev/null && [ "$i" -lt 100 ]; do
		sleep 0.1
		i=$((i + 1))
	done
	wait "$DAEMON_PID" 2>/dev/null || true
	DAEMON_PID=""
	rm -f "$TMP/io.sessd"
}

[ -x "$SESSD" ] || fail "daemon not found: $SESSD"
[ -x "$LAST2" ] || fail "last2 not found: $LAST2"
[ -x "$WHO2" ] || fail "who2 not found: $WHO2"
[ -x "$LASTLOG2" ] || fail "lastlog2 not found: $LASTLOG2"
[ -x "$LASTB2" ] || fail "lastb2 not found: $LASTB2"

cat >"$TMP/sessd.conf" <<CONF
[general]
db_path = $TMP/history.db
socket_path = $TMP/io.sessd
live_state = disabled
log_level = debug
CONF

# First start creates the schema; we insert the fixture directly only after that, because sqlite reject an INSERT into a table that does not exist yet.
start_daemon
stop_daemon
python3 - "$TMP/history.db" "$TMP/wtmp" <<'PY'
import sqlite3
import struct
import sys
import time

db_path, wtmp_path = sys.argv[1], sys.argv[2]
now = int(time.time())
now_us = now * 1_000_000
db = sqlite3.connect(db_path)
db.execute(
	"INSERT INTO events (session_id,event_id,timestamp_us,type,status,user,tty,host,service,"
	"source_ip,container,pid,boot_id,logout_us,created_us) "
	"VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
	("s-alice", "clients-alice", now_us - 60_000_000, 1, 1, "alice", "pts/0",
	 "198.51.100.1", "sshd", "", "", 100, None, None, now_us),
)
db.execute(
	"INSERT INTO events (session_id,event_id,timestamp_us,type,status,user,tty,host,service,"
	"source_ip,container,pid,boot_id,logout_us,created_us) "
	"VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
	("s-bob", "clients-bob", now_us - 120_000_000, 1, 1, "bob", "tty1",
	 "", "login", "", "", 200, None, None, now_us),
)
db.execute(
	"UPDATE events SET status=2, logout_us=? WHERE session_id='s-bob'",
	(now_us - 30_000_000,),
)
db.execute(
	"INSERT INTO events (session_id,event_id,timestamp_us,type,status,user,tty,host,service,"
	"source_ip,container,pid,boot_id,logout_us,created_us) "
	"VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
	("s-failed", "clients-failed", now_us - 10_000_000, 4, 2, "mallory", "ssh",
	 "203.0.113.9", "sshd", "", "", 0, "", now_us - 10_000_000, now_us),
)
db.commit()
db.close()

layout = struct.Struct("<h2xi32s4s32s256s2hiii4i20s")
def record(kind, user, line, host, pid, sec):
	return layout.pack(kind, pid, line.encode(), b"", user.encode(), host.encode(),
					   0, 0, 0, sec, 0, 0, 0, 0, 0, b"")

with open(wtmp_path, "wb") as handle:
	handle.write(record(7, "alice", "pts/0", "198.51.100.1", 100, now - 60))
	handle.write(record(7, "bob", "tty1", "", 200, now - 120))
	handle.write(record(8, "bob", "tty1", "", 200, now - 30))
PY
start_daemon
python3 - "$TMP/history.db" <<'PY'
import sqlite3, sys
db = sqlite3.connect(sys.argv[1])
db.execute("UPDATE events SET status=1, logout_us=NULL WHERE session_id='s-alice'")
db.commit()
db.close()
PY

"$LAST2" --socket "$TMP/io.sessd" >"$TMP/last2.out" 2>"$TMP/last2.err" ||
	fail "last2 failed"
grep -q alice "$TMP/last2.out" || fail "last2 did not show alice"
grep -q bob "$TMP/last2.out" || fail "last2 did not show bob"
grep -q "still logged in" "$TMP/last2.out" || fail "last2 did not mark the open session"
"$LAST2" --socket "$TMP/io.sessd" --json >"$TMP/last2.json" ||
	fail "last2 --json failed"
"$LAST2" --socket "$TMP/io.sessd" --since @0 --until 2100-01-01 --json \
	>"$TMP/last2-range.json" || fail "last2 --since/--until failed"
python3 - "$TMP/last2.json" <<'PY'
import json, sys
sessions = json.load(open(sys.argv[1]))["sessions"]
assert len(sessions) == 2, sessions
by_user = {session["user"]: session for session in sessions}
assert set(by_user) == {"alice", "bob"}, sessions
assert by_user["alice"]["still_logged_in"] is True, by_user["alice"]
assert by_user["alice"]["logout_known"] is False, by_user["alice"]
assert by_user["bob"]["still_logged_in"] is False, by_user["bob"]
assert by_user["bob"]["logout_known"] is True, by_user["bob"]
PY

"$LAST2" -f "$TMP/wtmp" >"$TMP/last2-offline.out" 2>"$TMP/last2-offline.err" ||
	fail "last2 -f failed"
grep -q alice "$TMP/last2-offline.out" || fail "last2 -f did not show alice"
grep -q bob "$TMP/last2-offline.out" || fail "last2 -f did not show bob"
grep -q "still logged in" "$TMP/last2-offline.out" ||
	fail "last2 -f did not mark the open session"
"$LAST2" -f "$TMP/wtmp" --json >"$TMP/last2-offline.json" ||
	fail "last2 -f --json failed"
python3 - "$TMP/last2-offline.json" <<'PY'
import json, sys
sessions = json.load(open(sys.argv[1]))["sessions"]
assert len(sessions) == 2, sessions
by_user = {session["user"]: session for session in sessions}
assert set(by_user) == {"alice", "bob"}, sessions
assert by_user["alice"]["still_logged_in"] is True, by_user["alice"]
assert by_user["alice"]["logout_known"] is False, by_user["alice"]
assert by_user["bob"]["still_logged_in"] is False, by_user["bob"]
assert by_user["bob"]["logout_known"] is True, by_user["bob"]
assert by_user["bob"]["logout_us"] - by_user["bob"]["login_us"] == 90_000_000, by_user["bob"]
PY
echo "clients-integration: offline-vs-daemon wtmp cross-checked"

# The fixture writer above packs a 384-byte wtmp using the x86_64 glibc utmp
# layout (<h2xi32s4s32s256s2hiii4i20s>). util-linux last interprets the host's
# native utmp layout, so on aarch64 it cannot read this fixture even though
# last2 -f reads all 384-byte files portably. Gate only the classic last
# cross-check on the matching architecture; all other client checks still run.
host_arch=$(uname -m)
case "$host_arch" in
	x86_64|amd64) classic_last_layout=1 ;;
	aarch64|arm64)
		classic_last_layout=0
		echo "clients-integration: SKIP classic last -f fixture cross-check ($host_arch utmp layout differs from x86_64 fixture)"
		;;
	*)
		classic_last_layout=0
		echo "clients-integration: SKIP classic last -f fixture cross-check (unsupported utmp layout: $host_arch)"
		;;
esac

if [ "$classic_last_layout" -eq 1 ] && command -v last >/dev/null 2>&1 && last --help 2>&1 | grep -q -- '-f'; then
	last -f "$TMP/wtmp" >"$TMP/last.out" 2>"$TMP/last.err" || fail "classic last failed"
	grep -q alice "$TMP/last.out" || fail "classic last did not show alice"
	grep -q bob "$TMP/last.out" || fail "classic last did not show bob"
	python3 "$WCHECK" "$TMP/wtmp" alice login 1 >/dev/null || fail "alice wtmp login missing"
	python3 "$WCHECK" "$TMP/wtmp" bob login 1 >/dev/null || fail "bob wtmp login missing"
	python3 "$WCHECK" "$TMP/wtmp" bob logout 1 >/dev/null || fail "bob wtmp logout missing"
	python3 - "$TMP/last2.json" "$TMP/last2-offline.json" "$TMP/last.out" <<'PY'
import json, sys
sessions = json.load(open(sys.argv[1]))["sessions"]
offline = json.load(open(sys.argv[2]))["sessions"]
last2_users = {session["user"] for session in sessions}
offline_users = {session["user"] for session in offline}
last_users = set()
for line in open(sys.argv[3]):
	fields = line.split()
	if not fields or fields[0] in {"USER", "wtmp", "reboot"}:
		continue
	last_users.add(fields[0])
assert last2_users == last_users, (last2_users, last_users)
assert offline_users == last_users, (offline_users, last_users)
PY
	echo "clients-integration: classic last -f cross-checked"
	if [ -r /var/log/wtmp ] && [ -s /var/log/wtmp ]; then
		"$LAST2" -f /var/log/wtmp -n 1000 >"$TMP/last2-system.out" 2>"$TMP/last2-system.err" ||
			fail "last2 -f /var/log/wtmp failed"
		last -f /var/log/wtmp -n 1000 >"$TMP/last-system.out" 2>"$TMP/last-system.err" ||
			fail "classic last failed on /var/log/wtmp"
		python3 - "$TMP/last2-system.out" "$TMP/last-system.out" <<'PY'
import sys

def users(path):
	found = set()
	for line in open(path, errors="replace"):
		fields = line.split()
		if not fields or fields[0] in {"USER", "wtmp", "reboot"}:
			continue
		found.add(fields[0])
	return found

offline = users(sys.argv[1])
classic = users(sys.argv[2])
assert offline <= classic, (offline - classic)
PY
		echo "clients-integration: real /var/log/wtmp cross-checked"
	else
		echo "clients-integration: SKIP real /var/log/wtmp (not present or unreadable)"
	fi
else
	if [ "$classic_last_layout" -eq 1 ]; then
		echo "clients-integration: SKIP classic last -f (binary unavailable; Debian trixie removed last)"
	fi
fi

"$WHO2" --socket "$TMP/io.sessd" >"$TMP/who2.out" 2>"$TMP/who2.err" || fail "who2 failed"
grep -q alice "$TMP/who2.out" || fail "who2 did not show alice"
if grep -q bob "$TMP/who2.out"; then
	fail "who2 showed the closed bob session"
fi
grep -q '?' "$TMP/who2.out" || fail "who2 did not mark unknown idle"
"$WHO2" --socket "$TMP/io.sessd" --json >"$TMP/who2.json" || fail "who2 --json failed"
python3 - "$TMP/who2.json" <<'PY'
import json, sys
sessions = json.load(open(sys.argv[1]))["sessions"]
assert len(sessions) == 1 and sessions[0]["user"] == "alice", sessions
assert sessions[0]["idle_known"] is False, sessions[0]
assert sessions[0]["logout_known"] is False, sessions[0]
PY

"$LASTLOG2" --socket "$TMP/io.sessd" -u alice >"$TMP/lastlog.out" 2>"$TMP/lastlog.err" ||
	fail "lastlog2 failed"
grep -q alice "$TMP/lastlog.out" || fail "lastlog2 did not show alice"
"$LASTLOG2" --socket "$TMP/io.sessd" -u nobody >"$TMP/lastlog-none.out" 2>"$TMP/lastlog-none.err" ||
	fail "lastlog2 unknown user failed"
grep -q "Never logged in" "$TMP/lastlog-none.out" || fail "lastlog2 never marker missing"
"$LASTLOG2" --socket "$TMP/io.sessd" --json >"$TMP/lastlog.json" ||
	fail "lastlog2 --json failed"
python3 - "$TMP/lastlog.json" <<'PY'
import json, sys
entries = json.load(open(sys.argv[1]))["entries"]
assert len(entries) == 2, entries
assert {entry["user"] for entry in entries} == {"alice", "bob"}, entries
PY

if [ "$(id -u)" -eq 0 ]; then
	"$LASTB2" --socket "$TMP/io.sessd" >"$TMP/lastb.out" 2>"$TMP/lastb.err" ||
		fail "lastb2 failed"
	grep -q mallory "$TMP/lastb.out" || fail "lastb2 did not show the failed user"
	"$LASTB2" --socket "$TMP/io.sessd" --json >"$TMP/lastb.json" ||
		fail "lastb2 --json failed"
	python3 - "$TMP/lastb.json" <<'PY'
import json, sys
entries = json.load(open(sys.argv[1]))["entries"]
assert len(entries) == 1 and entries[0]["user"] == "mallory", entries
PY
else
	if "$LASTB2" --socket "$TMP/io.sessd" >"$TMP/lastb.out" 2>"$TMP/lastb.err"; then
		fail "lastb2 unexpectedly succeeded for a non-root user"
	fi
	grep -q "PermissionDenied" "$TMP/lastb.err" || fail "lastb2 root-only message missing"
fi
"$LASTB2" -f "$ROOT/tests/fixtures/wtmp/btmp_failed.btmp" >"$TMP/lastb-file.out" \
	2>"$TMP/lastb-file.err" || fail "lastb2 -f failed"
grep -q mallory "$TMP/lastb-file.out" || fail "lastb2 -f did not show the failed user"
"$LASTB2" -f "$ROOT/tests/fixtures/wtmp/btmp_failed.btmp" --json >"$TMP/lastb-file.json" ||
	fail "lastb2 -f --json failed"
python3 - "$TMP/lastb-file.json" <<'PY'
import json, sys
entries = json.load(open(sys.argv[1]))["entries"]
assert len(entries) == 1 and entries[0]["user"] == "mallory", entries
PY

if "$WHO2" --socket "$TMP/missing.sock" >"$TMP/missing.out" 2>"$TMP/missing.err"; then
	fail "who2 unexpectedly connected to a missing socket"
fi
grep -q "cannot query" "$TMP/missing.err" || fail "who2 missing-socket message"

echo "clients-integration: all checks passed"
