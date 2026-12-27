#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# D7: corrupt the history database, verify degraded mode, non-spoolable API
# errors, sessd-inspect diagnosis, and manual recovery. Run as root in the
# rootful integration job.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)

SESSD=${1:?usage: chaos_db_corruption.sh SESSD INSPECT PAM_MODULE PAM_HARNESS CALL}
INSPECT=${2:?}
PAM_MODULE=${3:?}
PAM_HARNESS=${4:?}
CALL=${5:?}
SPOOL=/var/lib/sessd/spool
PAM_SERVICE=/etc/pam.d/sessd-chaos
TMP=$(mktemp -d /tmp/sessd-chaos-db.XXXXXX)
DAEMON_PID=""
PAM_BACKUP=""

fail() {
	echo "chaos-db-corruption: $*" >&2
	[ -f "$TMP/daemon.err" ] && tail -40 "$TMP/daemon.err" >&2
	exit 1
}

cleanup() {
	[ -n "$DAEMON_PID" ] && kill -TERM "$DAEMON_PID" 2>/dev/null || true
	if [ -n "$PAM_BACKUP" ] && [ -f "$PAM_BACKUP" ]; then
		cp "$PAM_BACKUP" "$PAM_SERVICE"
	else
		rm -f "$PAM_SERVICE"
	fi
	rm -rf "$TMP" 2>/dev/null || true
}
on_exit() {
	rc=$?
	if [ "$rc" -ne 0 ] && [ -f "$TMP/daemon.err" ]; then
		echo "chaos-db-corruption: daemon.err tail:" >&2
		tail -40 "$TMP/daemon.err" >&2
	fi
	cleanup
}
trap on_exit 0 1 2 15

[ "$(id -u)" -eq 0 ] || {
	echo "chaos-db-corruption: SKIP requires root"
	exit 77
}
if [ "${SESSD_CHAOS_TEST:-0}" != 1 ]; then
	echo "chaos-db-corruption: SKIP requires SESSD_CHAOS_TEST=1 (rootful integration)"
	exit 77
fi
[ -x "$SESSD" ] || fail "daemon not found: $SESSD"
[ -x "$INSPECT" ] || fail "inspect not found: $INSPECT"
[ -f "$PAM_MODULE" ] || fail "PAM module not found: $PAM_MODULE"
[ -x "$PAM_HARNESS" ] || fail "PAM harness not found: $PAM_HARNESS"
[ -f "$CALL" ] || fail "varlink_call.py not found: $CALL"
command -v pgrep >/dev/null 2>&1 || fail "pgrep is missing"

install -d -m 700 "$SPOOL"
rm -f "$SPOOL"/*.json "$SPOOL"/*.state
cat >"$TMP/sessd.conf" <<CONF
[general]
db_path = $TMP/history.db
socket_path = $TMP/io.sessd
live_state = disabled
log_level = debug
CONF

start_daemon() {
	rm -f "$TMP/io.sessd"
	"$ROOT/tests/helpers/daemon_launcher.sh" "$SESSD" --foreground --config "$TMP/sessd.conf" >"$TMP/daemon.out" 2>"$TMP/daemon.err" &
	DAEMON_PID=$!
	i=0
	while [ "$i" -lt 100 ]; do
		[ -S "$TMP/io.sessd" ] && break
		kill -0 "$DAEMON_PID" 2>/dev/null || return 1
		sleep 0.1
		i=$((i + 1))
	done
	[ -S "$TMP/io.sessd" ] || return 1
	kill -0 "$DAEMON_PID" 2>/dev/null || return 1
	i=0
	while [ "$i" -lt 20 ]; do
		call_json io.sessd.Status '{}' >/dev/null 2>&1 && return 0
		kill -0 "$DAEMON_PID" 2>/dev/null || return 1
		sleep 0.1
		i=$((i + 1))
	done
	return 1
}


stop_daemon() {
	[ -n "$DAEMON_PID" ] || return 0
	kill -TERM "$DAEMON_PID" 2>/dev/null || true
	wait "$DAEMON_PID" 2>/dev/null || true
	DAEMON_PID=""
}

crash_daemon() {
	[ -n "$DAEMON_PID" ] || return 0
	kill -KILL "$DAEMON_PID" 2>/dev/null || true
	wait "$DAEMON_PID" 2>/dev/null || true
	DAEMON_PID=""
}

call_json() {
	python3 "$CALL" "$TMP/io.sessd" "$1" "$2"
}

start_daemon || fail "daemon did not start"
i=1
while [ "$i" -le 10 ]; do
	call_json io.sessd.LoginConfirmed \
		"{\"event_id\":\"chaos-$i\",\"user\":\"chaos\",\"tty\":\"pts/$i\",\"service\":\"chaos\"}" \
		>/dev/null || fail "login $i failed"
	i=$((i + 1))
done
before=$("$INSPECT" --db "$TMP/history.db" --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["events_total"])')
[ "$before" -eq 10 ] || fail "expected 10 events before corruption, got $before"

# A crash must not leave the clean-shutdown marker; the next start then runs
# the full quick_check.
crash_daemon
[ ! -f "$TMP/.clean_shutdown" ] || fail "crash left the clean-shutdown marker"
start_daemon || fail "daemon did not restart after crash"
status=$(call_json io.sessd.Status '{}')
echo "$status" | python3 -c '
import json, sys
p = json.load(sys.stdin)["parameters"]
assert p["db_ok"] is True and p["db_degraded"] is False and p["healthy"] is True, p
' || fail "Status was not healthy after crash recovery: $status"
stop_daemon
[ -f "$TMP/.clean_shutdown" ] || fail "clean-shutdown marker was not written"

rm -f "$TMP/history.db-wal" "$TMP/history.db-shm"
printf '\xff\xff\xff\xff' | dd of="$TMP/history.db" bs=1 seek=4096 conv=notrunc >/dev/null 2>&1

start_daemon || fail "daemon did not restart after corruption"
status=$(call_json io.sessd.Status '{}')
echo "$status" | python3 -c '
import json, sys
p = json.load(sys.stdin)["parameters"]
assert p["db_ok"] is False, p
assert p["db_degraded"] is True, p
assert p["healthy"] is False, p
' || fail "Status did not report degradation: $status"

login=$(call_json io.sessd.LoginConfirmed '{"event_id":"blocked","user":"chaos"}')
echo "$login" | python3 -c '
import json, sys
assert json.load(sys.stdin).get("error") == "io.sessd.Error.DatabaseUnavailable"
' || fail "write was not rejected in degraded mode: $login"

# daemon_launcher.sh chowns /var/lib/sessd/spool to sessd:sessd 0700 for replay,
# so root PAM cannot create its spool entry there. Give PAM a root-owned
# 0770 spool dir (root:sessd, setgid). An API-level DatabaseUnavailable is a
# live-daemon response: pam_sessd classifies it as TRANSIENT_OTHER and keeps
# the WAL record for replay. Verify that no replayable leftover remains in the
# shared daemon spool after the degraded window.
PAM_SPOOL="$TMP/pam-spool"
if ! id sessd >/dev/null 2>&1; then
	if command -v useradd >/dev/null 2>&1; then
		useradd --system --no-create-home --shell /usr/sbin/nologin sessd 2>/dev/null || true
	elif command -v adduser >/dev/null 2>&1; then
		addgroup -S sessd 2>/dev/null || true
		adduser -S -D -H -G sessd sessd 2>/dev/null || true
	fi
fi
install -d -m 2770 -o root -g sessd "$PAM_SPOOL"
install -d -m 755 /etc/pam.d
if [ -f "$PAM_SERVICE" ]; then
	PAM_BACKUP="$TMP/pam.orig"
	cp "$PAM_SERVICE" "$PAM_BACKUP"
fi
cat >"$PAM_SERVICE" <<PAM
account required pam_permit.so
session optional $PAM_MODULE socket_path=$TMP/io.sessd spool_dir=$PAM_SPOOL timeout_ms=500
PAM
"$PAM_HARNESS" sessd-chaos chaos || fail "PAM login failed in degraded mode"

i=0
while [ "$i" -lt 50 ]; do
	[ -z "$(ls -A "$SPOOL"/ 2>/dev/null)" ] && break
	sleep 0.1
	i=$((i + 1))
done
[ -z "$(ls -A "$SPOOL"/ 2>/dev/null)" ] || fail "PAM spooled an API-level DB error into the shared replay spool"

set +e
"$INSPECT" --db "$TMP/history.db" >"$TMP/inspect.out" 2>"$TMP/inspect.err"
inspect_rc=$?
set -e
[ "$inspect_rc" -eq 3 ] || fail "sessd-inspect did not report corruption (rc=$inspect_rc)"
grep -qi "corrupt" "$TMP/inspect.err" || fail "sessd-inspect did not mention corruption"

stop_daemon
mv "$TMP/history.db" "$TMP/history.db.corrupt"
rm -f "$TMP/history.db-wal" "$TMP/history.db-shm"
start_daemon || fail "daemon did not start on the recovered database"
status=$(call_json io.sessd.Status '{}')
echo "$status" | python3 -c '
import json, sys
p = json.load(sys.stdin)["parameters"]
assert p["db_ok"] is True, p
assert p["db_degraded"] is False, p
assert p["healthy"] is True, p
' || fail "Status did not recover: $status"

# No spool entry exists from the degraded window, so a fresh PAM login after
# recovery must be the only session for this user and must be closed cleanly.
# Under the pidfd model the session is closed asynchronously when pam-harness
# exits, so poll for the closed row rather than assuming it is committed by the
# time pam-harness returns.
"$PAM_HARNESS" sessd-chaos chaos-recovered || fail "PAM login failed after recovery"
last=$(call_json io.sessd.Last '{"user":"chaos-recovered"}')
echo "$last" | python3 -c '
import json, sys
sessions = json.load(sys.stdin)["parameters"]["sessions"]
assert len(sessions) == 1, sessions
assert sessions[0]["still_logged_in"] is False, sessions
' || fail "recovered daemon did not record exactly one closed session: $last"

stop_daemon
echo "chaos-db-corruption: all checks passed"
