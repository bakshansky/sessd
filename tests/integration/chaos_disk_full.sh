#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# D6: fill the filesystem, verify disk-full degradation, PAM spooling, and
# recovery after freeing space. A small tmpfs keeps the disk-full path from
# filling the real disk, so we need a mount namespace and skip when one is
# unavailable rather than risk the host filesystem.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)

SESSD=${1:?usage: chaos_disk_full.sh SESSD PAM_MODULE PAM_HARNESS CALL}
PAM_MODULE=${2:?}
PAM_HARNESS=${3:?}
CALL=${4:?}
SPOOL=/var/lib/sessd/spool
PAM_SERVICE=/etc/pam.d/sessd-disk-full
TMP=$(mktemp -d /tmp/sessd-chaos-full.XXXXXX)
DAEMON_PID=""
PAM_BACKUP=""
MOUNTED=0

fail() {
	echo "chaos-disk-full: $*" >&2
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
	[ "$MOUNTED" -eq 1 ] && umount /var/lib/sessd 2>/dev/null || true
	rm -rf "$TMP" 2>/dev/null || true
}
on_exit() {
	rc=$?
	if [ "$rc" -ne 0 ] && [ -f "$TMP/daemon.err" ]; then
		echo "chaos-disk-full: daemon.err tail:" >&2
		tail -40 "$TMP/daemon.err" >&2
	fi
	cleanup
}
trap on_exit 0 1 2 15

[ "$(id -u)" -eq 0 ] || {
	echo "chaos-disk-full: SKIP requires root"
	exit 77
}
if [ "${SESSD_CHAOS_TEST:-0}" != 1 ]; then
	echo "chaos-disk-full: SKIP requires SESSD_CHAOS_TEST=1 (rootful integration)"
	exit 77
fi
install -d -m 750 /var/lib/sessd
if [ "${SESSD_DISK_FULL_INNER:-0}" != 1 ]; then
	if ! command -v unshare >/dev/null 2>&1 || ! unshare -m true 2>/dev/null; then
		echo "chaos-disk-full: SKIP mount namespace unavailable"
		exit 77
	fi
	SESSD_DISK_FULL_INNER=1 unshare -m "$0" "$SESSD" "$PAM_MODULE" "$PAM_HARNESS" "$CALL"
	exit $?
fi
if ! mount -t tmpfs -o size=2M tmpfs /var/lib/sessd 2>/dev/null; then
	echo "chaos-disk-full: SKIP tmpfs mount is not permitted"
	exit 77
fi
MOUNTED=1
install -d -m 700 "$SPOOL"
rm -f "$SPOOL"/*.json "$SPOOL"/*.state
cat >"$TMP/sessd.conf" <<CONF
[general]
db_path = /var/lib/sessd/history.db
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

call_json() {
	python3 "$CALL" "$TMP/io.sessd" "$1" "$2"
}

start_daemon || fail "daemon did not start"
i=1
while [ "$i" -le 10 ]; do
	call_json io.sessd.LoginConfirmed \
		"{\"event_id\":\"full-$i\",\"user\":\"disk\",\"tty\":\"pts/$i\",\"service\":\"disk\"}" \
		>/dev/null || fail "login $i failed"
	i=$((i + 1))
done

# Fill the two-megabyte tmpfs on purpose. The DB and WAL are already there, so
# the next write hit SQLITE_FULL instead of quietly succeeding on free space.
dd if=/dev/zero of=/var/lib/sessd/fill bs=1k count=4096 >/dev/null 2>&1 || true
df -h /var/lib/sessd | tail -1
login=$(call_json io.sessd.LoginConfirmed '{"event_id":"full-blocked","user":"disk"}')
echo "$login" | python3 -c '
import json, sys
assert json.load(sys.stdin).get("error") == "io.sessd.Error.DatabaseUnavailable"
' || fail "write was not rejected on a full filesystem: $login"
status=$(call_json io.sessd.Status '{}')
echo "$status" | python3 -c '
import json, sys
p = json.load(sys.stdin)["parameters"]
assert p["healthy"] is False, p
assert p["db_ok"] is False, p
assert p["db_degraded"] is True, p
assert p["db_degraded_reason"] == "disk_full", p
' || fail "Status did not report disk-full degradation: $status"

# Free the filler before the PAM call: with a full filesystem the module cannot
# write its fallback spool, and the test would fail for the wrong reason.
rm -f /var/lib/sessd/fill
# daemon_launcher.sh chowns /var/lib/sessd/spool to sessd:sessd 0700 for replay,
# so root PAM cannot create its spool entry there. Use a root-owned 0770 spool
# on the underlying filesystem (outside the full tmpfs).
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
# An API-level DatabaseUnavailable is a live-daemon response, not a transport
# failure: pam_sessd classifies it as TRANSIENT_OTHER and keeps its WAL record
# in the private root-owned spool. Verify the shared replay spool stays clean,
# then restart on the underlying filesystem to prove the DB recovers cleanly.
"$PAM_HARNESS" sessd-disk-full disk || fail "PAM login failed after freeing space"
i=0
while [ "$i" -lt 50 ]; do
	[ -z "$(ls -A "$SPOOL"/ 2>/dev/null)" ] && break
	sleep 0.1
	i=$((i + 1))
done
[ -z "$(ls -A "$SPOOL"/ 2>/dev/null)" ] || fail "PAM spooled an API-level DB error into the shared replay spool"

stop_daemon
if ! umount /var/lib/sessd; then
	fail "cannot unmount the disk-full tmpfs"
fi
MOUNTED=0
# daemon_launcher.sh chowns the --config parent dir ($TMP) and the spool, but
# the DB path below lives in /var/lib/sessd on the underlying filesystem. Hand
# that directory and any leftover DB files to the sessd account.
chown sessd:sessd /var/lib/sessd
chmod 0750 /var/lib/sessd
chown sessd:sessd /var/lib/sessd/history.db /var/lib/sessd/history.db.lock 2>/dev/null || true
install -d -m 700 "$SPOOL"
rm -f "$SPOOL"/*.json "$SPOOL"/*.state

start_daemon || fail "daemon did not restart on the underlying filesystem"
status=$(call_json io.sessd.Status '{}')
echo "$status" | python3 -c '
import json, sys
p = json.load(sys.stdin)["parameters"]
assert p["db_ok"] is True, p
assert p["db_degraded"] is False, p
assert p["db_degraded_reason"] == "none", p
assert p["healthy"] is True, p
' || fail "Status did not recover after freeing space: $status"

# With no spool entry to replay, a fresh PAM login after recovery must be
# recorded and closed cleanly by pidfd exit. Poll for the closed row: the
# pidfd close is asynchronous to pam-harness returning.
RECOVERED_USER="disk-recovered-$$"
"$PAM_HARNESS" sessd-disk-full "$RECOVERED_USER" || fail "PAM login failed after recovery"
last=$(call_json io.sessd.Last "{\"user\":\"$RECOVERED_USER\"}")
echo "$last" | python3 -c '
import json, sys
sessions = json.load(sys.stdin)["parameters"]["sessions"]
assert len(sessions) == 1, sessions
assert sessions[0]["still_logged_in"] is False, sessions
' || fail "recovered daemon did not record exactly one closed session: $last"

stop_daemon
echo "chaos-disk-full: all checks passed"
