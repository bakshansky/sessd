#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0

set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)


SESSD="$1"
TMPDIR=""
DAEMON_PID=""

fail() {
	echo "smoke: $*" >&2
	exit 1
}

cleanup() {
	if [ -n "$DAEMON_PID" ] && kill -0 "$DAEMON_PID" 2>/dev/null; then
		kill -TERM "$DAEMON_PID" 2>/dev/null || true
	fi
	if [ -n "$TMPDIR" ]; then
		rm -rf "$TMPDIR"
	fi
}

TMPDIR=$(mktemp -d)
trap cleanup 0 1 2 15
CONFIG="$TMPDIR/sessd.conf"
READY_FIFO="$TMPDIR/ready.fifo"
mkfifo "$READY_FIFO"
printf '[general]\ndb_path = %s\nsocket_path = %s\n' \
	"$TMPDIR/history.db" "$TMPDIR/io.sessd" >"$CONFIG"

wait_ready() {
	ready_byte=$(/usr/bin/timeout 10 dd bs=1 count=1 <&3 2>/dev/null || true)
	[ "$ready_byte" = "R" ] || fail "sessd did not signal readiness"
}

pid_cmdline() {
	# /proc/PID/cmdline is NUL-separated and present on both glibc and musl.
	# BusyBox pgrep -f does not match full argv reliably, so read it directly.
	# The process may exit while we scan /proc.
	if [ -r "/proc/$1/cmdline" ]; then
		tr '\0' ' ' <"/proc/$1/cmdline" 2>/dev/null || true
	fi
}

find_daemon_pid() {
	candidate=""
	for proc in /proc/[0-9]*; do
		pid=${proc##*/}
		[ "$pid" = "$$" ] && continue
		case "$(pid_cmdline "$pid")" in
			*"$CONFIG"*) candidate=$pid ;;
		esac
	done
	printf '%s' "$candidate"
}

"$SESSD" --version >"$TMPDIR/version" 2>"$TMPDIR/version.err" ||
	fail "--version failed"
[ "$(cat "$TMPDIR/version")" = "sessd 0.1.0" ] ||
	fail "--version output mismatch"

"$SESSD" --help >"$TMPDIR/help" 2>"$TMPDIR/help.err" ||
	fail "--help failed"
for option in --config --foreground --help --version; do
	grep -q -- "$option" "$TMPDIR/help" || fail "--help misses $option"
done
for phrase in \
	"last occurrence wins" \
	"space-separated only" \
	"--config=PATH is not supported" \
	"Short options are not supported"; do
	grep -q -- "$phrase" "$TMPDIR/help" || fail "--help misses '$phrase'"
done

set +e
"$SESSD" --unknown >"$TMPDIR/unknown.out" 2>"$TMPDIR/unknown.err"
status=$?
set -e
[ "$status" -eq 2 ] || fail "--unknown exit code is $status, expected 2"
grep -q "unknown option" "$TMPDIR/unknown.err" ||
	fail "--unknown does not report an unknown option"

exec 3<>"$READY_FIFO"
SESSD_READY_FD=3 "$ROOT/tests/helpers/daemon_launcher.sh" "$SESSD" --foreground --config "$CONFIG" \
	>"$TMPDIR/foreground.out" 2>"$TMPDIR/foreground.err" 3>&3 &
foreground_pid=$!
wait_ready
kill -TERM "$foreground_pid" 2>/dev/null || fail "cannot signal foreground sessd"
set +e
wait "$foreground_pid"
status=$?
set -e
[ "$status" -eq 0 ] || fail "--foreground exit code is $status, expected 0"
exec 3>&-
grep -q "shutting down" "$TMPDIR/foreground.err" ||
	fail "--foreground did not log shutdown"

exec 3<>"$READY_FIFO"
SESSD_READY_FD=3 "$ROOT/tests/helpers/daemon_launcher.sh" "$SESSD" --config "$CONFIG" \
	>"$TMPDIR/daemon.out" 2>"$TMPDIR/daemon.err" 3>&3 &
daemon_parent=$!
set +e
wait "$daemon_parent"
status=$?
set -e
[ "$status" -eq 0 ] || fail "daemon parent exit code is $status, expected 0"
wait_ready
DAEMON_PID=$(find_daemon_pid)
[ -n "$DAEMON_PID" ] || fail "daemon process was not found"
kill -0 "$DAEMON_PID" 2>/dev/null || fail "cannot signal daemon sessd"
kill -TERM "$DAEMON_PID" 2>/dev/null || fail "cannot signal daemon sessd"

daemon_exited=0
index=0
while [ "$index" -lt 5 ]; do
	if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
		daemon_exited=1
		break
	fi
	# The job container's PID 1 is a shell/tail, not init, so an orphaned
	# daemon can remain as a zombie. Treat Z as exited.
	if [ -r "/proc/$DAEMON_PID/stat" ]; then
		state=$(awk '{print $3}' "/proc/$DAEMON_PID/stat" 2>/dev/null || true)
		if [ "$state" = "Z" ]; then
			daemon_exited=1
			break
		fi
	fi
	sleep 1
	index=$((index + 1))
done
if [ "$daemon_exited" -eq 0 ]; then
	fail "daemon did not exit after SIGTERM"
fi
DAEMON_PID=""
exec 3>&-

echo "smoke: all checks passed"
