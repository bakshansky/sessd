#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Real PAM in a private PID namespace. The host-namespace daemon identifies the
# live session by the kernel pidfd from SO_PEERPIDFD (use_peer_identity=true),
# never by SO_PEERCRED.pid: the latter is namespace-local (e.g. 22 for the
# namespace init) and meaningless on the host. Killing the exact client process
# must make poll(pidfd) POLLIN fire and close the session via session_id with
# logout_us set, without netlink, /proc/<other>/stat, or CAP_NET_ADMIN.
set -eu


ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
BUILD=${1:-"$ROOT/build"}
SESSD="$BUILD/sessd"
PAM_MODULE="$BUILD/src/pam/pam_sessd.so"
HARNESS="$BUILD/tests/integration/pam-harness"
DBSESSION="$ROOT/tests/integration/db_session_by_session_id.py"
TMP=$(mktemp -d /tmp/sessd-pam-pidns.XXXXXX)
DAEMON_PID=""
UNSHARE_PID=""

fail() {
	echo "pam-pid-namespace: $*" >&2
	for file in "$TMP"/*.err "$TMP"/*.out "$TMP"/daemon.*; do
		if [ -f "$file" ]; then
			echo "--- $file" >&2
			tail -30 "$file" >&2
		fi
	done
	exit 1
}

cleanup() {
	if [ -n "$UNSHARE_PID" ]; then
		kill "$UNSHARE_PID" 2>/dev/null || true
	fi
	if [ -n "$DAEMON_PID" ]; then
		kill "$DAEMON_PID" 2>/dev/null || true
	fi
	rm -rf "$TMP" 2>/dev/null || true
}
trap cleanup 0 1 2 15

if [ ! -x "$SESSD" ] || [ ! -f "$PAM_MODULE" ] || [ ! -x "$HARNESS" ]; then
	echo "pam-pid-namespace: SKIP daemon, PAM module, or harness is not built"
	exit 77
fi
# Create the unprivileged sessd account on the host before entering a user
# namespace, where /etc/passwd is read-only and useradd cannot lock it.
if [ "$(id -u)" -eq 0 ] && ! id sessd >/dev/null 2>&1; then
	i=0
	while [ "$i" -lt 20 ]; do
		if useradd --system --no-create-home --shell /usr/sbin/nologin sessd 2>/dev/null ||
			id sessd >/dev/null 2>&1; then
			break
		fi
		i=$((i + 1))
		sleep 0.1
	done
	if ! id sessd >/dev/null 2>&1; then
		echo "pam-pid-namespace: SKIP cannot create the unprivileged 'sessd' user on host"
		exit 77
	fi
fi

if [ "${SESSD_PID_NAMESPACE_INNER:-0}" != "1" ]; then
	if ! command -v unshare >/dev/null 2>&1; then
		echo "pam-pid-namespace: SKIP unshare is unavailable"
		exit 77
	fi
	# Prefer a real host PID namespace when the runner grants CAP_SYS_ADMIN:
	# only that case actually proves the daemon handles PIDs from outside its
	# own namespace.
	if [ "$(id -u)" -eq 0 ] && unshare -m -p -f --mount-proc true >/dev/null 2>&1; then
		export SESSD_PID_NAMESPACE_INNER=1
		exec unshare -m -p -f --mount-proc "$0" "$BUILD"
	fi
	# Without CAP_SYS_ADMIN, fall back to a user namespace: it grants
	# CAP_SYS_ADMIN locally for mount/proc, but the daemon and PAM stay in one
	# PID view, so this branch exercises less than the one above.
	if ! unshare -r -m -p -f --mount-proc true >/dev/null 2>&1; then
		echo "pam-pid-namespace: SKIP creating a user/PID namespace is not permitted"
		exit 77
	fi
	export SESSD_PID_NAMESPACE_INNER=1
	exec unshare -r -m -p -f --mount-proc "$0" "$BUILD"
fi

install -d -m 700 "$TMP/spool" "$TMP/pam"
cat >"$TMP/sessd.conf" <<CONF
[general]
db_path = $TMP/history.db
socket_path = $TMP/io.sessd
live_state = disabled
log_level = debug
CONF

cat >"$TMP/pam/sessd-hold" <<PAM
session optional $PAM_MODULE socket_path=$TMP/io.sessd spool_dir=$TMP/spool timeout_ms=500
PAM

"$ROOT/tests/helpers/daemon_launcher.sh" "$SESSD" --foreground --config "$TMP/sessd.conf" >"$TMP/daemon.out" 2>"$TMP/daemon.err" &
DAEMON_PID=$!
i=0
while [ "$i" -lt 100 ]; do
	if [ -S "$TMP/io.sessd" ]; then
		break
	fi
	sleep 0.1
	i=$((i + 1))
done
[ -S "$TMP/io.sessd" ] || fail "daemon socket did not appear"

PAM_CONFDIR="$TMP/pam" unshare --fork --pid --mount-proc \
	"$HARNESS" hold sessd-hold root >"$TMP/hold.out" 2>"$TMP/hold.err" &
UNSHARE_PID=$!

i=0
HOLD_PID=""
while [ "$i" -lt 100 ]; do
	HOLD_PID=$(ps -o pid= --ppid "$UNSHARE_PID" 2>/dev/null | tr -d ' ' | head -1)
	if [ -n "$HOLD_PID" ]; then
		break
	fi
	sleep 0.1
	i=$((i + 1))
done
[ -n "$HOLD_PID" ] || fail "PID-namespace harness did not start"

# Wait for the PAM client to confirm the login before capturing the session id:
# the daemon assigns it when LoginConfirmed commits the row.
i=0
while [ "$i" -lt 100 ]; do
	if grep -q 'pam-harness: holding session' "$TMP/hold.err" 2>/dev/null; then
		break
	fi
	sleep 0.1
	i=$((i + 1))
done
grep -q 'pam-harness: holding session' "$TMP/hold.err" 2>/dev/null ||
	fail "PID-namespace harness did not open a PAM session"

OPEN_RESULT=$(python3 "$DBSESSION" "$TMP/history.db" latest open 15) ||
	fail "live session from the private PID namespace was not recorded"
SESSION_ID=${OPEN_RESULT#session=}
SESSION_ID=${SESSION_ID%% *}
CONTAINER=${OPEN_RESULT#*container=}
[ -n "$SESSION_ID" ] || fail "recorded session has an empty session_id"
[ -z "$CONTAINER" ] || fail "a host PID-namespace session got container '$CONTAINER'"
echo "pam-pid-namespace: recorded live session $SESSION_ID"

kill -KILL "$HOLD_PID"
wait "$UNSHARE_PID" 2>/dev/null || true

CLOSED_RESULT=$(python3 "$DBSESSION" "$TMP/history.db" "$SESSION_ID" closed 45) ||
	fail "session $SESSION_ID did not close after pidfd exit"
CONTAINER=${CLOSED_RESULT#*container=}
[ -z "$CONTAINER" ] || fail "closed session container changed to '$CONTAINER'"
echo "pam-pid-namespace: session $SESSION_ID closed via pidfd exit"
