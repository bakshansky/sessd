#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Verify that the history database and its SQLite side files are private in
# both foreground and daemonized modes. Mode 0600 on the DB is the guard: the
# parent directory is deliberately traversable so a world-readable DB would be
# caught here. The rootless suite skips this test (it cannot chown or run as
# another user); the rootful integration job runs it.
set -eu

SESSD=${1:?usage: db_permissions.sh SESSD}
TMP=$(mktemp -d /tmp/sessd-dbperm.XXXXXX)
DAEMON_PID=""
SESSD_USER=${SESSD_TEST_USER:-sessd}
EXPECTED_OWNER="$SESSD_USER:$SESSD_USER"
CREATED_USER=0

fail() {
	echo "db-permissions: $*" >&2
	exit 1
}

cleanup() {
	if [ -n "$DAEMON_PID" ]; then
		kill -TERM "$DAEMON_PID" 2>/dev/null || true
	fi
	if [ "$CREATED_USER" = 1 ]; then
		userdel "$SESSD_USER" 2>/dev/null || true
	fi
	rm -rf "$TMP" 2>/dev/null || true
}
trap cleanup 0 1 2 15

[ "$(id -u)" -eq 0 ] || {
	echo "db-permissions: SKIP requires root"
	exit 77
}
[ -x "$SESSD" ] || fail "daemon not found: $SESSD"
if ! command -v runuser >/dev/null 2>&1; then
	echo "db-permissions: SKIP runuser is missing"
	exit 77
fi
if ! id "$SESSD_USER" >/dev/null 2>&1; then
	if command -v useradd >/dev/null 2>&1 &&
		useradd --system --no-create-home --shell /usr/sbin/nologin "$SESSD_USER" 2>/dev/null; then
		CREATED_USER=1
	else
		echo "db-permissions: SKIP $SESSD_USER user is missing"
		exit 77
	fi
fi
if ! id nobody >/dev/null 2>&1; then
	echo "db-permissions: SKIP nobody user is missing"
	exit 77
fi
if ! command -v pgrep >/dev/null 2>&1; then
	echo "db-permissions: SKIP pgrep is missing"
	exit 77
fi

SESSD_UID=$(id -u "$SESSD_USER")
SESSD_GID=$(id -g "$SESSD_USER")

run_as_sessd() {
	if command -v setpriv >/dev/null 2>&1; then
		setpriv --reuid="$SESSD_UID" --regid="$SESSD_GID" --clear-groups \
			--bounding-set=-all --no-new-privs "$@"
	else
		runuser -u "$SESSD_USER" -- "$@"
	fi
}

# The daemon must be able to create the database inside this directory. It stay
# traversable (0755) on purpose: then the only thing protecting the DB is its
# own mode, which is exactly what this test is checking.
chmod 0755 "$TMP"
chown "$SESSD_UID:$SESSD_GID" "$TMP"

check_mode() {
	path=$1
	expected=$2
	actual=$(stat -c '%a' "$path")
	[ "$actual" = "$expected" ] || fail "$path mode is $actual, expected $expected"
}

check_private_tree() {
	db=$1
	check_mode "$db" 600
	[ "$(stat -c '%U:%G' "$db")" = "$EXPECTED_OWNER" ] ||
		fail "$db owner is not $EXPECTED_OWNER"
	for suffix in -wal -shm; do
		if [ -e "$db$suffix" ]; then
			check_mode "$db$suffix" 600
			[ "$(stat -c '%U:%G' "$db$suffix")" = "$EXPECTED_OWNER" ] ||
				fail "$db$suffix owner is not $EXPECTED_OWNER"
		fi
	done
	if runuser -u nobody -- dd if="$db" of=/dev/null bs=1 count=1 >/dev/null 2>&1; then
		fail "nobody can read $db"
	fi
	dd if="$db" of=/dev/null bs=1 count=1 >/dev/null 2>&1 ||
		fail "root cannot read $db"
}

wait_socket() {
	socket=$1
	i=0
	while [ "$i" -lt 100 ]; do
		[ -S "$socket" ] && return 0
		sleep 0.1
		i=$((i + 1))
	done
	return 1
}

# Foreground is the systemd production path, so check it first and start from a
# permissive 0644 file to prove the daemon tighten it at startup.
cat >"$TMP/foreground.conf" <<CONF
[general]
db_path = $TMP/foreground.db
socket_path = $TMP/foreground.sock
live_state = disabled
log_level = debug
CONF
# Simulate an existing database from an older install with a permissive mode;
# upgrading must fix the mode instead of trusting how the file was created.
: >"$TMP/foreground.db"
chown "$SESSD_UID:$SESSD_GID" "$TMP/foreground.db"
chmod 0644 "$TMP/foreground.db"
run_as_sessd "$SESSD" --foreground --config "$TMP/foreground.conf" >"$TMP/foreground.out" \
	2>"$TMP/foreground.err" &
DAEMON_PID=$!
wait_socket "$TMP/foreground.sock" || fail "foreground socket did not appear"
check_private_tree "$TMP/foreground.db"
check_mode "$TMP/foreground.sock" 666
check_mode "$TMP" 755
echo "db-permissions: foreground ok"
kill -TERM "$DAEMON_PID" 2>/dev/null || true
wait "$DAEMON_PID" 2>/dev/null || true
DAEMON_PID=""

# Daemonized mode has its own umask and double-fork path, so it must be checked
# separately: a file mode that is right in foreground can still leak here.
cat >"$TMP/daemonized.conf" <<CONF
[general]
db_path = $TMP/daemonized.db
socket_path = $TMP/daemonized.sock
live_state = disabled
log_level = debug
CONF
run_as_sessd "$SESSD" --config "$TMP/daemonized.conf" >"$TMP/daemonized.out" \
	2>"$TMP/daemonized.err" || fail "daemonized start failed"
DAEMON_PID=$(pgrep -n -f -- "$TMP/daemonized.conf" || true)
[ -n "$DAEMON_PID" ] || fail "daemonized process was not found"
wait_socket "$TMP/daemonized.sock" || fail "daemonized socket did not appear"
check_private_tree "$TMP/daemonized.db"
check_mode "$TMP/daemonized.sock" 666
echo "db-permissions: daemonized ok"
kill -TERM "$DAEMON_PID" 2>/dev/null || true
DAEMON_PID=""

echo "db-permissions: all checks passed"
