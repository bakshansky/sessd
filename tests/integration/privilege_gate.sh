#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Verify the production daemon refuses root and refuses a non-root process
# without CAP_NET_ADMIN/CAP_SYS_PTRACE. This test uses the real sessd binary,
# not the rootless functional-test build.

set -eu

SESSD=${1:?usage: privilege_gate.sh SESSD}
TMP=$(mktemp -d /tmp/sessd-privilege.XXXXXX)

cleanup() {
	rm -rf "$TMP"
}
trap cleanup 0 1 2 15

CONFIG="$TMP/sessd.conf"
cat >"$CONFIG" <<CONF
[general]
db_path = $TMP/history.db
socket_path = $TMP/io.sessd
live_state = disabled
log_level = error
CONF

fail() {
	echo "privilege-gate: $*" >&2
	[ -f "$TMP/daemon.err" ] && tail -20 "$TMP/daemon.err" >&2
	exit 1
}

expect_fatal() {
	expected=$1
	shift
	set +e
	timeout 10 "$@" --foreground --config "$CONFIG" \
		>"$TMP/daemon.out" 2>"$TMP/daemon.err"
	status=$?
	set -e
	if [ "$status" -eq 0 ]; then
		fail "daemon unexpectedly succeeded"
	fi
	grep -q "$expected" "$TMP/daemon.err" ||
		fail "missing '$expected' in stderr"
}

if [ "$(id -u)" -eq 0 ]; then
	# The production binary must reject root before any daemon work.
	expect_fatal "must not run as root" "$SESSD"

	# If a dedicated sessd account exists, verify the no-capability path too.
	if id sessd >/dev/null 2>&1 && command -v setpriv >/dev/null 2>&1; then
		user_id=$(id -u sessd)
		group_id=$(id -g sessd)
		chmod 0777 "$TMP"
		expect_fatal "requires CAP_NET_ADMIN" \
			setpriv --reuid="$user_id" --regid="$group_id" --clear-groups \
			--inh-caps=-all --ambient-caps=-all --bounding-set=-all "$SESSD"
	else
		echo "privilege-gate: SKIP no-capability subtest (sessd/setpriv unavailable)"
	fi
else
	# A user namespace gives us euid 0 without touching the host; the daemon
	# must still reject that root identity.
	if command -v unshare >/dev/null 2>&1 && unshare -Ur true >/dev/null 2>&1; then
		expect_fatal "must not run as root" unshare -Ur "$SESSD"
	else
		echo "privilege-gate: SKIP root subtest (user namespaces unavailable)"
	fi

	caps=$(awk '/^CapEff:/{print $2}' /proc/self/status)
	if command -v capsh >/dev/null 2>&1; then
		decoded=$(capsh --decode="$caps" 2>/dev/null || true)
		case "$decoded" in
		*cap_net_admin*)
			case "$decoded" in
			*cap_sys_ptrace*)
				echo "privilege-gate: SKIP caller already has the required capabilities"
				exit 77
				;;
			esac
			;;
		esac
	fi
	expect_fatal "requires CAP_NET_ADMIN" "$SESSD"
fi

echo "privilege-gate: ok"
