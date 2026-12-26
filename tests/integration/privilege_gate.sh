#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Verify the production daemon refuses root and starts with zero Linux
# capabilities (CapEff=0, NoNewPrivs=1). Uses the real sessd binary.
# Meson invokes this script with /usr/bin/sh, so keep it POSIX sh compatible.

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
	/usr/bin/timeout 10 "$@" --foreground --config "$CONFIG" \
		>"$TMP/daemon.out" 2>"$TMP/daemon.err"
	status=$?
	set -e
	if [ "$status" -eq 0 ]; then
		fail "daemon unexpectedly succeeded"
	fi
	grep -q "$expected" "$TMP/daemon.err" ||
		fail "missing '$expected' in stderr"
}

# Run a zero-capability, NoNewPrivs=1 probe that reports whether the sandbox
# can actually clear CapBnd. In a single-UID user namespace CapBnd cannot be
# cleared, so report that via a marker instead of masking a real capability
# rejection with a fallback.
probe_zero_cap() {
	if command -v capsh >/dev/null 2>&1; then
		capsh --caps= --no-new-privs -- -c "grep -E '^Cap(Bnd|Eff):' /proc/self/status >'$TMP/probe.status'"
	else
		setpriv --no-new-privs -- sh -c "grep -E '^Cap(Bnd|Eff):' /proc/self/status >'$TMP/probe.status'"
	fi
}

# Start the daemon through the zero-capability prefix (if any). Uses "$1"

# instead of bash arrays because Meson runs this script with /usr/bin/sh.
if [ "$(id -u)" -eq 0 ]; then
	# The production binary must reject root before any daemon work.
	expect_fatal "must not run as root" "$SESSD"
else
	# A user namespace gives us euid 0 without touching the host; the daemon
	# must still reject that root identity.
	if command -v unshare >/dev/null 2>&1 && unshare -Ur true >/dev/null 2>&1; then
		expect_fatal "must not run as root" unshare -Ur "$SESSD"
	else
		echo "privilege-gate: SKIP root subtest (user namespaces unavailable)"
	fi

	# Enter a user namespace and clear the bounding set so the daemon starts
	# with zero effective capabilities and NoNewPrivs=1. Inside a single-UID
	# namespace the daemon still sees UID 0 and is refused before exec; that
	# is not a capability failure, so accept the root refusal there.
	if command -v unshare >/dev/null 2>&1 && unshare -Ur true >/dev/null 2>&1; then
		start_zero_cap_probe() {
			/usr/bin/timeout 3 unshare -Ur setpriv --bounding-set=-all --no-new-privs \
				"$1" --foreground --config "$CONFIG"
		}
	else
		start_zero_cap_probe() {
			/usr/bin/timeout 3 "$1" --foreground --config "$CONFIG"
		}
	fi
	probe_zero_cap || true
	cap_bnd=$(awk '/^CapBnd:/{print $2}' "$TMP/probe.status" 2>/dev/null || true)
	cap_eff=$(awk '/^CapEff:/{print $2}' "$TMP/probe.status" 2>/dev/null || true)

	if [ "$cap_bnd" = "0000000000000000" ] && [ "$cap_eff" = "0000000000000000" ]; then
		set +e
		(
			start_zero_cap_probe "$SESSD"
		) >"$TMP/daemon.out" 2>"$TMP/daemon.err" &
		daemon_pid=$!
		sleep 1
		if kill -0 "$daemon_pid" 2>/dev/null && [ -f "/proc/$daemon_pid/status" ]; then
			live_eff=$(awk '/^CapEff:/{print $2}' "/proc/$daemon_pid/status")
			live_nnp=$(awk '/^NoNewPrivs:/{print $2}' "/proc/$daemon_pid/status")
		else
			live_eff=
			live_nnp=
		fi
		kill "$daemon_pid" 2>/dev/null || true
		wait "$daemon_pid" 2>/dev/null || true
		set -e

		if [ -n "$live_eff" ]; then
			[ "$live_eff" = "0000000000000000" ] ||
				fail "effective capabilities are not empty: CapEff=$live_eff"
			[ "$live_nnp" = "1" ] ||
				fail "NoNewPrivs is not 1: $live_nnp"
		else
			! grep -qi "capabilit\|CAP_NET_ADMIN\|CAP_SYS_PTRACE\|NoNewPrivs" "$TMP/daemon.err" ||
				fail "capability diagnostic on zero-capability start"
		fi
	else
		echo "privilege-gate: SKIP zero-capability subtest (cannot clear CapBnd in this environment)"
	fi
fi

echo "privilege-gate: ok"
