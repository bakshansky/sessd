#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Real PAM stack regression for the self-lockout documented in pam_sessd.
# pam_sessd's authfail hook is a pure auditor that always returns PAM_IGNORE.
# Under Linux-PAM's `[default=die]` control, `default` covers PAM_IGNORE too,
# so the whole stack returns PAM_PERM_DENIED even before asking for a password.
# With `optional`, PAM ignores the auditor and pam_permit decides the result.
#
# The test never touches /etc/pam.d. It writes two throwaway PAM service files
# under a private temp dir and points the existing pam-harness C helper at them
# via PAM_CONFDIR (pam_start_confdir()). It exits 77 (Meson SKIP) when the
# helper, pam_sessd.so, or pam_permit.so is unavailable.
#
#   SESSD_PAM_STACK_TEST=1 meson test -C build pam-authfail-stack --verbose
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
BUILD=${1:-"$ROOT/build"}
PAM_MODULE="$BUILD/src/pam/pam_sessd.so"
HARNESS="$BUILD/tests/integration/pam-harness"
TMP=$(mktemp -d /tmp/sessd-pam-stack.XXXXXX)

cleanup() {
	rm -rf "$TMP"
}
trap cleanup 0 1 2 15

skip() {
	echo "pam-authfail-stack: SKIP $*"
	exit 77
}

fail() {
	echo "pam-authfail-stack: FAIL $*" >&2
	exit 1
}

[ "${SESSD_PAM_STACK_TEST:-0}" = 1 ] ||
	skip "set SESSD_PAM_STACK_TEST=1 to run the real-PAM stack test"

[ -f "$PAM_MODULE" ] || skip "pam_sessd.so not built at $PAM_MODULE"
[ -x "$HARNESS" ] || skip "pam-harness not built at $HARNESS"

# Only these temp service files are read, never the system /etc/pam.d.
mkdir -p "$TMP/pam" "$TMP/spool"

# Echo the final pam_authenticate() status: the harness exits 0 on PAM_SUCCESS
# and prints "rc=<n>" on stderr for any other status (n is the libpam code).
run_stack() {
	control=$1
	cat >"$TMP/pam/sessd-stack" <<PAM
auth $control $PAM_MODULE authfail socket_path=$TMP/missing.sock spool_dir=$TMP/spool timeout_ms=10
auth required pam_permit.so
PAM
	if PAM_CONFDIR="$TMP/pam" "$HARNESS" auth sessd-stack root test-pass \
		>"$TMP/out" 2>"$TMP/err"; then
		echo 0
		return
	fi
	# The harness failed. pam_start setup failures report no rc; treat those
	# as a skip because the local libpam cannot run this stack.
	if ! grep -q 'rc=' "$TMP/err"; then
		cat "$TMP/err" >&2 || true
		skip "pam_start/pam_authenticate could not be run on this host"
	fi
	sed -n 's/.*rc=\([0-9][0-9]*\).*/\1/p' "$TMP/err" | tail -1
}

# (a) Document the trap: [default=die] must turn PAM_IGNORE into a hard deny.
die_rc=$(run_stack '[default=die]')
[ "$die_rc" = 6 ] ||
	fail "[default=die] should return PAM_PERM_DENIED (6), got ${die_rc:-none}"

# (b) The documented safe form: optional ignores PAM_IGNORE, stack succeeds.
opt_rc=$(run_stack 'optional')
[ "$opt_rc" = 0 ] ||
	fail "optional should return PAM_SUCCESS (0), got ${opt_rc:-none}"

echo "pam-authfail-stack: die=$die_rc optional=$opt_rc (expected 6 and 0)"
