#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Install the AppArmor/SELinux policy for the installed sessd binary, prove the
# daemon starts while the LSM is enforcing, exercise a real PAM login, and fail
# on any new AVC/AppArmor denial.

set -eu

if [ "${SESSD_MAC_TEST:-0}" != "1" ]; then
	echo "mac-test: SKIP requires SESSD_MAC_TEST=1 (rootful VM job)"
	exit 77
fi
if [ "$(id -u)" -ne 0 ] || [ ! -d /run/systemd/system ]; then
	echo "mac-test: SKIP requires root and a systemd PID 1"
	exit 77
fi
if ! systemctl cat sessd.service >/dev/null 2>&1; then
	echo "mac-test: SKIP sessd.service is not installed"
	exit 77
fi

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
PAM_HARNESS=${1:-}
APPARMOR_TESTED=0
SELINUX_TESTED=0
TMP=$(mktemp -d /tmp/sessd-mac.XXXXXX)

cleanup() {
	systemctl stop sessd.service >/dev/null 2>&1 || true
	rm -rf "$TMP"
}
trap cleanup 0 1 2 15

fail() {
	echo "mac-test: $*" >&2
	logger -t sessd-mac-test -p auth.err "mac-test: FAIL: $*" 2>/dev/null || true
	systemctl status sessd.service --no-pager >&2 || true
	journalctl -u sessd.service -n 100 --no-pager >&2 || true
	exit 1
}

restart_and_check() {
	systemctl restart sessd.service || fail "sessd.service failed to start under enforcing policy"
	# An immediate LSM denial or RuntimeMaxSec can make is-active race with the
	# failure: a service may still read "active" for a moment after it is about
	# to die. Wait for the unit to settle before trusting is-active.
	sleep 2
	systemctl is-active --quiet sessd.service || fail "sessd.service is not active"
	result=$(systemctl show -p Result --value sessd.service)
	[ "$result" = "success" ] || fail "sessd.service Result=$result"
}

denial_count() {
	{
		cat /var/log/audit/audit.log 2>/dev/null || true
		cat /var/log/syslog 2>/dev/null || true
		journalctl -k --no-pager 2>/dev/null || true
	} | grep -E 'avc:.*denied.*sessd_t|apparmor="DENIED".*profile="sessd"' |
		wc -l
}

baseline_denials=$(denial_count)

if command -v apparmor_parser >/dev/null 2>&1 &&
	command -v aa-status >/dev/null 2>&1; then
	systemctl enable --now apparmor.service >/dev/null 2>&1 || true
	aa-status --enabled >/dev/null 2>&1 ||
		fail "AppArmor tooling is installed but the kernel LSM is not enabled; the VM must boot with apparmor=1 security=apparmor"
	install -Dm0644 "$ROOT/contrib/apparmor/usr.sbin.sessd" \
		/etc/apparmor.d/usr.sbin.sessd
	apparmor_parser -r /etc/apparmor.d/usr.sbin.sessd ||
		fail "apparmor_parser rejected the profile"
	# A previous job may have left a root-owned database behind. The daemon run
	# unprivileged, so it would fail to open it and we would blame the AppArmor
	# profile. Start from state owned by sessd to keep the failure meaningful.
	rm -f /var/lib/sessd/history.db /var/lib/sessd/history.db-wal \
		/var/lib/sessd/history.db-shm
	find /var/lib/sessd/spool -maxdepth 1 -type f \
		\( -name '*.json' -o -name '*.state' -o -name '*.tmp.*' \) -delete 2>/dev/null || true
	install -d -m 0755 -o sessd -g sessd /run/sessd
	install -d -m 0700 -o sessd -g sessd /var/lib/sessd
	install -d -m 2770 -o root -g sessd /var/lib/sessd/spool
	restart_and_check
	APPARMOR_TESTED=1
fi

if command -v getenforce >/dev/null 2>&1 &&
	command -v semodule >/dev/null 2>&1 &&
	[ -f /usr/share/selinux/devel/Makefile ] &&
	[ "$(getenforce)" = "Enforcing" ]; then
	work="$TMP/selinux"
	mkdir -p "$work"
	cp "$ROOT/contrib/selinux/sessd.te" "$work/sessd.te"
	cp "$ROOT/contrib/selinux/sessd.fc" "$work/sessd.fc"
	cp "$ROOT/contrib/selinux/sessd.if" "$work/sessd.if"
	make -C "$work" -f /usr/share/selinux/devel/Makefile sessd.pp ||
		fail "SELinux policy failed to build"
	semodule -i "$work/sessd.pp" || fail "semodule rejected sessd.pp"
	command -v restorecon >/dev/null 2>&1 || fail "restorecon is missing"
	for path in /usr/sbin/sessd /etc/sessd /var/lib/sessd /run/sessd; do
		if [ -e "$path" ]; then
			restorecon -Rv "$path" >/dev/null || fail "restorecon failed for $path"
		fi
	done
	restart_and_check
	SELINUX_TESTED=1
fi

if [ "$APPARMOR_TESTED" -eq 0 ] && [ "$SELINUX_TESTED" -eq 0 ]; then
	echo "mac-test: no enforcing AppArmor/SELinux was exercised" >&2
	echo "mac-test: Debian VM must enable AppArmor (apparmor=1 security=apparmor) or provide an SELinux Enforcing runner" >&2
	exit 1
fi

[ -n "$PAM_HARNESS" ] && [ -x "$PAM_HARNESS" ] ||
	fail "pam-harness path is missing; pass it as the second argument"

MODULE=$(find /usr/lib /lib -name pam_sessd.so -print -quit 2>/dev/null || true)
[ -n "$MODULE" ] || fail "pam_sessd.so is not installed"

mkdir -p "$TMP/pam"
cat >"$TMP/pam/sessd-mac-test" <<EOF
session optional $MODULE socket_path=/run/sessd/io.sessd spool_dir=/var/lib/sessd/spool timeout_ms=500
EOF

startup_denials=$(denial_count)
[ "$startup_denials" -le "$baseline_denials" ] ||
	fail "MAC policy denied sessd during startup: before=$baseline_denials after=$startup_denials"

before_denials=$(denial_count)

# Use GNU coreutils timeout explicitly: on some GitHub-hosted images
# /usr/bin/timeout is a Rust wrapper that cannot exec under AppArmor.
gnu_timeout=$(dpkg -L coreutils 2>/dev/null | grep -E '^/usr/bin/timeout$' || true)
if [ -z "$gnu_timeout" ] || [ ! -x "$gnu_timeout" ]; then
	gnu_timeout=/usr/bin/timeout
fi
set +e
PAM_CONFDIR="$TMP/pam" "$gnu_timeout" 8 "$PAM_HARNESS" hold sessd-mac-test root \
	>"$TMP/pam.out" 2>"$TMP/pam.err"
pam_status=$?
set -e
[ "$pam_status" -eq 0 ] || [ "$pam_status" -eq 124 ] ||
	fail "PAM session open failed (status $pam_status): $(cat "$TMP/pam.err")"
systemctl is-active --quiet sessd.service || fail "sessd died after PAM login"

after_denials=$(denial_count)
[ "$after_denials" -le "$before_denials" ] ||
	fail "new MAC denials: before=$before_denials after=$after_denials"

echo "mac-test: ok (apparmor=$APPARMOR_TESTED selinux=$SELINUX_TESTED)"
logger -t sessd-mac-test -p auth.info \
	"mac-test: ok apparmor=$APPARMOR_TESTED selinux=$SELINUX_TESTED" 2>/dev/null || true
