#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Positive privilege test for a real systemd VM. It controls a host service,
# so rootless and non-systemd runners must not touch it.

set -eu

if [ "${SESSD_SYSTEMD_TEST:-0}" != "1" ]; then
	echo "systemd-privileges: SKIP requires SESSD_SYSTEMD_TEST=1 (VM job)"
	exit 77
fi
if [ "$(id -u)" -ne 0 ] || [ ! -d /run/systemd/system ]; then
	echo "systemd-privileges: SKIP requires root and a systemd PID 1"
	exit 77
fi
if ! systemctl cat sessd.service >/dev/null 2>&1; then
	echo "systemd-privileges: SKIP sessd.service is not installed"
	exit 77
fi

fail() {
	echo "systemd-privileges: $*" >&2
	systemctl status sessd.service >&2 || true
	exit 1
}

cleanup() {
	systemctl stop sessd.service >/dev/null 2>&1 || true
}
trap cleanup 0 1 2 15

systemctl start sessd.service || fail "systemctl start failed"
systemctl is-active --quiet sessd.service || fail "service is not active"

pid=$(systemctl show -p MainPID --value sessd.service)
case "$pid" in
'' | 0)
	fail "MainPID is empty"
	;;
esac
expected_uid=$(id -u sessd)
# systemd may briefly expose the forked child with UID 0 before it applies
# User=sessd; poll for a short bounded window so the check observes the
# running daemon rather than the transient fork.
uid=""
i=0
while [ "$i" -lt 50 ]; do
	uid=$(awk '/^Uid:/{print $2}' "/proc/$pid/status" 2>/dev/null || true)
	[ "$uid" = "$expected_uid" ] && break
	sleep 0.1
	i=$((i + 1))
done
[ "$uid" = "$expected_uid" ] || fail "daemon uid $uid is not sessd ($expected_uid)"

unit=$(systemctl show sessd.service) || fail "cannot inspect unit"
printf '%s\n' "$unit" | grep -q '^LimitNOFILE=65536$' || fail "LimitNOFILE is not 65536"
printf '%s\n' "$unit" | grep -q '^LimitCORE=0$' || fail "LimitCORE is not 0"
printf '%s\n' "$unit" | grep -q '^MemoryMax=268435456$' || fail "MemoryMax is not 256M"
printf '%s\n' "$unit" | grep -q '^MemoryHigh=201326592$' || fail "MemoryHigh is not 192M"
printf '%s\n' "$unit" | grep -q '^OOMScoreAdjust=-500$' || fail "OOMScoreAdjust is not -500"
printf '%s\n' "$unit" | grep -q '^RuntimeMaxUSec=infinity$' || fail "RuntimeMaxSec is not infinite"
printf '%s\n' "$unit" | grep -q '^SystemCallFilter=' || fail "SystemCallFilter is unset"

caps=$(awk '/^CapEff:/{print $2}' "/proc/$pid/status")
python3 - "$caps" <<'PY' || fail "effective capabilities are not empty"
import sys
if int(sys.argv[1], 16) != 0:
	raise SystemExit(1)
PY

cleanup
trap - 0 1 2 15
echo "systemd-privileges: ok"
