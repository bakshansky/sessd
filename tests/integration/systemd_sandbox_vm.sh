#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Boot the installed sessd.service under the production sandbox, drive the
# 1000-login load through the real socket, and verify the shadow writer.
#
# This test is destructive to the host service: it rewrites /etc/sessd.conf,
# restarts sessd.service, and fills the log. It is gated to the dedicated
# rootful VM job so a developer's real daemon is never the victim.

set -eu

if [ "${SESSD_SANDBOX_TEST:-0}" != "1" ]; then
	echo "systemd-sandbox: SKIP requires SESSD_SANDBOX_TEST=1 (rootful VM job)"
	exit 77
fi
if [ "$(id -u)" -ne 0 ] || [ ! -d /run/systemd/system ]; then
	echo "systemd-sandbox: SKIP requires root and a systemd PID 1"
	exit 77
fi
if ! systemctl cat sessd.service >/dev/null 2>&1; then
	echo "systemd-sandbox: SKIP sessd.service is not installed"
	exit 77
fi

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
CONFIG=/etc/sessd/sessd.conf
BACKUP=$(mktemp /tmp/sessd-sandbox-config.XXXXXX)
LOAD="$ROOT/tests/integration/sandbox_load.py"
TMP=$(mktemp -d /tmp/sessd-sandbox.XXXXXX)
cleanup() {
	systemctl stop sessd.service >/dev/null 2>&1 || true
	if [ -f "$BACKUP" ]; then
		cp "$BACKUP" "$CONFIG"
	fi
	rm -rf "$TMP" "$BACKUP"
}
trap cleanup 0 1 2 15

fail() {
	echo "systemd-sandbox: $*" >&2
	journalctl -u sessd.service -n 100 --no-pager >&2 || true
	systemctl status sessd.service --no-pager >&2 || true
	exit 1
}

[ -f "$LOAD" ] || fail "sandbox_load.py is missing"
[ -f "$CONFIG" ] || fail "/etc/sessd/sessd.conf is missing"

cp "$CONFIG" "$BACKUP"
cat >"$CONFIG" <<CONF
[general]
db_path = /var/lib/sessd/history.db
socket_path = /run/sessd/io.sessd
log_level = info
live_state = disabled

[shadow]
wtmp = true
btmp = false
CONF

systemd-tmpfiles --create /usr/lib/tmpfiles.d/sessd.conf >/dev/null 2>&1 ||
	fail "systemd-tmpfiles failed"
[ -e /var/log/wtmp ] || fail "tmpfiles did not create /var/log/wtmp"
# The VM may carry root-owned state from an earlier rootful run. The daemon run
# as sessd and would fail to open it, so start the destructive sandbox test
# from clean ownership instead of debugging a false capability failure.
rm -f /var/lib/sessd/history.db /var/lib/sessd/history.db-wal \
	/var/lib/sessd/history.db-shm
find /var/lib/sessd/spool -maxdepth 1 -type f \
	\( -name '*.json' -o -name '*.state' -o -name '*.tmp.*' \) -delete 2>/dev/null || true
install -d -m 0700 -o sessd -g sessd /var/lib/sessd
install -d -m 2770 -o root -g sessd /var/lib/sessd/spool
before_size=$(stat -c %s /var/log/wtmp)

systemctl daemon-reload || fail "systemctl daemon-reload failed"
systemctl restart sessd.service || fail "sessd.service did not start"
sleep 2
systemctl is-active --quiet sessd.service || fail "sessd.service is not active"
result=$(systemctl show -p Result --value sessd.service)
[ "$result" = "success" ] || fail "sessd.service Result=$result"

pid=$(systemctl show -p MainPID --value sessd.service)
[ "$pid" != 0 ] || fail "MainPID is 0"
uid=$(awk '/^Uid:/{print $2}' "/proc/$pid/status")
[ "$uid" = "$(id -u sessd)" ] || fail "daemon is not running as sessd"

caps=$(awk '/^CapEff:/{print $2}' "/proc/$pid/status")
python3 - "$caps" <<'PY' || fail "effective capabilities do not include CAP_NET_ADMIN and CAP_SYS_PTRACE"
import sys
value = int(sys.argv[1], 16)
required = (1 << 12) | (1 << 19)
if value & required != required:
	raise SystemExit(1)
PY

# Drive 1000 write requests through the socket while the cgroup enforces
# MemoryHigh=192M and MemoryMax=256M. A single query would never show a leak:
# the point is to stay under the limit across many sessions, not just once.
python3 "$LOAD" /run/sessd/io.sessd || fail "load generator failed"

systemctl is-active --quiet sessd.service || fail "sessd died under load"
memory=$(systemctl show -p MemoryCurrent --value sessd.service)
case "$memory" in
'' | infinity | '[not set]')
	;;
*)
	[ "$memory" -le 268435456 ] || fail "MemoryCurrent $memory exceeds MemoryMax"
	;;
esac

after_size=$(stat -c %s /var/log/wtmp)
[ "$after_size" -gt "$before_size" ] ||
	fail "shadow writer did not append to /var/log/wtmp before=$before_size after=$after_size"

systemctl is-active --quiet sessd.service || fail "sessd died after shadow write"
echo "systemd-sandbox: ok (sandbox, memory, shadow writer)"
