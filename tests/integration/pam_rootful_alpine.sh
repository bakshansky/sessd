#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Alpine rootful PAM integration. Busybox login/su and crond do not call PAM on
# Alpine, so driving them would test nothing; use a small harness to run the
# real PAM service stacks instead.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
BUILD=${1:-"$ROOT/build-pam"}
SESSD="$BUILD/sessd-test"
HARNESS="$BUILD/tests/integration/pam-harness"
LATENCY="$BUILD/tests/integration/pam-latency"
PAM_MODULE="$BUILD/src/pam/pam_sessd.so"
COUNT="$ROOT/tests/integration/db_session_count.py"
WCHECK="$ROOT/tests/helpers/wtmp_check.py"
TMP=$(mktemp -d /tmp/sessd-pam-alpine.XXXXXX)
SPOOL=/var/lib/sessd/spool
DAEMON_PID=""
PAM_FILES="/etc/pam.d/login /etc/pam.d/su /etc/pam.d/cron"

fail() {
	echo "pam-rootful-alpine: $*" >&2
	for file in "$TMP"/*.err "$TMP"/*.log "$TMP"/*.out; do
		[ -f "$file" ] && { echo "--- $file" >&2; tail -20 "$file" >&2; }
	done
	exit 1
}

cleanup() {
	[ -n "$DAEMON_PID" ] && kill "$DAEMON_PID" 2>/dev/null || true
	for file in $PAM_FILES; do
		name=$(basename "$file")
		if [ -f "$TMP/$name.orig" ]; then
			cp "$TMP/$name.orig" "$file"
		elif [ -f "$TMP/$name.absent" ]; then
			rm -f "$file"
		fi
	done
	rm -rf "$TMP" 2>/dev/null || true
}
trap cleanup 0 1 2 15

[ "$(id -u)" -eq 0 ] || fail "must run as root"
[ -x "$SESSD" ] || fail "daemon not found: $SESSD"
[ -x "$HARNESS" ] || fail "harness not found: $HARNESS"
[ -x "$LATENCY" ] || fail "latency harness not found: $LATENCY"
[ -f "$PAM_MODULE" ] || fail "PAM module not found: $PAM_MODULE"
install -d -m 700 "$SPOOL"
rm -f "$SPOOL"/*.json "$SPOOL"/*.state

cat >"$TMP/sessd.conf" <<CONF
[general]
db_path = $TMP/history.db
socket_path = $TMP/io.sessd
log_level = debug

[shadow]
wtmp = true
wtmp_path = $TMP/wtmp
btmp = false
btmp_path = $TMP/btmp
CONF
"$SESSD" --foreground --config "$TMP/sessd.conf" >"$TMP/daemon.out" 2>"$TMP/daemon.err" &
DAEMON_PID=$!
i=0
while [ "$i" -lt 100 ]; do
	[ -S "$TMP/io.sessd" ] && break
	sleep 0.1
	i=$((i + 1))
done
[ -S "$TMP/io.sessd" ] || fail "daemon socket did not appear"

SESSION_LINE="session optional $PAM_MODULE socket_path=$TMP/io.sessd spool_dir=$SPOOL timeout_ms=500"
mkdir -p /etc/pam.d
for file in $PAM_FILES; do
	name=$(basename "$file")
	if [ -f "$file" ]; then
		cp "$file" "$TMP/$name.orig"
	else
		touch "$TMP/$name.absent"
	fi
	cat >"$file" <<PAM
account required pam_permit.so
$SESSION_LINE
PAM
done

wait_open() {
	service=$1
	i=0
	while [ "$i" -lt 100 ]; do
		count=$(python3 "$COUNT" "$TMP/history.db" root "$service" open)
		[ "$count" -ge 1 ] && return 0
		sleep 0.1
		i=$((i + 1))
	done
	return 1
}

wait_closed() {
	service=$1
	i=0
	while [ "$i" -lt 100 ]; do
		count=$(python3 "$COUNT" "$TMP/history.db" root "$service" closed)
		[ "$count" -ge 1 ] && return 0
		sleep 0.1
		i=$((i + 1))
	done
	return 1
}

for service in login su cron; do
	"$HARNESS" "$service" root >"$TMP/$service.out" 2>"$TMP/$service.err" &
	pid=$!
	wait_open "$service" || fail "$service session not recorded"
	wait "$pid" || fail "$service harness failed"
	wait_closed "$service" || fail "$service session not closed"
	echo "pam-rootful-alpine: $service ok"
done

python3 "$WCHECK" "$TMP/wtmp" root login 1 || fail "wtmp login record missing"
python3 "$WCHECK" "$TMP/wtmp" root logout 1 || fail "wtmp logout record missing"
mv "$TMP/wtmp" "$TMP/wtmp.1"
i=0
while [ "$i" -lt 50 ]; do
	[ -e "$TMP/wtmp" ] && break
	sleep 0.1
	i=$((i + 1))
done
[ -e "$TMP/wtmp" ] || fail "wtmp was not reopened after rotation"
"$HARNESS" login root >"$TMP/rotate.out" 2>"$TMP/rotate.err" ||
	fail "post-rotation login failed"
python3 "$WCHECK" "$TMP/wtmp" root login 1 || fail "wtmp did not follow rotation"
python3 "$WCHECK" "$TMP/wtmp.1" root login 1 || fail "old wtmp lost records"
echo "pam-rootful-alpine: wtmp rotation ok"

# BusyBox last on musl uses a 400-byte struct utmpx; sessd writes the 384-byte
# legacy layout, so last is expected to misparse it. Assert the documented
# limitation explicitly: a SKIP here is a result, not a silent pass.
if command -v last >/dev/null 2>&1; then
	cp "$TMP/wtmp" /var/log/wtmp
	if last 2>/dev/null | grep -q root; then
		fail "Alpine last unexpectedly parsed the 384-byte sessd wtmp"
	fi
	echo "pam-rootful-alpine: SKIP Alpine last uses a 400-byte musl layout; use last2"
	rm -f /var/log/wtmp
fi

"$LATENCY" login root 1000 >"$TMP/latency.out" 2>"$TMP/latency.err" ||
	fail "PAM latency harness failed"
cat "$TMP/latency.out"
python3 - "$TMP/latency.out" <<'PY'
import sys

values = {}
for line in open(sys.argv[1], encoding="utf-8"):
	key, value = line.strip().split("=", 1)
	values[key] = int(value)
limits = {
	"open_p50_us": 50_000,
	"open_p99_us": 500_000,
	"open_max_us": 1_000_000,
	"close_p50_us": 50_000,
	"close_p99_us": 500_000,
	"close_max_us": 1_000_000,
}
for key, limit in limits.items():
	if key not in values:
		raise SystemExit(f"missing {key}")
	if values[key] >= limit:
		raise SystemExit(f"{key}={values[key]}us exceeds {limit}us")
if values.get("failures") != 0:
	raise SystemExit(f"PAM latency failures={values.get('failures')}")
print("pam-rootful-alpine: latency targets passed")
PY
SPOOL_FILES=$(find "$SPOOL" -name '*.json' | wc -l)
echo "pam-rootful-alpine: spool_files=$SPOOL_FILES after 1000 sequential calls"

echo "pam-rootful-alpine: all checks passed"
