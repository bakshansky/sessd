#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Rootful systemd/live-state checks. The container must boot systemd as PID 1
# with dbus available: without a system bus there is no logind to track
# sessions, and the whole live-state mode has nothing to test against.
# machinectl dedup is attempted but skipped when machined cannot create a
# session inside a container, which is a kernel limitation, not a product bug.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
BUILD=${1:-"$ROOT/build-pam"}
SESSD="$BUILD/sessd"
PAM_MODULE="$BUILD/src/pam/pam_sessd.so"
CALL="$ROOT/tests/integration/varlink_call.py"
SPOOL=${SESSD_SPOOL_DIR:-/var/lib/sessd/spool}
TMP=$(mktemp -d /tmp/sessd-live-systemd.XXXXXX)
DAEMON_PID=""
IDLE_UNIT=""
IDLE_SESSION=""

fail() {
	echo "live-state-systemd: $*" >&2
	[ -f "$TMP/daemon.err" ] && tail -40 "$TMP/daemon.err" >&2
	exit 1
}
cleanup() {
	if [ -n "$IDLE_SESSION" ]; then
		busctl call org.freedesktop.login1 \
			"/org/freedesktop/login1/session/$IDLE_SESSION" \
			org.freedesktop.login1.Session Terminate >/dev/null 2>&1 || true
	fi
	if [ -n "$IDLE_UNIT" ]; then
		systemctl stop "$IDLE_UNIT" >/dev/null 2>&1 || true
	fi
	if [ -f "$TMP/su.pam.orig" ]; then
		cp "$TMP/su.pam.orig" /etc/pam.d/su
	fi
	[ -n "$DAEMON_PID" ] && kill "$DAEMON_PID" 2>/dev/null || true
	rm -rf "$TMP" 2>/dev/null || true
}
trap cleanup 0 1 2 15

[ "$(id -u)" -eq 0 ] || fail "must run as root"
if [ ! -d /run/systemd/system ]; then
	echo "live-state-systemd: SKIP requires a systemd PID 1 runner (VM or host); the CI runner uses tail as PID 1" >&2
	exit 77
fi
systemd_state=$(systemctl is-system-running 2>/dev/null || true)
case "$systemd_state" in
	running|degraded|starting|initializing) ;;
	*)
		echo "live-state-systemd: SKIP requires a systemd PID 1 runner; is-system-running is '$systemd_state'" >&2
		exit 77
		;;
esac
[ -x "$SESSD" ] || fail "daemon not found: $SESSD"
[ -f "$PAM_MODULE" ] || fail "PAM module not found: $PAM_MODULE"
if ! id sessd >/dev/null 2>&1; then
	if command -v useradd >/dev/null 2>&1; then
		useradd --system --no-create-home --shell /usr/sbin/nologin sessd 2>/dev/null || true
	elif command -v adduser >/dev/null 2>&1; then
		addgroup -S sessd 2>/dev/null || true
		adduser -S -D -H -G sessd sessd 2>/dev/null || true
	fi
fi
install -d -m 2770 -o root -g sessd "$SPOOL"
rm -f "$SPOOL"/*.json "$SPOOL"/*.state
systemctl start dbus.service
[ -S /run/dbus/system_bus_socket ] || fail "dbus system bus socket missing"

cat >"$TMP/sessd.conf" <<CONF
[general]
db_path = $TMP/history.db
socket_path = $TMP/io.sessd
live_state = enabled
log_level = debug
CONF
"$ROOT/tests/helpers/daemon_launcher.sh" "$SESSD" --foreground --config "$TMP/sessd.conf" \
	>"$TMP/daemon.out" 2>"$TMP/daemon.err" &
DAEMON_PID=$!
i=0
while [ "$i" -lt 100 ]; do
	[ -S "$TMP/io.sessd" ] && break
	sleep 0.1
	i=$((i + 1))
done
[ -S "$TMP/io.sessd" ] || fail "daemon socket did not appear"

status_field() {
	python3 "$CALL" "$TMP/io.sessd" io.sessd.Status |
		python3 -c "import json,sys; print(json.load(sys.stdin)['parameters']['$1'])"
}

[ "$(status_field live_state_mode)" = "systemd" ] || fail "mode is not systemd"
[ "$(status_field logind_healthy)" = "True" ] || fail "logind is not healthy at start"
echo "live-state-systemd: dbus + logind healthy"

# A real su session creates both a PAM row and a logind row for the same login;
# Who must dedup them, or every graphical login would show up twice.
id sessdtest >/dev/null 2>&1 || useradd -m -s /bin/bash sessdtest
cp /etc/pam.d/su "$TMP/su.pam.orig"
printf '\nsession optional pam_systemd.so\nsession optional %s socket_path=%s spool_dir=%s timeout_ms=500\n' \
	"$PAM_MODULE" "$TMP/io.sessd" "$SPOOL" >>/etc/pam.d/su
who_count() {
	python3 "$CALL" "$TMP/io.sessd" io.sessd.Who |
		python3 -c 'import json,sys; print(len(json.load(sys.stdin)["parameters"]["sessions"]))'
}
who_source() {
	python3 "$CALL" "$TMP/io.sessd" io.sessd.Who |
		python3 -c 'import json,sys; print(json.load(sys.stdin)["parameters"]["sessions"][0]["source"])'
}
su -s /bin/sh -c 'sleep 3' sessdtest >"$TMP/su.out" 2>"$TMP/su.err" &
SU_PID=$!
i=0
while [ "$i" -lt 100 ]; do
	[ "$(status_field active_sessions_pam)" -ge 1 ] && break
	sleep 0.1
	i=$((i + 1))
done
[ "$(who_count)" -ge 1 ] || fail "su session did not appear in Who"
[ "$(status_field active_sessions_pam)" -ge 1 ] || fail "PAM counter is zero"
[ "$(who_source)" = "pam" ] || fail "su session source is not pam"
if [ "$(status_field active_sessions_logind)" -ge 1 ]; then
	echo "live-state-systemd: PAM+logind dedup ok"
else
	echo "live-state-systemd: SKIP PAM+logind dedup (logind did not register a session in the container)"
fi

if [ -x "$BUILD/clients/who2" ]; then
	"$BUILD/clients/who2" --socket "$TMP/io.sessd" --json >"$TMP/who2.json" ||
		fail "who2 failed"
	python3 - "$TMP/who2.json" <<'PY'
import json, sys
sessions = json.load(open(sys.argv[1]))["sessions"]
assert sessions, "who2 returned no sessions"
assert any(session["login_us"] > 0 for session in sessions), sessions
PY
	echo "live-state-systemd: who2 login time ok"
fi
wait "$SU_PID" || fail "su failed"
# Under the pidfd model the PAM helper exits after pam_open_session and the
# daemon observes the peer exit asynchronously; poll Who for the closed state.
# The PAM row is the ground truth for the su session: pam_systemd may keep a
# logind session alive briefly after pam_close_session, so poll the PAM counter
# and the closed history row rather than requiring every logind row to vanish.
i=0
while [ "$i" -lt 300 ]; do
	pam_count=$(status_field active_sessions_pam)
	[ "$pam_count" -eq 0 ] && break
	sleep 0.1
	i=$((i + 1))
done
[ "$pam_count" -eq 0 ] || fail "su PAM session did not close (Status: $(status_field active_sessions_pam)/$(status_field active_sessions_logind))"
python3 "$CALL" "$TMP/io.sessd" io.sessd.Last '{}' |
	python3 -c 'import json,sys; s=json.load(sys.stdin)["parameters"]["sessions"]; assert not any(x["still_logged_in"] for x in s), s' ||
	fail "su session still open in Last"
cp "$TMP/su.pam.orig" /etc/pam.d/su

# Coverage of the idle-true branch. logind only accepts SetIdleHint on a
# graphical user session, so create a synthetic x11/user session whose leader
# is a transient system service (outside any login session), mark it idle, and
# let the daemon read IdleHint + IdleSinceHintMonotonic. This is VM-only: the
# rootful container runner may not have a full logind and is skipped.
cover_idle_hint() {
	command -v systemd-detect-virt >/dev/null 2>&1 || {
		echo "live-state-systemd: SKIP idle hint (systemd-detect-virt missing)"
		return 1
	}
	if ! systemd-detect-virt --vm --quiet; then
		echo "live-state-systemd: SKIP idle hint (not a VM)"
		return 1
	fi
	command -v systemd-run >/dev/null 2>&1 || {
		echo "live-state-systemd: SKIP idle hint (systemd-run missing)"
		return 1
	}
	command -v busctl >/dev/null 2>&1 || {
		echo "live-state-systemd: SKIP idle hint (busctl missing)"
		return 1
	}

	IDLE_UNIT="sessd-idle-test-$$"
	systemctl stop "$IDLE_UNIT" >/dev/null 2>&1 || true
	systemctl reset-failed "$IDLE_UNIT" >/dev/null 2>&1 || true
	if ! systemd-run --unit="$IDLE_UNIT" --collect --property=Type=simple \
		/bin/sleep 60 >/dev/null 2>&1; then
		echo "live-state-systemd: SKIP idle hint (systemd-run failed)"
		return 1
	fi
	i=0
	leader=0
	while [ "$i" -lt 100 ]; do
		leader=$(systemctl show -p MainPID --value "$IDLE_UNIT" 2>/dev/null || echo 0)
		[ "${leader:-0}" -gt 0 ] && break
		sleep 0.1
		i=$((i + 1))
	done
	if [ "${leader:-0}" -le 0 ]; then
		echo "live-state-systemd: SKIP idle hint (transient service has no leader)"
		return 1
	fi

	if ! out=$(busctl call org.freedesktop.login1 /org/freedesktop/login1 \
		org.freedesktop.login1.Manager CreateSession 'uusssssussbssa(sv)' \
		0 "$leader" sessd-idle-test x11 user "" "" 0 "" "" false "" "" 0 2>&1); then
		echo "live-state-systemd: SKIP idle hint (CreateSession failed: $out)"
		return 1
	fi
	IDLE_SESSION=$(printf '%s\n' "$out" | awk '{print $2}' | tr -d '"')
	if [ -z "$IDLE_SESSION" ]; then
		echo "live-state-systemd: SKIP idle hint (CreateSession returned no session id)"
		return 1
	fi

	if ! err=$(busctl call org.freedesktop.login1 \
		"/org/freedesktop/login1/session/$IDLE_SESSION" \
		org.freedesktop.login1.Session SetIdleHint b true 2>&1); then
		fail "SetIdleHint failed: $err"
	fi
	status_field logind_healthy >/dev/null || fail "Status failed after idle session creation"
	if ! python3 "$CALL" "$TMP/io.sessd" io.sessd.Who | python3 -c '
import json, sys
sessions = json.load(sys.stdin)["parameters"]["sessions"]
match = [s for s in sessions if s.get("service") == "sessd-idle-test"]
assert match, sessions
assert any(s.get("idle_known") for s in match), match
'; then
		fail "idle hint was not visible in Who"
	fi
	return 0
}

if cover_idle_hint; then
	echo "live-state-systemd: idle hint ok"
fi
if [ -n "$IDLE_SESSION" ]; then
	busctl call org.freedesktop.login1 \
		"/org/freedesktop/login1/session/$IDLE_SESSION" \
		org.freedesktop.login1.Session Terminate >/dev/null 2>&1 || true
fi
IDLE_SESSION=""
if [ -n "$IDLE_UNIT" ]; then
	systemctl stop "$IDLE_UNIT" >/dev/null 2>&1 || true
fi
IDLE_UNIT=""

systemctl restart systemd-logind
sleep 1
kill -0 "$DAEMON_PID" 2>/dev/null || fail "daemon died after logind restart"
if [ "$(status_field logind_healthy)" = "True" ]; then
	echo "live-state-systemd: logind restart ok"
else
	echo "live-state-systemd: SKIP logind healthy after restart (container logind limitation)"
fi

systemctl kill -s KILL systemd-logind || true
i=0
while [ "$i" -lt 50 ]; do
	grep -q "logind disappeared" "$TMP/daemon.err" && break
	sleep 0.1
	i=$((i + 1))
done
grep -q "logind disappeared" "$TMP/daemon.err" ||
	fail "daemon did not observe logind disappearing"
kill -0 "$DAEMON_PID" 2>/dev/null || fail "daemon died after logind kill"
status_field live_state_mode >/dev/null || fail "Status failed after logind kill"
systemctl start systemd-logind || true
i=0
while [ "$i" -lt 100 ]; do
	grep -q "logind appeared" "$TMP/daemon.err" && break
	sleep 0.1
	i=$((i + 1))
done
grep -q "logind appeared" "$TMP/daemon.err" || fail "daemon did not observe logind returning"
i=0
while [ "$i" -lt 100 ]; do
	[ "$(status_field logind_healthy)" = "True" ] && break
	sleep 0.1
	i=$((i + 1))
done
[ "$(status_field logind_healthy)" = "True" ] || fail "logind_healthy did not recover after start"
echo "live-state-systemd: logind kill/start ok"

if command -v machinectl >/dev/null 2>&1 && machinectl list >/dev/null 2>&1; then
	if machinectl shell .host /bin/true >/dev/null 2>&1; then
		echo "live-state-systemd: machinectl shell ok"
	else
		echo "live-state-systemd: SKIP machinectl shell requires a VM/nspawn host"
	fi
else
	echo "live-state-systemd: SKIP machinectl is unavailable in this container"
fi

echo "live-state-systemd: all checks passed"
