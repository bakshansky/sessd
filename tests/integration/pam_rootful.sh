#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Rootful PAM integration for Debian: real sshd (publickey and password),
# su, login and cron. Run as root inside the rootful job container.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
BUILD=${1:-"$ROOT/build-pam"}
SESSD="$BUILD/sessd-test"
PAM_MODULE="$BUILD/src/pam/pam_sessd.so"
HARNESS="$BUILD/tests/integration/pam-harness"
LASTB2="$BUILD/clients/lastb2"
COUNT="$ROOT/tests/integration/db_session_count.py"
WCHECK="$ROOT/tests/helpers/wtmp_check.py"
TMP=$(mktemp -d /tmp/sessd-pam-it.XXXXXX)
SPOOL=/var/lib/sessd/spool
DAEMON_PID=""
SSHD_PID=""
CRON_PID=""
SSH_PIDS=""
PAM_FILES="/etc/pam.d/sshd /etc/pam.d/login /etc/pam.d/su /etc/pam.d/cron"
COMMON_SUM=""

fail() {
	echo "pam-rootful: $*" >&2
	for file in "$TMP"/*.err "$TMP"/*.log "$TMP"/*.out "$TMP"/daemon.out; do
		if [ -f "$file" ]; then
			echo "--- $file" >&2
			tail -30 "$file" >&2
		fi
	done
	exit 1
}

cleanup() {
	[ -n "$SSH_PIDS" ] && kill $SSH_PIDS 2>/dev/null || true
	[ -n "$SSHD_PID" ] && kill "$SSHD_PID" 2>/dev/null || true
	[ -n "$CRON_PID" ] && kill "$CRON_PID" 2>/dev/null || true
	[ -n "$DAEMON_PID" ] && kill "$DAEMON_PID" 2>/dev/null || true
	for file in $PAM_FILES; do
		if [ -f "$TMP/$(basename "$file").orig" ]; then
			cp "$TMP/$(basename "$file").orig" "$file"
		fi
	done
	rm -rf "$TMP" 2>/dev/null || true
}
trap cleanup 0 1 2 15

[ "$(id -u)" -eq 0 ] || fail "must run as root"
[ -x "$SESSD" ] || fail "daemon not found: $SESSD"
[ -x "$HARNESS" ] || fail "PAM harness not found: $HARNESS"
[ -x "$LASTB2" ] || fail "lastb2 not found: $LASTB2"
[ -f "$PAM_MODULE" ] || fail "PAM module not found: $PAM_MODULE"
install -d -m 700 "$SPOOL"
rm -f "$SPOOL"/*.json "$SPOOL"/*.state

COMMON_SUM=$(sha256sum /etc/pam.d/common-session | awk '{print $1}')

cat >"$TMP/sessd.conf" <<CONF
[general]
db_path = $TMP/history.db
socket_path = $TMP/io.sessd
log_level = debug

[shadow]
wtmp = true
wtmp_path = $TMP/wtmp
btmp = true
btmp_path = $TMP/btmp
CONF
"$SESSD" --foreground --config "$TMP/sessd.conf" >"$TMP/daemon.out" 2>"$TMP/daemon.err" &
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

# The root image is not a systemd/audit host: pam_systemd and pam_loginuid
# return PAM_SESSION_ERR in the container. Use a minimal real PAM stack per
# service for the integration test; only the session line points at sessd.
SESSION_LINE="session optional $PAM_MODULE socket_path=$TMP/io.sessd spool_dir=$SPOOL timeout_ms=500"
for file in $PAM_FILES; do
	cp "$file" "$TMP/$(basename "$file").orig"
	case "$(basename "$file")" in
		sshd|login)
			cat >"$file" <<PAM
auth [success=done default=ignore] pam_unix.so
auth [default=die] $PAM_MODULE authfail socket_path=$TMP/io.sessd spool_dir=$SPOOL timeout_ms=500
account required pam_unix.so
password required pam_unix.so
$SESSION_LINE
PAM
			;;
		su)
			cat >"$file" <<PAM
auth sufficient pam_rootok.so
auth [success=done default=ignore] pam_unix.so
auth [default=die] $PAM_MODULE authfail socket_path=$TMP/io.sessd spool_dir=$SPOOL timeout_ms=500
account required pam_unix.so
$SESSION_LINE
PAM
			;;
		cron)
			cat >"$file" <<PAM
account required pam_permit.so
$SESSION_LINE
PAM
			;;
	esac
done

id sessdtest >/dev/null 2>&1 || useradd -m -s /bin/bash sessdtest
echo 'sessdtest:testpass' | chpasswd


ssh-keygen -A >/dev/null 2>&1 || true
mkdir -p /run/sshd
ssh-keygen -q -t ed25519 -N '' -f "$TMP/id"
install -d -m 700 -o sessdtest -g sessdtest /home/sessdtest/.ssh
install -m 600 -o sessdtest -g sessdtest "$TMP/id.pub" /home/sessdtest/.ssh/authorized_keys
for user in concuser chaosuser; do
	id "$user" >/dev/null 2>&1 || useradd -m -s /bin/bash "$user"
	install -d -m 700 -o "$user" -g "$user" "/home/$user/.ssh"
	install -m 600 -o "$user" -g "$user" "$TMP/id.pub" "/home/$user/.ssh/authorized_keys"
done

cat >"$TMP/sshd_config" <<SSHD
Port 22222
ListenAddress 127.0.0.1
UsePAM yes
PasswordAuthentication yes
KbdInteractiveAuthentication no
PubkeyAuthentication yes
PermitRootLogin no
PidFile $TMP/sshd.pid
HostKey /etc/ssh/ssh_host_ed25519_key
LogLevel VERBOSE
SSHD
/usr/sbin/sshd -f "$TMP/sshd_config" -E "$TMP/sshd.log"
i=0
while [ "$i" -lt 100 ]; do
	if [ -f "$TMP/sshd.pid" ]; then
		SSHD_PID=$(cat "$TMP/sshd.pid")
		break
	fi
	sleep 0.1
	i=$((i + 1))
done
[ -n "$SSHD_PID" ] || fail "sshd did not start"

wait_open() {
	user=$1
	service=$2
	i=0
	while [ "$i" -lt 150 ]; do
		count=$(python3 "$COUNT" "$TMP/history.db" "$user" "$service" open)
		if [ "$count" -ge 1 ]; then
			return 0
		fi
		sleep 0.1
		i=$((i + 1))
	done
	return 1
}

wait_closed() {
	user=$1
	service=$2
	i=0
	while [ "$i" -lt 150 ]; do
		count=$(python3 "$COUNT" "$TMP/history.db" "$user" "$service" closed)
		if [ "$count" -ge 1 ]; then
			return 0
		fi
		sleep 0.1
		i=$((i + 1))
	done
	return 1
}

wait_failed() {
	user=$1
	service=$2
	expected=$3
	i=0
	while [ "$i" -lt 150 ]; do
		count=$(python3 "$COUNT" "$TMP/history.db" "$user" "$service" failed)
		if [ "$count" -ge "$expected" ]; then
			return 0
		fi
		sleep 0.1
		i=$((i + 1))
	done
	return 1
}

# pam_sessd authfail runs only when the preceding pam_unix fails. The PAM
# stack's success=done skips it on success, so a successful auth must not
# record a failure.
attempt=1
while [ "$attempt" -le 3 ]; do
	if "$HARNESS" auth sshd sessdtest wrongpass; then
		fail "pam-harness wrong password unexpectedly succeeded"
	fi
	attempt=$((attempt + 1))
done
wait_failed sessdtest sshd 3 || fail "failed PAM logins were not recorded"
"$HARNESS" auth sshd sessdtest testpass || fail "pam-harness correct password failed"
wait_failed sessdtest sshd 3 || fail "successful auth changed the failed count"
python3 "$WCHECK" "$TMP/btmp" sessdtest failed 3 || fail "btmp shadow records missing"
"$LASTB2" --socket "$TMP/io.sessd" -u sessdtest >"$TMP/lastb.out" 2>"$TMP/lastb.err" ||
	fail "lastb2 daemon query failed"
grep -q sessdtest "$TMP/lastb.out" || fail "lastb2 did not show the failed user"
echo "pam-rootful: authfail and lastb2 ok"


wait_count() {
	user=$1
	service=$2
	state=$3
	expected=$4
	i=0
	while [ "$i" -lt 200 ]; do
		count=$(python3 "$COUNT" "$TMP/history.db" "$user" "$service" "$state")
		if [ "$count" -ge "$expected" ]; then
			return 0
		fi
		sleep 0.1
		i=$((i + 1))
	done
	return 1
}

SSH_OPTS="-p 22222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5"

ssh -i "$TMP/id" $SSH_OPTS sessdtest@127.0.0.1 'sleep 3' >"$TMP/ssh-pub.out" 2>"$TMP/ssh-pub.err" &
SSH_PIDS=$!
wait_open sessdtest sshd || fail "publickey sshd session not recorded"
wait "$SSH_PIDS" || fail "publickey ssh failed"
wait_closed sessdtest sshd || fail "publickey sshd session not closed"
python3 "$WCHECK" "$TMP/wtmp" sessdtest login 1 || fail "wtmp login record missing"
python3 "$WCHECK" "$TMP/wtmp" sessdtest logout 1 || fail "wtmp logout record missing"
if command -v last >/dev/null 2>&1; then
	last -f "$TMP/wtmp" | grep -q sessdtest || fail "last cannot read the shadow wtmp"
fi
echo "pam-rootful: sshd publickey ok"

# sshd does not call pam_sm_authenticate for publickey authentication. A wrong
# key must fail without adding a failed-login event.
ssh-keygen -q -t ed25519 -N '' -f "$TMP/wrong-key"
if ssh -i "$TMP/wrong-key" $SSH_OPTS -o BatchMode=yes \
	-o PreferredAuthentications=publickey -o PubkeyAuthentication=yes \
	-o PasswordAuthentication=no sessdtest@127.0.0.1 true >"$TMP/ssh-wrong.out" 2>"$TMP/ssh-wrong.err"; then
	fail "wrong publickey unexpectedly succeeded"
fi
sleep 1
count=$(python3 "$COUNT" "$TMP/history.db" sessdtest sshd failed)
[ "$count" -eq 3 ] || fail "publickey failure changed the PAM failed count: $count"
echo "pam-rootful: publickey failures are outside PAM auth"

# logrotate-style rename: the daemon must reopen the path for the next login.
mv "$TMP/wtmp" "$TMP/wtmp.1"
i=0
while [ "$i" -lt 50 ]; do
	[ -e "$TMP/wtmp" ] && break
	sleep 0.1
	i=$((i + 1))
done
[ -e "$TMP/wtmp" ] || fail "wtmp was not reopened after rotation"
echo "pam-rootful: wtmp rotation reopen ok"

sshpass -p testpass ssh $SSH_OPTS -o PreferredAuthentications=password -o PubkeyAuthentication=no \
	sessdtest@127.0.0.1 'sleep 3' >"$TMP/ssh-pass.out" 2>"$TMP/ssh-pass.err" &
SSH_PIDS=$!
wait_open sessdtest sshd || fail "password sshd session not recorded"
wait "$SSH_PIDS" || fail "password ssh failed"
wait_closed sessdtest sshd || fail "password sshd session not closed"
python3 "$WCHECK" "$TMP/wtmp" sessdtest login 1 || fail "wtmp did not follow rotation"
python3 "$WCHECK" "$TMP/wtmp.1" sessdtest login 1 || fail "old wtmp lost records"
echo "pam-rootful: sshd password ok"

su -s /bin/sh -c 'sleep 2' sessdtest >"$TMP/su.out" 2>"$TMP/su.err" &
SU_PID=$!
wait_open sessdtest su || fail "su session not recorded"
wait "$SU_PID" || fail "su failed"
wait_closed sessdtest su || fail "su session not closed"
echo "pam-rootful: su ok"

# Drive a real login(1) and wait for the shell prompt at the start of a line.
# A bare {\$|#} matches '#' in the kernel version line of the login banner or
# '$' in MOTD before the shell starts, so "exit" got sent to login's password
# or banner phase and the spawned login was left hanging across retries.
# Require the fixture-stable "<user>@<host>:<cwd>$ " prompt: a line containing
# no '$' or '#' before the final prompt sigil and a trailing space.
login_ok=0
attempt=1
while [ "$attempt" -le 3 ]; do
	if expect -c '
set timeout 20
spawn script -qec "login" /dev/null
expect {
	"login:" {}
	timeout { puts stderr "login: timed out waiting for login:"; exit 1 }
}
send "sessdtest\r"
expect {
	"Password:" {}
	timeout { puts stderr "login: timed out waiting for Password:"; exit 1 }
}
send "testpass\r"
expect {
	-re {(^|\r\n)[^\r\n$#]*[$#] $} {}
	timeout { puts stderr "login: timed out waiting for shell prompt"; exit 1 }
}
send "exit\r"
expect {
	eof {}
	timeout { puts stderr "login: timed out waiting for eof"; exit 1 }
}
catch wait result
set status [lindex $result 3]
if {$status != 0} {
	puts stderr "login: spawned process exited with $status"
	exit 1
}
exit 0
' >"$TMP/login.out" 2>"$TMP/login.err"; then
		if wait_closed sessdtest login; then
			login_ok=1
			break
		fi
	fi
	# A failed/timed-out expect can leave login (and its child shell) alive;
	# reap it before retrying so it cannot record a late logout on the next
	# attempt or produce a false wait_closed.
	for pid in $(pgrep -f "^login( |$)" 2>/dev/null || true); do
		kill "$pid" 2>/dev/null || true
	done
	echo "pam-rootful: login attempt $attempt did not complete a session, retrying" >&2
	sleep 1
	attempt=$((attempt + 1))
done
[ "$login_ok" -eq 1 ] || fail "login session not recorded: $(cat "$TMP/login.err")"
echo "pam-rootful: login ok"

install -d -m 755 /var/spool/cron/crontabs
printf '* * * * * sleep 2\n' >/tmp/sessdtest.cron
crontab -u sessdtest /tmp/sessdtest.cron
/usr/sbin/cron -f >"$TMP/cron.out" 2>"$TMP/cron.err" &
CRON_PID=$!
i=0
while [ "$i" -lt 180 ]; do
	count=$(python3 "$COUNT" "$TMP/history.db" sessdtest cron open)
	if [ "$count" -ge 1 ]; then
		break
	fi
	sleep 0.5
	i=$((i + 1))
done
[ "$count" -ge 1 ] || fail "cron session not recorded: $(cat "$TMP/cron.err")"
wait_closed sessdtest cron || fail "cron session not closed"
echo "pam-rootful: cron ok"

# Concurrency: ten simultaneous sshd sessions, all recorded; a single threaded loop would not catch the lost-update bug in the session counter.
SSH_PIDS=""
i=1
while [ "$i" -le 10 ]; do
	ssh -i "$TMP/id" $SSH_OPTS concuser@127.0.0.1 'sleep 4' >"$TMP/conc-$i.out" 2>"$TMP/conc-$i.err" &
	SSH_PIDS="$SSH_PIDS $!"
	i=$((i + 1))
done
wait_count concuser sshd open 10 || fail "concurrent sessions not recorded"
for pid in $SSH_PIDS; do
	wait "$pid" || fail "concurrent ssh failed"
done
wait_count concuser sshd closed 10 || fail "concurrent sessions not closed"
echo "pam-rootful: concurrency ok"

# Chaos: kill the daemon mid-login, let PAM spool, restart after 30 s. The wait is deliberate: restarting too fast race with PAM's timeout_ms and the spool entries get lost.
SSH_PIDS=""
i=1
while [ "$i" -le 10 ]; do
	ssh -i "$TMP/id" $SSH_OPTS chaosuser@127.0.0.1 'sleep 2' >"$TMP/chaos-$i.out" 2>"$TMP/chaos-$i.err" &
	SSH_PIDS="$SSH_PIDS $!"
	i=$((i + 1))
done
sleep 0.5
kill "$DAEMON_PID" 2>/dev/null || true
for pid in $SSH_PIDS; do
	wait "$pid" || fail "chaos ssh failed"
done
i=0
while kill -0 "$DAEMON_PID" 2>/dev/null && [ "$i" -lt 100 ]; do
	sleep 0.1
	i=$((i + 1))
done
wait "$DAEMON_PID" 2>/dev/null || true
sleep 30
"$SESSD" --foreground --config "$TMP/sessd.conf" >"$TMP/daemon2.out" 2>"$TMP/daemon2.err" &
DAEMON_PID=$!
i=0
while [ "$i" -lt 100 ]; do
	[ -S "$TMP/io.sessd" ] && break
	sleep 0.1
	i=$((i + 1))
done
[ -S "$TMP/io.sessd" ] || fail "daemon did not restart"
wait_count chaosuser sshd total 10 || fail "chaos sessions not replayed"
wait_count chaosuser sshd open 0 || fail "chaos replay left ghost sessions"
python3 "$WCHECK" "$TMP/wtmp" chaosuser login 10 || fail "chaos logins missing from wtmp"
python3 "$WCHECK" "$TMP/wtmp" chaosuser logout 10 || fail "chaos logouts missing from wtmp"
echo "pam-rootful: chaos replay ok"

# Debian uninstall must remove the spool. The RPM scriptlets are exercised by
# tests/integration/sessd_rpm_package_test.sh against real packages.
install -d -m 700 /var/lib/sessd/spool
: >/var/lib/sessd/spool/example.json
: >/var/lib/sessd/spool/example.state
sh "$ROOT/packaging/debian/sessd.postrm" remove
[ -z "$(ls -A /var/lib/sessd/spool)" ] || fail "postrm left spool files"
echo "pam-rootful: uninstall cleanup ok"

[ "$(sha256sum /etc/pam.d/common-session | awk '{print $1}')" = "$COMMON_SUM" ] ||
	fail "common-session was modified"

echo "pam-rootful: all checks passed"
