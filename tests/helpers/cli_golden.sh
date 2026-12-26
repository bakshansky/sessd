#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Golden-output harness for the sessd command-line clients.
#
# The harness starts a real daemon against a temporary database, seeds three
# fixed sessions, and runs one client with a deterministic environment. It
# captures stdout, stderr, and the exit status separately and compares them
# byte-for-byte with checked-in golden files.
#
# Text output is normalized for host-dependent values (temporary paths) and
# human-readable formatting (durations, the "still logged in" marker). JSON
# output is a strict contract: when the invocation contains --json, no
# normalization is applied at all, because a single changed byte in JSON is a
# client bug.
#
# The caller sets:
# CLI_GOLDEN_SESSD absolute path to the sessd daemon (typo "sesd" in older docs)
# CLI_GOLDEN_CLIENT absolute path to the client under test
# CLI_GOLDEN_NAME golden directory name, e.g. "last2"
# CLI_GOLDEN_SOURCE repository root
#
# and then uses:
# cli_golden_init
# cli_golden_case NAME [ARGS...]
# cli_golden_finish
#
# Set CLI_GOLDEN_UPDATE=1 to rewrite the golden files instead of comparing.

CLI_GOLDEN_TMP=""
CLI_GOLDEN_DAEMON_PID=""
CLI_GOLDEN_FAILURES=0
CLI_GOLDEN_CASES=0

# Updates require CLI_GOLDEN_UPDATE=1, SESSD_GOLDEN_ALLOW_UPDATE=1, an
# interactive TTY, and no CI/automation marker (detected by variable name).
if [ "${CLI_GOLDEN_UPDATE:-0}" = "1" ]; then
	cli_golden_ci_markers=$(
		env | grep -E '^(CI|GITHUB_ACTIONS|GITLAB_CI|FORGEJO_ACTIONS|GITEA_ACTIONS|BUILD_ID|BUILD_NUMBER|RUNNER_[A-Za-z0-9_]*|TF_BUILD|BUILDKITE|TRAVIS|CIRCLECI|JENKINS_URL|DRONE|SEMAPHORE|TEAMCITY_VERSION|APPVEYOR|CI_NAME|SESSD_CI)=' || true
	)
	if [ -n "$cli_golden_ci_markers" ]; then
		echo "cli-golden: refusing golden update: CI/automation environment detected" >&2
		printf '%s\n' "$cli_golden_ci_markers" >&2
		exit 1
	fi
	if [ "${SESSD_GOLDEN_ALLOW_UPDATE:-0}" != "1" ]; then
		echo "cli-golden: CLI_GOLDEN_UPDATE=1 requires explicit SESSD_GOLDEN_ALLOW_UPDATE=1" >&2
		exit 1
	fi
	if [ ! -t 0 ]; then
		echo "cli-golden: golden update requires an interactive TTY ([ -t 0 ])" >&2
		exit 1
	fi
	echo "cli-golden: WARNING rewriting golden fixtures (CLI_GOLDEN_UPDATE=1, SESSD_GOLDEN_ALLOW_UPDATE=1)" >&2
fi

cli_golden_dirname() {
	dirname "$1"
}

cli_golden_init() {
	CLI_GOLDEN_TMP=$(mktemp -d /tmp/sessd-cli-golden.XXXXXX)
	CLI_GOLDEN_GOLDEN_DIR="$CLI_GOLDEN_SOURCE/tests/fixtures/cli/$CLI_GOLDEN_NAME"
	mkdir -p "$CLI_GOLDEN_TMP/run"
	trap 'cli_golden_cleanup' 0 1 2 15

	cat >"$CLI_GOLDEN_TMP/sessd.conf" <<CONF
[general]
db_path = $CLI_GOLDEN_TMP/history.db
socket_path = $CLI_GOLDEN_TMP/io.sessd
live_state = disabled
log_level = info
CONF

	# Start once to create the schema, then stop before seeding: a live daemon
	# hold the DB and would race our direct inserts, so we let it exit first.
	# Restart afterwards so the client reads a clean, fully seeded database,
	# not a half-written one that just look seeded.
	cli_golden_start
	cli_golden_stop
	cli_golden_seed
	# Re-seed once more after the second start: restart reconciliation closed
	# the historical open row on startup, and CLI goldens need it open.
	cli_golden_start
	cli_golden_seed
	cli_golden_start
}

cli_golden_start() {
	if [ "$(awk '/^NoNewPrivs:/{print $2}' /proc/self/status)" != "1" ] &&
	   command -v capsh >/dev/null 2>&1; then
		"$CLI_GOLDEN_SOURCE/tests/helpers/daemon_launcher.sh" \
			"$CLI_GOLDEN_SESSD" --foreground --config "$CLI_GOLDEN_TMP/sessd.conf" \
			>"$CLI_GOLDEN_TMP/daemon.out" 2>"$CLI_GOLDEN_TMP/daemon.err" &
	else
		"$CLI_GOLDEN_SESSD" --foreground --config "$CLI_GOLDEN_TMP/sessd.conf" \
			>"$CLI_GOLDEN_TMP/daemon.out" 2>"$CLI_GOLDEN_TMP/daemon.err" &
	fi
	CLI_GOLDEN_DAEMON_PID=$!
	i=0
	while [ "$i" -lt 100 ]; do
		[ -S "$CLI_GOLDEN_TMP/io.sessd" ] && return 0
		sleep 0.1
		i=$((i + 1))
	done
	echo "cli-golden: daemon socket did not appear" >&2
	cat "$CLI_GOLDEN_TMP/daemon.err" >&2
	exit 1
}

cli_golden_stop() {
	[ -n "$CLI_GOLDEN_DAEMON_PID" ] || return 0
	kill "$CLI_GOLDEN_DAEMON_PID" 2>/dev/null || true
	i=0
	while kill -0 "$CLI_GOLDEN_DAEMON_PID" 2>/dev/null && [ "$i" -lt 100 ]; do
		sleep 0.1
		i=$((i + 1))
	done
	wait "$CLI_GOLDEN_DAEMON_PID" 2>/dev/null || true
	CLI_GOLDEN_DAEMON_PID=""
	rm -f "$CLI_GOLDEN_TMP/io.sessd"
}

cli_golden_cleanup() {
	cli_golden_stop
	rm -rf "$CLI_GOLDEN_TMP" 2>/dev/null || true
}

cli_golden_seed() {
	python3 - "$CLI_GOLDEN_TMP/history.db" <<'PY'
import sqlite3
import sys

db = sqlite3.connect(sys.argv[1])
# Restart reconciliation closes stale open rows before serving (D3); this
# helper seeds the historical open sessions for CLI goldens after startup.
db.execute("DELETE FROM events")
db.execute("DELETE FROM lastlog")

# Fixed sessions used by every CLI golden. Timestamps are UTC, so the golden
# output is the same no matter where CI runs. The harness exports TZ=UTC too;
# spelling the times out here documents intent for the duration cases:
# alice 2024-01-15 10:30:00 -> 11:30:00, closed, duration 01:00
# bob 2024-01-14 10:00:00 -> 10:30:00, closed, duration 00:30
# carol 2024-01-16 09:00:00, still open, in a container
rows = [
	("golden-s-alice", "golden-alice", 1705314600000000, 2, "alice", "pts/0",
	 "192.0.2.1", "sshd", 1705318200000000, ""),
	("golden-s-bob", "golden-bob", 1705226400000000, 2, "bob", "tty1",
	 "", "login", 1705228200000000, ""),
	("golden-s-carol", "golden-carol", 1705395600000000, 1, "carol", "pts/3",
	 "2001:db8::1", "sshd", None,
	 "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
]
for session_id, event_id, login_us, status, user, tty, host, service, logout_us, container in rows:
	db.execute(
		"INSERT INTO events (session_id,event_id,timestamp_us,type,status,user,tty,host,"
		"service,source_ip,container,pid,boot_id,logout_us,created_us) "
		"VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
		(session_id, event_id, login_us, 1, status, user, tty, host, service,
		 "", container, 0, "", logout_us, login_us),
	)

db.execute(
	"INSERT INTO events (session_id,event_id,timestamp_us,type,status,user,tty,host,"
	"service,source_ip,container,pid,boot_id,logout_us,created_us) "
	"VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
	("golden-s-failed", "golden-failed", 1705314600000000, 4, 2, "mallory", "ssh",
	 "198.51.100.7", "sshd", "", "", 0, "", 1705314600000000, 1705314600000000),
)

# lastlog mirrors the most recent login per user; seed it explicitly because the
# fixture inserts events directly instead of going through event_insert.
lastlog_rows = [
	("alice", 1705314600000000, "pts/0", "192.0.2.1", "sshd", "192.0.2.1"),
	("bob", 1705226400000000, "tty1", "", "login", ""),
]
for user, last_us, tty, host, service, source_ip in lastlog_rows:
	db.execute(
		"INSERT INTO lastlog (user,last_timestamp_us,last_tty,last_host,last_service,"
		"last_source_ip) VALUES (?,?,?,?,?,?)",
		(user, last_us, tty, host, service, source_ip),
	)
db.commit()
db.close()
PY
}

# cli_golden_normalize SRC DST STRICT
# STRICT=1 copies the file unchanged: the JSON contract is byte-exact, so even
# a harmless-looking whitespace rewrite would mask a client formatting bug.
cli_golden_normalize() {
	src=$1
	dst=$2
	strict=$3

	if [ "$strict" = "1" ]; then
		cp "$src" "$dst"
		return 0
	fi
	sed -e "s|$CLI_GOLDEN_TMP|<TMPDIR>|g" \
		-e 's/still logged in/<STILL_LOGGED_IN>/g' \
		-e 's/[[:space:]][[:space:]]*\([0-9][0-9]*d+\)\{0,1\}[0-9][0-9]*:[0-9][0-9]*$/ <DURATION>/' \
		"$src" >"$dst"
}

cli_golden_case() {
	name=$1
	shift
	CLI_GOLDEN_CASES=$((CLI_GOLDEN_CASES + 1))

	out="$CLI_GOLDEN_TMP/run/$name.out"
	err="$CLI_GOLDEN_TMP/run/$name.err"
	rcfile="$CLI_GOLDEN_TMP/run/$name.rc"
	strict=0
	for argument in "$@"; do
		case "$argument" in
		--json | --json=*)
			strict=1
			;;
		esac
	done

	if (
		cd "$CLI_GOLDEN_SOURCE" || exit 1
		TZ=UTC LC_ALL=C LANG=C "$CLI_GOLDEN_CLIENT" "$@"
	) >"$out" 2>"$err"; then
		echo 0 >"$rcfile"
	else
		echo "$?" >"$rcfile"
	fi

	cli_golden_normalize "$out" "$out.norm" "$strict"
	cli_golden_normalize "$err" "$err.norm" "$strict"

	golden_out="$CLI_GOLDEN_GOLDEN_DIR/$name.out"
	golden_err="$CLI_GOLDEN_GOLDEN_DIR/$name.err"
	golden_rc="$CLI_GOLDEN_GOLDEN_DIR/$name.rc"

	if [ "${CLI_GOLDEN_UPDATE:-0}" = "1" ]; then
		mkdir -p "$CLI_GOLDEN_GOLDEN_DIR"
		cp "$out.norm" "$golden_out"
		cp "$err.norm" "$golden_err"
		cp "$rcfile" "$golden_rc"
		echo "cli-golden: wrote $CLI_GOLDEN_NAME/$name (exit $(cat "$rcfile"))"
		return 0
	fi

	# Compare each stream and the exit status separately and report all three:
	# stopping at the first difference would hide the others and cost another
	# full harness run to find them.
	failed=0
	if ! cmp -s "$out.norm" "$golden_out"; then
		echo "cli-golden: $CLI_GOLDEN_NAME/$name stdout differs" >&2
		diff -u "$golden_out" "$out.norm" >&2 || true
		failed=1
	fi
	if ! cmp -s "$err.norm" "$golden_err"; then
		echo "cli-golden: $CLI_GOLDEN_NAME/$name stderr differs" >&2
		diff -u "$golden_err" "$err.norm" >&2 || true
		failed=1
	fi
	if ! cmp -s "$rcfile" "$golden_rc"; then
		echo "cli-golden: $CLI_GOLDEN_NAME/$name exit status differs" >&2
		echo "expected: $(cat "$golden_rc" 2>/dev/null || echo missing)" >&2
		echo "actual:   $(cat "$rcfile")" >&2
		failed=1
	fi
	if [ "$failed" -ne 0 ]; then
		CLI_GOLDEN_FAILURES=$((CLI_GOLDEN_FAILURES + 1))
	fi
}

# cli_golden_case_fake NAME RESPONSE_FILE [ARGS...]
# Runs one case against a fixed Varlink response instead of the live daemon.
# Use it for replies the standalone daemon cannot produce (e.g. logind sessions
# with a known idle time); the client formatting is what we want to pin down.
# The .ready file matters: bind() creates the socket inode before listen(), so
# without it the client can race into ECONNREFUSED and blame the wrong code.
cli_golden_case_fake() {
	name=$1
	response=$2
	shift 2
	socket="$CLI_GOLDEN_TMP/fake-$name.sock"
	ready="$socket.ready"

	rm -f "$socket" "$ready"
	python3 "$CLI_GOLDEN_SOURCE/tests/helpers/fake_varlink_server.py" "$socket" "$response" \
		>/dev/null 2>"$CLI_GOLDEN_TMP/fake-$name.err" &
	pid=$!
	i=0
	while [ "$i" -lt 100 ]; do
		if [ -S "$socket" ] && [ -f "$ready" ]; then
			break
		fi
		sleep 0.05
		i=$((i + 1))
	done
	if [ ! -S "$socket" ] || [ ! -f "$ready" ]; then
		echo "cli-golden: fake server for $name did not start" >&2
		cat "$CLI_GOLDEN_TMP/fake-$name.err" >&2
		exit 1
	fi

	cli_golden_case "$name" "$@" --socket "$socket"
	kill "$pid" 2>/dev/null || true
	wait "$pid" 2>/dev/null || true
	rm -f "$socket" "$ready"
}

cli_golden_finish() {
	cli_golden_stop
	if [ "${CLI_GOLDEN_UPDATE:-0}" = "1" ]; then
		echo "cli-golden: $CLI_GOLDEN_NAME updated $CLI_GOLDEN_CASES cases"
		return 0
	fi
	if [ "$CLI_GOLDEN_FAILURES" -ne 0 ]; then
		echo "cli-golden: $CLI_GOLDEN_NAME failed $CLI_GOLDEN_FAILURES of $CLI_GOLDEN_CASES cases" >&2
		return 1
	fi
	echo "cli-golden: $CLI_GOLDEN_NAME passed $CLI_GOLDEN_CASES cases"
	return 0
}
