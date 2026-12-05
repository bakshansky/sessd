#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Run sessd inside a rootful Podman container with --pid=host and prove that a
# host client's session is closed when its host PID exits. A second container
# without --pid=host must log the private-PID-namespace warning.
#
# Usage: sessd_containerized.sh BUILD_DIR [REPO_DIR]
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
BUILD=${1:-"$ROOT/build-vm"}
ROOT_DIR=${2:-"$ROOT"}
SESSD="$BUILD/sessd-test"
CLIENT="$ROOT/tests/integration/container_client.py"
DBPID="$ROOT/tests/integration/db_session_by_pid.py"
CALL="$ROOT/tests/integration/varlink_call.py"
TMP=$(mktemp -d /tmp/sessd-containerized.XXXXXX)
IMAGE=localhost/sessd-debian:13
CONTAINER_HOST="sessd-container-host-$$"
CONTAINER_PRIVATE="sessd-container-private-$$"
STARTED=""

fail() {
	echo "sessd-containerized: $*" >&2
	for file in "$TMP"/*.out "$TMP"/*.err "$TMP"/*.conf "$TMP"/*.json; do
		if [ -f "$file" ]; then
			echo "--- $file" >&2
			tail -40 "$file" >&2
		fi
	done
	for name in "$CONTAINER_HOST" "$CONTAINER_PRIVATE"; do
		if podman container exists "$name" 2>/dev/null; then
			echo "--- podman logs $name" >&2
			podman logs "$name" 2>&1 | tail -60 >&2 || true
		fi
	done
	exit 1
}

cleanup() {
	for name in $STARTED; do
		podman stop "$name" >/dev/null 2>&1 || true
		podman rm -f "$name" >/dev/null 2>&1 || true
	done
	rm -rf "$TMP" 2>/dev/null || true
}
trap cleanup 0 1 2 15

[ "$(id -u)" -eq 0 ] || fail "must run as root"
[ -x "$SESSD" ] || fail "daemon not found: $SESSD"
[ -f "$CLIENT" ] || fail "client not found: $CLIENT"
[ -f "$DBPID" ] || fail "database helper not found: $DBPID"

if ! command -v podman >/dev/null 2>&1; then
	echo "sessd-containerized: installing podman"
	apt-get update -qq
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq podman
fi
command -v podman >/dev/null 2>&1 || fail "podman is unavailable and could not be installed"

mkdir -p "$TMP/image"
cp "$SESSD" "$TMP/image/sessd"
cat >"$TMP/image/Containerfile" <<'CONTAINERFILE'
FROM docker.io/library/debian:13-slim
RUN apt-get update \
	&& apt-get install -y --no-install-recommends libsqlite3-0 libjansson4 libsystemd0 \
	&& rm -rf /var/lib/apt/lists/*
COPY sessd /usr/local/bin/sessd
ENTRYPOINT ["/usr/local/bin/sessd"]
CONTAINERFILE

echo "sessd-containerized: building $IMAGE"
podman build --pull=missing -t "$IMAGE" "$TMP/image" >"$TMP/build.out" 2>"$TMP/build.err" ||
	fail "podman build failed"

start_container() {
	name=$1
	pid_option=$2
	network_option=$3
	run_dir=$4
	db_dir=$5
	conf=$6

	mkdir -p "$run_dir" "$db_dir"
	chmod 755 "$run_dir"
	chmod 700 "$db_dir"
	cat >"$conf" <<CONF
[general]
db_path = /var/lib/sessd/history.db
socket_path = /run/sessd/io.sessd
live_state = disabled
log_level = debug

[shadow]
wtmp = false
btmp = false
CONF
	chmod 600 "$conf"
	# NET_ADMIN allows the process connector. It is a deployment requirement
	# for the fast netlink close; without it the daemon uses the 30 s poll.
	podman run -d --rm --name "$name" $pid_option $network_option \
		--cap-add=NET_ADMIN \
		-v "$run_dir:/run/sessd" \
		-v "$db_dir:/var/lib/sessd" \
		-v "$conf:/sessd.conf:ro" \
		"$IMAGE" --foreground --config /sessd.conf >/dev/null
	STARTED="$STARTED $name"
}

wait_socket() {
	path=$1
	i=0
	while [ "$i" -lt 200 ]; do
		if [ -S "$path" ]; then
			return 0
		fi
		sleep 0.1
		i=$((i + 1))
	done
	return 1
}

container_running() {
	[ "$(podman inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = "true" ]
}

# --- sessd with --pid=host: host client, host PID, netlink close ----------
# Only --pid=host puts the host client into the daemon's PID namespace, so the
# netlink connector can match its pid; a private namespace would miss the exit.
RUN_HOST="$TMP/run-host"
DB_HOST="$TMP/db-host"
CONF_HOST="$TMP/host.conf"
start_container "$CONTAINER_HOST" "--pid=host" "--network=host" "$RUN_HOST" "$DB_HOST" "$CONF_HOST"
wait_socket "$RUN_HOST/io.sessd" || fail "host-PID container did not create the socket"
container_running "$CONTAINER_HOST" || fail "host-PID container exited"
if podman logs "$CONTAINER_HOST" 2>&1 | grep -q "without --pid=host"; then
	fail "host-PID container emitted the private-PID-namespace warning"
fi
if podman logs "$CONTAINER_HOST" 2>&1 | grep -q "netlink unavailable"; then
	fail "netlink is unavailable in the --pid=host container; NET_ADMIN is missing"
fi

python3 "$CLIENT" "$RUN_HOST/io.sessd" "container-host-$$" >"$TMP/client.out" 2>"$TMP/client.err" &
CLIENT_PID=$!
OPEN_RESULT=$(python3 "$DBPID" "$DB_HOST/history.db" "$CLIENT_PID" open 15) ||
	fail "session for host pid $CLIENT_PID was not recorded"
CONTAINER=${OPEN_RESULT#container=}
[ -z "$CONTAINER" ] || fail "host login got container '$CONTAINER'"
echo "sessd-containerized: recorded host pid $CLIENT_PID"

kill -KILL "$CLIENT_PID"
wait "$CLIENT_PID" 2>/dev/null || true
CLOSED_RESULT=$(python3 "$DBPID" "$DB_HOST/history.db" "$CLIENT_PID" closed 15) ||
	fail "host pid $CLIENT_PID did not close through netlink"
CONTAINER=${CLOSED_RESULT#container=}
[ -z "$CONTAINER" ] || fail "closed host session container changed to '$CONTAINER'"
echo "sessd-containerized: --pid=host session closed"

podman stop "$CONTAINER_HOST" >/dev/null 2>&1 || true
podman rm -f "$CONTAINER_HOST" >/dev/null 2>&1 || true
STARTED=" $CONTAINER_PRIVATE"

# --- sessd without --pid=host: warning, no crash --------------------------
# Here private PIDs make netlink close unreliable, so the daemon must warn and
# fall back to the slow poll instead of dying or losing the session.
RUN_PRIVATE="$TMP/run-private"
DB_PRIVATE="$TMP/db-private"
CONF_PRIVATE="$TMP/private.conf"
start_container "$CONTAINER_PRIVATE" "" "" "$RUN_PRIVATE" "$DB_PRIVATE" "$CONF_PRIVATE"
wait_socket "$RUN_PRIVATE/io.sessd" || fail "private-PID container did not create the socket"
container_running "$CONTAINER_PRIVATE" || fail "private-PID container exited"
i=0
WARNED=0
while [ "$i" -lt 100 ]; do
	if podman logs "$CONTAINER_PRIVATE" 2>&1 | grep -q "without --pid=host"; then
		WARNED=1
		break
	fi
	sleep 0.1
	i=$((i + 1))
done
[ "$WARNED" -eq 1 ] || fail "private-PID container did not warn about missing --pid=host"
echo "sessd-containerized: private PID namespace warning present"

# The Varlink socket is a bind mount, so the default container network is
# sufficient. Exercise a read method through it to prove that --network=host is
# not required for the API.
python3 "$CALL" "$RUN_PRIVATE/io.sessd" io.sessd.Status '{}' >"$TMP/status.json" 2>"$TMP/status.err" ||
	fail "Varlink call without --network=host failed"
python3 - "$TMP/status.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
assert "parameters" in data, data
PY
echo "sessd-containerized: Varlink works without --network=host"

podman stop "$CONTAINER_PRIVATE" >/dev/null 2>&1 || true
podman rm -f "$CONTAINER_PRIVATE" >/dev/null 2>&1 || true
STARTED=""
echo "sessd-containerized: all checks passed"
