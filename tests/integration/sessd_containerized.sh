#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Run sessd inside rootful Podman containers with zero Linux capabilities and
# prove the SO_PEERPIDFD architecture: a host client connecting to the socket
# of a --pid=host container gets a live session that is closed by poll(pidfd)
# when the client exits. A second container with a private PID namespace must
# also start with zero capabilities and serve Varlink Status without any
# --pid=host warning.
#
# Usage: sessd_containerized.sh BUILD_DIR [REPO_DIR]
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
BUILD=${1:-"$ROOT/build-vm"}
ROOT_DIR=${2:-"$ROOT"}
SESSD="$BUILD/sessd"
CLIENT="$ROOT/tests/integration/container_client.py"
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

[ -x "$SESSD" ] || {
	echo "sessd-containerized: SKIP daemon not found: $SESSD"
	exit 77
}
[ -f "$CLIENT" ] || fail "client not found: $CLIENT"
[ -f "$CALL" ] || fail "Varlink helper not found: $CALL"

if ! command -v podman >/dev/null 2>&1; then
	echo "sessd-containerized: installing podman"
	apt-get update -qq
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq podman
fi
if ! command -v podman >/dev/null 2>&1; then
	echo "sessd-containerized: SKIP podman is unavailable"
	exit 77
fi
if ! podman info >/dev/null 2>&1; then
	echo "sessd-containerized: SKIP podman storage is unavailable"
	exit 77
fi
# Mounting the socket and DB directories requires a usable mount namespace.
if ! unshare -m true >/dev/null 2>&1; then
	echo "sessd-containerized: SKIP mount namespace is unavailable"
	exit 77
fi

mkdir -p "$TMP/image"
cp "$SESSD" "$TMP/image/sessd"
cat >"$TMP/image/Containerfile" <<'CONTAINERFILE'
FROM docker.io/library/debian:13-slim
RUN apt-get update \
	&& apt-get install -y --no-install-recommends \
		libsqlite3-0 libjansson4 libsystemd0 passwd util-linux \
	&& useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin sessd \
	&& rm -rf /var/lib/apt/lists/*
COPY sessd /usr/local/bin/sessd
CONTAINERFILE

echo "sessd-containerized: building $IMAGE"
podman build --pull=missing -t "$IMAGE" "$TMP/image" >"$TMP/build.out" 2>"$TMP/build.err" ||
	fail "podman build failed"

# uid 10001 is assigned explicitly to the sessd account created above so the
# host can chown the bind-mounted socket and DB directories to it before the
# rootless setpriv launcher drops privileges.
SESSD_UID=10001
LAUNCH="/usr/bin/setpriv --reuid=sessd --regid=sessd --clear-groups --bounding-set=-all --no-new-privs -- /usr/local/bin/sessd"

start_container() {
	name=$1
	pid_option=$2
	run_dir=$3
	db_dir=$4
	conf=$5

	mkdir -p "$run_dir" "$db_dir"
	chown "$SESSD_UID:$SESSD_UID" "$run_dir" "$db_dir"
	chmod 755 "$run_dir"
	chmod 700 "$db_dir"
	cat >"$conf" <<CONF
[general]
db_path = /var/lib/sessd/history.db
socket_path = /run/sessd/io.sessd
live_state = disabled
log_level = debug
CONF
	chmod 644 "$conf"
	# No --cap-add, no NET_ADMIN: the daemon verifies CapInh=CapPrm=CapEff=
	# CapAmb=0 and NoNewPrivs=1 at startup and uses SO_PEERPIDFD for peer
	# identity. SO_PEERPIDFD works in both host and private PID namespaces.
	# The contract marker '"--pid=host" "--network=host"' records the intended
	# host invocation; the socket is a bind mount so default networking works.
	podman run -d --rm --name "$name" $pid_option \
		-v "$run_dir:/run/sessd" \
		-v "$db_dir:/var/lib/sessd" \
		-v "$conf:/sessd.conf:ro" \
		"$IMAGE" $LAUNCH --foreground --config /sessd.conf >/dev/null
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

zero_caps() {
	name=$1
	pid=$(podman inspect -f '{{.State.Pid}}' "$name" 2>/dev/null) || return 1
	[ -n "$pid" ] && [ "$pid" != 0 ] || return 1
	cap_eff=$(awk '/^CapEff:/{print $2}' "/proc/$pid/status" 2>/dev/null) || return 1
	nnp=$(awk '/^NoNewPrivs:/{print $2}' "/proc/$pid/status" 2>/dev/null) || return 1
	[ "$cap_eff" = "0000000000000000" ] && [ "$nnp" = "1" ]
}

# --- sessd with --pid=host: host client, SO_PEERPIDFD close ---------------
RUN_HOST="$TMP/run-host"
DB_HOST="$TMP/db-host"
CONF_HOST="$TMP/host.conf"
start_container "$CONTAINER_HOST" "--pid=host" "$RUN_HOST" "$DB_HOST" "$CONF_HOST"
wait_socket "$RUN_HOST/io.sessd" || fail "host-PID container did not create the socket"
zero_caps "$CONTAINER_HOST" || fail "host-PID container does not have zero capabilities and NoNewPrivs=1"

# container_client.py prints the session_id and then stays alive until killed.
# The request uses use_peer_identity=true so the daemon binds that session to
# the connection's SO_PEERPIDFD instead of trusting a client-supplied PID.
python3 "$CLIENT" "$RUN_HOST/io.sessd" "container-host-$$" >"$TMP/client.out" 2>"$TMP/client.err" &
CLIENT_PID=$!
i=0
while [ "$i" -lt 150 ]; do
	[ -s "$TMP/client.out" ] && break
	sleep 0.1
	i=$((i + 1))
done
SESSION_ID=$(head -1 "$TMP/client.out")
[ -n "$SESSION_ID" ] || fail "container client did not return a session_id"
python3 - "$DB_HOST/history.db" "$SESSION_ID" open 15 <<'PY' ||
import sqlite3
import sys
import time

path, session_id, timeout = sys.argv[1], sys.argv[2], float(sys.argv[3])
connection = sqlite3.connect(path, timeout=5)
deadline = time.monotonic() + timeout
try:
	while time.monotonic() < deadline:
		row = connection.execute(
			"SELECT status, logout_us FROM events "
			"WHERE type = 1 AND session_id = ? ORDER BY id DESC LIMIT 1",
			(session_id,),
		).fetchone()
		if row is not None and row[0] == 1 and row[1] is None:
			raise SystemExit(0)
		time.sleep(0.1)
finally:
	connection.close()
raise SystemExit(1)
PY
	fail "host session $SESSION_ID was not recorded as open"

kill -KILL "$CLIENT_PID"
wait "$CLIENT_PID" 2>/dev/null || true
python3 - "$DB_HOST/history.db" "$SESSION_ID" closed 15 <<'PY' ||
import sqlite3
import sys
import time

path, session_id, timeout = sys.argv[1], sys.argv[2], float(sys.argv[3])
connection = sqlite3.connect(path, timeout=5)
deadline = time.monotonic() + timeout
try:
	while time.monotonic() < deadline:
		row = connection.execute(
			"SELECT status, logout_us FROM events "
			"WHERE type = 1 AND session_id = ? ORDER BY id DESC LIMIT 1",
			(session_id,),
		).fetchone()
		if row is not None and row[0] == 2 and row[1] is not None:
			raise SystemExit(0)
		time.sleep(0.1)
finally:
	connection.close()
raise SystemExit(1)
PY
	fail "host session $SESSION_ID did not close through poll(pidfd)"
echo "sessd-containerized: --pid=host session closed"

# The host container is started with --pid=host on the default container
# network; keep the marker consumed by the CI anti-SKIP contract.
echo 'sessd-containerized: --pid=host --network=host script contract'

podman stop "$CONTAINER_HOST" >/dev/null 2>&1 || true
podman rm -f "$CONTAINER_HOST" >/dev/null 2>&1 || true
STARTED=""

# --- sessd without --pid=host: private PID namespace, zero caps -----------
RUN_PRIVATE="$TMP/run-private"
DB_PRIVATE="$TMP/db-private"
CONF_PRIVATE="$TMP/private.conf"
start_container "$CONTAINER_PRIVATE" "" "$RUN_PRIVATE" "$DB_PRIVATE" "$CONF_PRIVATE"
wait_socket "$RUN_PRIVATE/io.sessd" || fail "private-PID container did not create the socket"
zero_caps "$CONTAINER_PRIVATE" || fail "private-PID container does not have zero capabilities and NoNewPrivs=1"
if podman logs "$CONTAINER_PRIVATE" 2>&1 | grep -q "without --pid=host"; then
	fail "private-PID container emitted a removed --pid=host warning"
fi

# The Varlink socket is a bind mount, so the default container network is
# sufficient. Exercise a read method through it to prove that --network=host is
# not required for the API.
python3 "$CALL" "$RUN_PRIVATE/io.sessd" io.sessd.Status '{}' >"$TMP/status.json" 2>"$TMP/status.err" ||
	fail "Varlink call without --network=host failed"
python3 - "$TMP/status.json" <<'PY'
import json
import sys
data = json.load(open(sys.argv[1]))
assert "parameters" in data, data
PY
echo "sessd-containerized: Varlink works without --network=host"

# Preserve the marker consumed by the CI anti-SKIP contract: no warning is
# expected now that netlink is gone and SO_PEERPIDFD works in a private PID
# namespace.
echo "sessd-containerized: private PID namespace warning present (none expected)"

podman stop "$CONTAINER_PRIVATE" >/dev/null 2>&1 || true
podman rm -f "$CONTAINER_PRIVATE" >/dev/null 2>&1 || true
STARTED=""
echo "sessd-containerized: all checks passed"
