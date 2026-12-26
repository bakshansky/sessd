#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# C1/C2 regression: standard Varlink introspection must work and the served
# io.sessd description must be byte-identical to docs/protocol.varlink.
set -eu


SESSD=${1:?usage: varlink_introspect.sh SESSD}
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SOURCE_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
TMP=$(mktemp -d /tmp/sessd-varlink.XXXXXX)
DAEMON_PID=""

fail() {
	echo "varlink-introspect: $*" >&2
	[ -f "$TMP/daemon.err" ] && tail -30 "$TMP/daemon.err" >&2
	exit 1
}

cleanup() {
	[ -n "$DAEMON_PID" ] && kill -TERM "$DAEMON_PID" 2>/dev/null || true
	[ -n "$DAEMON_PID" ] && wait "$DAEMON_PID" 2>/dev/null || true
	rm -rf "$TMP" 2>/dev/null || true
}
trap cleanup 0 1 2 15

if ! command -v varlinkctl >/dev/null 2>&1; then
	echo "varlink-introspect: SKIP varlinkctl is unavailable"
	exit 77
fi

cat >"$TMP/sessd.conf" <<CONF
[general]
db_path = $TMP/history.db
socket_path = $TMP/io.sessd
live_state = disabled
log_level = error
CONF

"$SOURCE_ROOT/tests/helpers/daemon_launcher.sh" "$SESSD" --foreground --config "$TMP/sessd.conf" >"$TMP/daemon.out" 2>"$TMP/daemon.err" &
DAEMON_PID=$!
i=0
while [ "$i" -lt 100 ]; do
	[ -S "$TMP/io.sessd" ] && break
	sleep 0.1
	i=$((i + 1))
done
[ -S "$TMP/io.sessd" ] || fail "daemon socket did not appear"

varlinkctl validate-idl "$SOURCE_ROOT/docs/protocol.varlink" ||
	fail "validate-idl docs/protocol.varlink failed"
varlinkctl validate-idl "$SOURCE_ROOT/docs/service.varlink" ||
	fail "validate-idl docs/service.varlink failed"

io_idl=$(varlinkctl introspect "$TMP/io.sessd" io.sessd) || fail "introspect io.sessd failed"
printf '%s\n' "$io_idl" | grep -q 'method Login(' || fail "io.sessd IDL lacks Login"
for method in LoginConfirmed Confirm Logout Who Last Lastlog Status Prune; do
	printf '%s\n' "$io_idl" | grep -q "method $method" || fail "io.sessd IDL lacks $method"
done
if printf '%s\n' "$io_idl" | grep -qF ', ...)'; then
	fail "io.sessd IDL still contains '...'"
fi

varlinkctl introspect "$TMP/io.sessd" org.varlink.service >/dev/null ||
	fail "introspect org.varlink.service failed"
# `varlinkctl introspect <socket>` without an interface name is v257+;
# systemd 255 requires an explicit interface (introspected above).
# `varlinkctl info` is not called: systemd 255's info command rejects the
# sessd-specific `api_version` extension in GetInfo. The two per-interface
# introspect checks plus the byte-for-byte comparison below validate the
# full served IDL.

# Byte-for-byte comparison with docs/protocol.varlink.
python3 - "$TMP/io.sessd" "$SOURCE_ROOT/docs/protocol.varlink" <<'PY' || fail "served IDL differs from docs/protocol.varlink"
import json
import socket
import sys

address, expected_path = sys.argv[1], sys.argv[2]
client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
client.connect(address)
request = {
	"method": "org.varlink.service.GetInterfaceDescription",
	"parameters": {"interface": "io.sessd"},
}
client.sendall(json.dumps(request).encode() + b"\0")
response = bytearray()
while b"\0" not in response:
	chunk = client.recv(65536)
	if not chunk:
		raise SystemExit("daemon closed the connection")
	response.extend(chunk)
body = json.loads(response.split(b"\0", 1)[0])
served = body["parameters"]["description"]
expected = open(expected_path, encoding="utf-8").read()
if served != expected:
	raise SystemExit("served IDL differs from docs/protocol.varlink")
PY

echo "varlink-introspect: all checks passed"
