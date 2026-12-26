#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Open one live session and stay alive until killed.

Usage: container_client.py SOCKET EVENT_ID

The request uses use_peer_identity=true so the daemon store the host PID from
SO_PEERCRED, which is the only identity it can trust across the namespace. The
process then sleeps; the caller kill it to trigger the pidfd monitor close path.
"""
import json
import socket
import sys
import time

if len(sys.argv) != 3:
    raise SystemExit("usage: container_client.py SOCKET EVENT_ID")
path, event_id = sys.argv[1:3]
client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
client.connect(path)
request = {
    "method": "io.sessd.LoginConfirmed",
    "parameters": {
        "event_id": event_id,
        "user": "root",
        "tty": "container-test",
        "service": "container-test",
        "use_peer_identity": True,
    },
}
client.sendall(json.dumps(request).encode() + b"\0")
response = bytearray()
while b"\0" not in response:
    chunk = client.recv(4096)
    if not chunk:
        raise SystemExit("connection closed before a response")
    response.extend(chunk)
client.close()
body = json.loads(response.split(b"\0", 1)[0])
if "error" in body:
    raise SystemExit(f"LoginConfirmed failed: {body['error']}")
print(body["parameters"]["session_id"], flush=True)
time.sleep(3600)
