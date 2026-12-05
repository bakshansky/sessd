#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Call one Varlink method and print the raw response JSON.

The shell tests pipe this through python3 -c to assert on fields, so keep the
output as a single JSON object on one line and do not pretty-print it. A NUL
byte frame the response; reading until EOF would hang against a long-lived
daemon connection.
"""
import json
import socket
import sys

if len(sys.argv) not in (3, 4):
    raise SystemExit("usage: varlink_call.py SOCKET METHOD [JSON_PARAMETERS]")
path, method = sys.argv[1:3]
parameters = json.loads(sys.argv[3]) if len(sys.argv) == 4 else {}
client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
client.connect(path)
request = json.dumps({"method": method, "parameters": parameters}).encode() + b"\0"
client.sendall(request)
response = bytearray()
while True:
    chunk = client.recv(4096)
    if not chunk:
        break
    response.extend(chunk)
    if b"\0" in response:
        break
client.close()
if b"\0" not in response:
    raise SystemExit("no NUL frame")
print(response.split(b"\0", 1)[0].decode())
