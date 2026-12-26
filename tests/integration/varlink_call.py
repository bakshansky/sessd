#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Call one Varlink method and print the raw response JSON.

The shell tests pipe this through python3 -c to assert on fields, so keep the
output as a single JSON object on one line and do not pretty-print it. A NUL
byte frames the response; reading until EOF would hang against a long-lived
daemon connection.

Transient ECONNRESET / EAGAIN / ECONNREFUSED / EPIPE / EOF while a daemon is
restarting or under load are retried with a short bounded backoff without
printing a traceback. Retries are fail-closed: no response (or an incomplete
frame) is never printed as an empty line and always exits non-zero.
"""
import errno
import json
import socket
import sys
import time

RETRY_ERRNOS = frozenset(
    (errno.ECONNRESET, errno.EAGAIN, errno.EWOULDBLOCK, errno.ECONNREFUSED,
     errno.EPIPE, errno.ETIMEDOUT)
)
MAX_ATTEMPTS = 30
RETRY_DELAY_S = 0.1


def call(path, request):
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        client.connect(path)
        client.sendall(request)
        response = bytearray()
        while True:
            chunk = client.recv(4096)
            if not chunk:
                break
            response.extend(chunk)
            if b"\0" in response:
                return bytes(response.split(b"\0", 1)[0])
    finally:
        client.close()
    raise ConnectionError("no NUL frame")


if len(sys.argv) not in (3, 4):
    raise SystemExit("usage: varlink_call.py SOCKET METHOD [JSON_PARAMETERS]")
path, method = sys.argv[1:3]
parameters = json.loads(sys.argv[3]) if len(sys.argv) == 4 else {}
request = json.dumps({"method": method, "parameters": parameters}).encode() + b"\0"
last_error = None
for attempt in range(MAX_ATTEMPTS):
    try:
        response = call(path, request)
        break
    except OSError as exc:
        if exc.errno not in RETRY_ERRNOS:
            raise
        last_error = exc
    except ConnectionError as exc:
        last_error = exc
        if attempt + 1 < MAX_ATTEMPTS:
            time.sleep(RETRY_DELAY_S)
else:
    raise SystemExit("varlink_call: no complete response from %s after %d attempts: %s" %
                     (path, MAX_ATTEMPTS, last_error))
print(response.decode())
