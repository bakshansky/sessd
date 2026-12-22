#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Serve one fixed Varlink response on a UNIX socket.

The CLI golden harness uses this to characterize client formatting for
responses that the standalone daemon cannot produce, such as logind sessions
with a known idle time.  Every request receives the same response; the point
is the client side, not request routing. We strip a trailing newline from the
file and add one NUL so the payload is byte-identical to what libvarlink write
on the wire; an extra newline would change the golden output, because the client
reads up to the NUL and treats everything after it as the next frame.
"""

import os
import socket
import sys


def main() -> int:
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} SOCKET RESPONSE_FILE", file=sys.stderr)
        return 2
    socket_path, response_path = sys.argv[1], sys.argv[2]
    ready_path = socket_path + ".ready"
    with open(response_path, "rb") as handle:
        payload = handle.read().strip() + b"\0"

    for path in (socket_path, ready_path):
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass

    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(socket_path)
    server.listen(8)
    # The socket inode exists after bind but clients can still get
    # ECONNREFUSED until listen. Publish readiness only after listen, otherwise
    # the harness race into a connect that refused and blame the client, which
    # makes a flaky test look like a formatter bug and wastes an afternoon.
    with open(ready_path, "w", encoding="ascii") as ready:
        ready.write("ready\n")
    while True:
        client, _ = server.accept()
        with client:
            request = bytearray()
            while b"\0" not in request:
                chunk = client.recv(4096)
                if not chunk:
                    break
                request.extend(chunk)
            if b"\0" in request:
                client.sendall(payload)


if __name__ == "__main__":
    raise SystemExit(main())
