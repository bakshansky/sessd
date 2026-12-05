#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Drive LoginConfirmed through an already-running systemd sessd instance."""

import json
import socket
import sys
import threading

PATH = sys.argv[1] if len(sys.argv) > 1 else "/run/sessd/io.sessd"
CONNECTIONS = 64
REQUESTS = 1000


def worker(start, errors, lock):
    try:
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(30.0)
        client.connect(PATH)
        for index in range(start, REQUESTS, CONNECTIONS):
            request = {
                "method": "io.sessd.LoginConfirmed",
                "parameters": {
                    "event_id": f"sandbox-{index:06d}",
                    "user": "sandbox",
                    "tty": f"pts/{index % 64}",
                    "service": "sandbox",
                },
            }
            client.sendall(json.dumps(request).encode() + b"\0")
            response = bytearray()
            while b"\0" not in response:
                chunk = client.recv(65536)
                if not chunk:
                    raise RuntimeError("daemon closed the response")
                response.extend(chunk)
            parsed = json.loads(response.split(b"\0", 1)[0])
            if "error" in parsed:
                raise RuntimeError(parsed["error"])
        client.close()
    except Exception as exc:  # noqa: BLE001 - surface the first worker failure
        with lock:
            errors.append(str(exc))


def main():
    errors = []
    lock = threading.Lock()
    threads = [
        threading.Thread(target=worker, args=(start, errors, lock))
        for start in range(CONNECTIONS)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    if errors:
        print("sandbox-load: " + errors[0], file=sys.stderr)
        return 1
    print(f"sandbox-load: {REQUESTS} LoginConfirmed responses over {CONNECTIONS} connections")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
