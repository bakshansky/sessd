#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Exercise the four client binaries against a fake Varlink server, so a client
regression get caught without needing a running, privileged sessd daemon."""

import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading

LAST2, WHO2, LASTLOG2, LASTB2 = sys.argv[1:5]
WTMP_LAYOUT = struct.Struct("<h2xi32s4s32s256s2hiii4i20s")

SESSIONS = [
    {
        "session_id": "s1",
        "event_id": "e1",
        "user": "alice",
        "tty": "pts/0",
        "host": "198.51.100.1",
        "service": "sshd",
        "source": "pam",
        "login_us": 1700000000000000,
        "idle_us": 0,
        "idle_known": False,
        "logout_us": 0,
        "logout_known": False,
        "still_logged_in": True,
        "status": "confirmed",
        "type": "login",
    },
    {
        "session_id": "s2",
        "event_id": "e2",
        "user": "bob",
        "tty": "tty1",
        "host": "",
        "service": "login",
        "source": "pam",
        "login_us": 1699990000000000,
        "idle_us": 125000000,
        "idle_known": True,
        "logout_us": 1700000300000000,
        "logout_known": True,
        "still_logged_in": False,
        "status": "closed",
        "type": "login",
    },
]

FAILED = [
    {
        "event_id": "f1",
        "user": "mallory",
        "tty": "ssh",
        "host": "198.51.100.7",
        "service": "sshd",
        "timestamp_us": 1705314600000000,
    }
]

LASTLOG = [
    {
        "user": "alice",
        "last_login_us": 1700000000000000,
        "tty": "pts/0",
        "host": "198.51.100.1",
        "service": "sshd",
    }
]


def response_for(request):
    method = request.get("method")
    parameters = request.get("parameters") or {}
    if method == "io.sessd.Last":
        user = parameters.get("user")
        if user == "error":
            return {"error": "io.sessd.Error.Internal", "parameters": {"detail": "boom"}}
        sessions = [s for s in SESSIONS if user is None or s["user"] == user]
        return {"parameters": {"sessions": sessions}}
    if method == "io.sessd.Who":
        return {"parameters": {"sessions": [s for s in SESSIONS if s["still_logged_in"]]}}
    if method == "io.sessd.Lastlog":
        user = parameters.get("user")
        if user == "error":
            return {"error": "io.sessd.Error.Internal", "parameters": {"detail": "boom"}}
        entries = [e for e in LASTLOG if user is None or e["user"] == user]
        return {"parameters": {"entries": entries}}
    if method == "io.sessd.Lastb":
        user = parameters.get("user")
        if user == "skew":
            return {"error": "io.sessd.Error.NotImplemented",
                    "parameters": {"detail": "Lastb is reserved"}}
        entries = [e for e in FAILED if user is None or e["user"] == user]
        return {"parameters": {"entries": entries}}
    return {"error": "io.sessd.Error.Unknown", "parameters": {"detail": method}}


class FakeServer:
    def __init__(self, path, mode="normal"):
        self.path = path
        self.mode = mode
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.bind(path)
        self.socket.listen(8)
        self.socket.settimeout(0.2)
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        while not self.stop.is_set():
            try:
                client, _ = self.socket.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with client:
                data = bytearray()
                while b"\0" not in data:
                    chunk = client.recv(4096)
                    if not chunk:
                        break
                    data.extend(chunk)
                if b"\0" not in data:
                    continue
                # Close without a reply: the client must treat EOF as a reset
                # instead of hanging on a socket that never answers.
                if self.mode == "close":
                    continue
                # One byte over the 2 MiB reply cap, to hit the size guard.
                if self.mode == "huge":
                    client.sendall(b"x" * (2 * 1024 * 1024) + b"\0")
                    continue
                request = json.loads(data.split(b"\0", 1)[0])
                if self.mode == "message-error":
                    reply = json.dumps(
                        {"error": "io.sessd.Error.Internal", "parameters": {"message": "only"}}
                    ).encode() + b"\0"
                else:
                    reply = json.dumps(response_for(request)).encode() + b"\0"
                client.sendall(reply)

    def close(self):
        self.stop.set()
        self.socket.close()
        self.thread.join(timeout=2)
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass


def run(binary, *args):
    return subprocess.run(
        [binary, *args], capture_output=True, text=True, timeout=10, check=False
    )


def wtmp_record(kind, user, line, host, pid, sec):
    return WTMP_LAYOUT.pack(
        kind, pid, line.encode(), b"", user.encode(), host.encode(), 0, 0, 0, sec, 0, 0,
        0, 0, 0, b"",
    )


def main():
    directory = tempfile.mkdtemp(prefix="sessd-clients-")
    path = os.path.join(directory, "io.sessd")
    server = FakeServer(path)
    close_path = os.path.join(directory, "close.sock")
    huge_path = os.path.join(directory, "huge.sock")
    message_path = os.path.join(directory, "message.sock")
    close_server = FakeServer(close_path, "close")
    huge_server = FakeServer(huge_path, "huge")
    message_server = FakeServer(message_path, "message-error")
    failures = []

    def check(condition, message):
        if not condition:
            failures.append(message)

    try:
        result = run(LAST2, "--socket", path)
        check(result.returncode == 0, f"last2 text rc={result.returncode}: {result.stderr}")
        check("alice" in result.stdout and "bob" in result.stdout, "last2 users missing")
        check("still logged in" in result.stdout, "last2 open marker missing")
        check("02:51" in result.stdout, "last2 duration missing")

        result = run(LAST2, "--socket", path, "--json")
        data = json.loads(result.stdout)
        check(result.returncode == 0, "last2 json rc")
        check(len(data["sessions"]) == 2, "last2 json count")
        check(data["sessions"][0]["idle_known"] is False, "last2 idle flag")

        wtmp = os.path.join(directory, "offline.wtmp")
        with open(wtmp, "wb") as handle:
            handle.write(wtmp_record(7, "alice", "pts/0", "192.0.2.1", 100, 1705314600))
            handle.write(wtmp_record(8, "alice", "pts/0", "192.0.2.1", 100, 1705318200))
        result = run(LAST2, "-f", wtmp)
        check(result.returncode == 0, f"last2 -f rc={result.returncode}: {result.stderr}")
        check("alice" in result.stdout, "last2 -f user missing")
        check("01:00" in result.stdout, "last2 -f duration missing")
        result = run(LAST2, "--file", wtmp, "--json")
        data = json.loads(result.stdout)
        check(result.returncode == 0, "last2 --file json rc")
        check(len(data["sessions"]) == 1, "last2 -f json count")
        check(data["sessions"][0]["user"] == "alice", "last2 -f json user")
        check(data["sessions"][0]["still_logged_in"] is False, "last2 -f json logout")
        check(
            data["sessions"][0]["event_id"] == "3361429f-00c6-5d3c-b981-8f644fb15005",
            "last2 -f deterministic event id",
        )
        result = run(LAST2, "-f", os.path.join(directory, "does-not-exist.wtmp"))
        check(result.returncode == 1, "last2 -f missing rc")
        check("cannot open" in result.stderr, "last2 -f missing message")
        result = run(LAST2, "-f")
        check(result.returncode == 2, "last2 -f missing value rc")
        check("-f requires a file" in result.stderr, "last2 -f missing value message")

        result = run(LAST2, "--since", "not-a-time")
        check(result.returncode == 2, "last2 invalid since")

        result = run(WHO2, "--socket", path)
        check(result.returncode == 0, f"who2 rc={result.returncode}: {result.stderr}")
        check("USER" in result.stdout and "LOGIN@" in result.stdout, "who2 header")
        check("alice" in result.stdout and "?" in result.stdout, "who2 unknown idle")

        result = run(WHO2, "--socket", path, "--json", "--user", "alice")
        data = json.loads(result.stdout)
        check(len(data["sessions"]) == 1, "who2 user filter")
        check(data["sessions"][0]["user"] == "alice", "who2 json user")

        result = run(LASTLOG2, "--socket", path)
        check(result.returncode == 0, "lastlog2 rc")
        check("alice" in result.stdout, "lastlog2 entry")

        result = run(LASTLOG2, "--socket", path, "--user", "missing")
        check(result.returncode == 0, "lastlog2 missing rc")
        check("Never logged in" in result.stdout, "lastlog2 never marker")

        result = run(LASTLOG2, "--socket", path, "--json")
        data = json.loads(result.stdout)
        check(len(data["entries"]) == 1, "lastlog2 json")

        result = run(LASTB2, "--socket", path)
        check(result.returncode == 0, "lastb2 rc")
        check("mallory" in result.stdout, "lastb2 user")
        result = run(LASTB2, "--socket", path, "--json")
        data = json.loads(result.stdout)
        check(len(data["entries"]) == 1 and data["entries"][0]["user"] == "mallory",
              "lastb2 json")
        result = run(LASTB2, "--socket", path, "--user", "nobody")
        check(result.returncode == 0 and "mallory" not in result.stdout,
              "lastb2 user filter")
        result = run(LASTB2, "--socket", path, "--user", "skew")
        check(result.returncode == 1, "lastb2 version skew rc")
        check("does not implement Lastb" in result.stderr, "lastb2 version skew message")
        result = run(LASTB2, "--socket", path, "--json", "--user", "skew")
        data = json.loads(result.stdout)
        check(data["error"]["code"] == "NotImplemented", "lastb2 version skew json")

        btmp = os.path.join(directory, "btmp-file")
        with open(btmp, "wb") as handle:
            handle.write(wtmp_record(7, "mallory", "ssh", "198.51.100.7", 701,
                                     1705314600))
        result = run(LASTB2, "-f", btmp)
        check(result.returncode == 0 and "mallory" in result.stdout, "lastb2 -f")
        result = run(LASTB2, "-f", btmp, "--json")
        data = json.loads(result.stdout)
        check(len(data["entries"]) == 1 and data["entries"][0]["user"] == "mallory",
              "lastb2 -f json")

        for binary, name in (
            (LAST2, "last2"),
            (WHO2, "who2"),
            (LASTLOG2, "lastlog2"),
            (LASTB2, "lastb2"),
        ):
            result = run(binary, "--version")
            check(result.returncode == 0 and "0.1.0" in result.stdout, f"{name} version")

        result = run(LAST2, "--socket", path, "--user", "alice", "--limit", "1",
                     "--since", "@0", "--until", "2100-01-01")
        check(result.returncode == 0, "last2 filters rc")
        result = run(LAST2, "--socket", os.path.join(directory, "missing.sock"), "--limit", "0")
        check(result.returncode == 0, "last2 -n 0 rc")
        check(result.stdout == "", "last2 -n 0 must print nothing")
        check(result.stderr == "", "last2 -n 0 must not contact the daemon")
        result = run(LAST2, "--socket", path, "--until", "not-a-time")
        check(result.returncode == 2, "last2 invalid until")
        result = run(LAST2, "--socket", path, "--user", "error")
        check(result.returncode == 1, "last2 daemon error rc")
        check("boom" in result.stderr, "last2 daemon error detail")
        result = run(LAST2, "--socket", os.path.join(directory, "missing.sock"))
        check(result.returncode == 1, "last2 unavailable rc")
        check("cannot query" in result.stderr, "last2 unavailable message")
        result = run(LAST2, "--bogus")
        check(result.returncode == 2, "last2 unknown option")
        for option in ("--socket", "--user", "--limit", "--since", "--until", "--file"):
            result = run(LAST2, option)
            check(result.returncode == 2, f"last2 {option} missing value")

        result = run(WHO2, "--socket=" + path, "--user", "alice")
        check(result.returncode == 0 and "alice" in result.stdout, "who2 socket= and user")
        result = run(WHO2, "--bogus")
        check(result.returncode == 2, "who2 unknown option")
        for option in ("--socket", "--user"):
            result = run(WHO2, option)
            check(result.returncode == 2, f"who2 {option} missing value")
        result = run(WHO2, "--socket", path, "--user", "bob")
        check(result.returncode == 0, "who2 empty user filter")
        check(result.stdout == "", "who2 empty user filter prints nothing")
        result = run(WHO2, "--socket", os.path.join(directory, "missing.sock"))
        check(result.returncode == 1, "who2 unavailable rc")
        check("cannot query" in result.stderr, "who2 unavailable message")

        result = run(LASTLOG2, "--socket", path)
        check(result.returncode == 0, "lastlog2 all rc")
        result = run(LASTLOG2, "--socket", path, "--user", "error")
        check(result.returncode == 1, "lastlog2 daemon error rc")
        check("boom" in result.stderr, "lastlog2 daemon error detail")
        result = run(LASTLOG2, "--socket", os.path.join(directory, "missing.sock"))
        check(result.returncode == 1, "lastlog2 unavailable rc")
        result = run(LASTLOG2, "--bogus")
        check(result.returncode == 2, "lastlog2 unknown option")
        for option in ("--socket", "--user"):
            result = run(LASTLOG2, option)
            check(result.returncode == 2, f"lastlog2 {option} missing value")

        result = run(LASTB2, "--help")
        check(result.returncode == 0 and "Usage:" in result.stdout, "lastb2 help")
        result = run(LASTB2, "--bogus")
        check(result.returncode == 2, "lastb2 unknown option")
        result = run(LASTB2, "--socket")
        check(result.returncode == 2, "lastb2 socket missing value")
        result = run(LASTB2, "-f")
        check(result.returncode == 2, "lastb2 file missing value")
        result = run(LASTB2, "--socket", os.path.join(directory, "missing.sock"))
        check(result.returncode == 1, "lastb2 unavailable rc")

        for binary, name in ((LAST2, "last2"), (WHO2, "who2"),
                             (LASTLOG2, "lastlog2"), (LASTB2, "lastb2")):
            result = run(binary, "--help")
            check(result.returncode == 0 and "Usage:" in result.stdout, f"{name} help")

        result = run(WHO2, "--socket", close_path)
        check(result.returncode == 1, "who2 closed server rc")
        result = run(WHO2, "--socket", huge_path)
        check(result.returncode == 1, "who2 huge response rc")
        result = run(WHO2, "--socket", message_path)
        check(result.returncode == 1, "who2 message error rc")
        check("only" in result.stderr, "who2 message error detail")
    finally:
        server.close()
        close_server.close()
        huge_server.close()
        message_server.close()
        try:
            os.rmdir(directory)
        except OSError:
            pass

    if failures:
        for failure in failures:
            print(f"FAIL: {failure}", file=sys.stderr)
        return 1
    print("clients: all checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
