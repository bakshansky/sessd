#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""2PC crash characterization D1-D4 against a real daemon.

Run only in the rootful integration job:

    SESSD_2PC_TEST=1 two_phase_kill.py SESSD

Each scenario uses a fresh database, kills the daemon at one point, restarts
it, and inspects the persisted PENDING/CONFIRMED/ABORTED rows. The row status is
the oracle here: a client timeout alone cannot tell us whether the daemon
committed, aborted, or left a ghost session behind.
"""

import json
import os
import select
import signal
import socket
import sqlite3
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "helpers"))
from daemon_launcher import daemon_argv
import tempfile
import time

SESSD = sys.argv[1]
TIMEOUT = 5.0
PENDING = 0
CONFIRMED = 1
ABORTED = 3


def wait_ready(daemon, read_fd):
    ready, _, _ = select.select([read_fd], [], [], 10.0)
    if not ready or os.read(read_fd, 1) != b"R":
        daemon.kill()
        raise RuntimeError("daemon did not become ready")


class Scenario:
    def __init__(self):
        self.directory = tempfile.mkdtemp(prefix="sessd-2pc-")
        self.db_path = os.path.join(self.directory, "history.db")
        self.socket_path = os.path.join(self.directory, "io.sessd")
        self.config_path = os.path.join(self.directory, "sessd.conf")
        with open(self.config_path, "w", encoding="utf-8") as handle:
            handle.write(
                "[general]\n"
                f"db_path = {self.db_path}\n"
                f"socket_path = {self.socket_path}\n"
                "live_state = disabled\n"
                "log_level = error\n"
            )
        self.daemon = None

    def start(self):
        read_fd, write_fd = os.pipe()
        env = dict(os.environ)
        env["SESSD_READY_FD"] = str(write_fd)
        self.daemon = subprocess.Popen(
            daemon_argv([SESSD, "--foreground", "--config", self.config_path], self.config_path),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            pass_fds=(write_fd,),
            env=env,
        )
        os.close(write_fd)
        try:
            wait_ready(self.daemon, read_fd)
        finally:
            os.close(read_fd)

    def stop(self):
        if self.daemon is None or self.daemon.poll() is not None:
            return
        self.daemon.send_signal(signal.SIGTERM)
        try:
            self.daemon.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.daemon.kill()
            self.daemon.wait(timeout=10)

    def kill9(self):
        if self.daemon is not None and self.daemon.poll() is None:
            self.daemon.kill()
            self.daemon.wait(timeout=10)

    def call(self, method, parameters):
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(TIMEOUT)
        try:
            client.connect(self.socket_path)
            client.sendall(json.dumps({"method": method, "parameters": parameters}).encode() + b"\0")
            response = bytearray()
            while b"\0" not in response:
                chunk = client.recv(65536)
                if not chunk:
                    raise RuntimeError("daemon closed the response")
                response.extend(chunk)
        finally:
            client.close()
        parsed = json.loads(response.split(b"\0", 1)[0])
        if "error" in parsed:
            raise RuntimeError(parsed["error"])
        return parsed.get("parameters", {})

    def send_without_read(self, method, parameters):
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(TIMEOUT)
        client.connect(self.socket_path)
        client.sendall(json.dumps({"method": method, "parameters": parameters}).encode() + b"\0")
        return client

    def login(self, event_id):
        return self.call(
            "io.sessd.Login",
            {"event_id": event_id, "user": "alice", "tty": "pts/0", "service": "test"},
        )

    def statuses(self):
        connection = sqlite3.connect(self.db_path)
        try:
            rows = dict(connection.execute("SELECT status, COUNT(*) FROM events GROUP BY status"))
            event = connection.execute(
                "SELECT event_id, session_id, status FROM events LIMIT 1"
            ).fetchone()
        finally:
            connection.close()
        return rows.get(PENDING, 0), rows.get(CONFIRMED, 0), rows.get(ABORTED, 0), event

    def oldify_pending(self):
        connection = sqlite3.connect(self.db_path)
        try:
            connection.execute(
                "UPDATE events SET timestamp_us = timestamp_us - ? WHERE status = ?",
                (120_000_000, PENDING),
            )
            connection.commit()
        finally:
            connection.close()

    def cleanup(self):
        self.stop()
        for entry in os.listdir(self.directory):
            path = os.path.join(self.directory, entry)
            if os.path.isdir(path):
                continue
            os.unlink(path)
        os.rmdir(self.directory)


def run_d1():
    scenario = Scenario()
    try:
        scenario.start()
        client = scenario.send_without_read(
            "io.sessd.Login",
            {"event_id": "d1-event", "user": "alice", "tty": "pts/0", "service": "test"},
        )
        for _ in range(100):
            pending, _, _, _ = scenario.statuses()
            if pending == 1:
                break
            time.sleep(0.01)
        scenario.kill9()
        client.close()
        scenario.oldify_pending()
        scenario.start()
        pending, confirmed, aborted, event = scenario.statuses()
        ok = pending == 0 and confirmed == 0 and aborted == 1 and event is not None
        return ok, f"pending={pending} confirmed={confirmed} aborted={aborted} client_timeout=1"
    finally:
        scenario.cleanup()


def run_d2():
    scenario = Scenario()
    try:
        scenario.start()
        response = scenario.login("d2-event")
        session_id = response.get("session_id")
        scenario.kill9()
        confirm_failed = 0
        try:
            scenario.call("io.sessd.Confirm", {"session_id": session_id})
        except (OSError, RuntimeError):
            confirm_failed = 1
        scenario.oldify_pending()
        scenario.start()
        pending, confirmed, aborted, event = scenario.statuses()
        ok = (
            confirm_failed == 1
            and pending == 0
            and confirmed == 0
            and aborted == 1
            and event is not None
            and event[0] == "d2-event"
        )
        return ok, (
            f"pending={pending} confirmed={confirmed} aborted={aborted} "
            f"confirm_failed={confirm_failed} session_match={event is not None}"
        )
    finally:
        scenario.cleanup()


def run_d3():
    scenario = Scenario()
    try:
        scenario.start()
        response = scenario.login("d3-event")
        session_id = response.get("session_id")
        client = scenario.send_without_read("io.sessd.Confirm", {"session_id": session_id})
        confirmed = 0
        for _ in range(200):
            _, confirmed, _, _ = scenario.statuses()
            if confirmed == 1:
                break
            time.sleep(0.01)
        scenario.kill9()
        client.close()
        scenario.start()
        # Restart is fail-closed: pidfds are process-local, so reconnect_restart()
        # closes open rows before serving. A persisted CONFIRMED session must
        # never be resurrected by a repeated Confirm after restart.
        pending, confirmed, aborted, event = scenario.statuses()
        retry_ok = 0
        try:
            scenario.call("io.sessd.Confirm", {"session_id": session_id})
            retry_ok = 1
        except (OSError, RuntimeError):
            retry_ok = 0
        _, confirmed_after, _, event_after = scenario.statuses()
        ok = (
            pending == 0
            and confirmed == 0
            and aborted == 0
            and retry_ok == 0
            and event is not None
            and event[0] == "d3-event"
            and confirmed_after == 0
            and event_after is not None
        )
        return ok, (
            f"pending={pending} confirmed={confirmed} aborted={aborted} "
            f"retry_rejected={retry_ok == 0} session_match={event is not None}"
        )
    finally:
        scenario.cleanup()


def run_d4():
    scenario = Scenario()
    try:
        scenario.start()
        response = scenario.login("d4-event")
        session_id = response.get("session_id")
        # The client "crash" after Login: drop the socket without Confirm.
        # D4 is about the ghost-session path, not about a lost response, so
        # there is no need to keep the client alive here.
        del session_id
        scenario.kill9()
        scenario.oldify_pending()
        scenario.start()
        pending, confirmed, aborted, event = scenario.statuses()
        ok = (
            pending == 0
            and confirmed == 0
            and aborted == 1
            and event is not None
            and event[0] == "d4-event"
        )
        return ok, (
            f"pending={pending} confirmed={confirmed} aborted={aborted} ghost=0 "
            f"session_match={event is not None}"
        )
    finally:
        scenario.cleanup()


def main() -> int:
    if os.environ.get("SESSD_2PC_TEST") != "1":
        print("two-phase-kill: SKIP requires SESSD_2PC_TEST=1 (rootful job)")
        return 77
    if os.geteuid() != 0:
        print("two-phase-kill: SKIP requires root for Login/Confirm")
        return 77
    failures = 0
    for name, function in (("D1", run_d1), ("D2", run_d2), ("D3", run_d3), ("D4", run_d4)):
        try:
            ok, detail = function()
        except Exception as error:  # noqa: BLE001 - report the scenario failure
            ok = False
            detail = f"exception={error}"
        print(f"{name} {'ok' if ok else 'FAIL'} {detail}")
        if not ok:
            failures += 1
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
