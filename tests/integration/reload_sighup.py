#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Characterize SIGHUP configuration reload on a real daemon.

Run only in the rootful integration job:

    SESSD_RELOAD_TEST=1 reload_sighup.py SESSD WCHECK

LoginConfirmed needs root, and the test writes real wtmp files, so it must not
run under the ordinary unprivileged suite. Each case rewrites the config and
sends SIGHUP, then checks the daemon's log: reload behaviour is mostly visible
in what it decide to log, not in the Varlink response.
"""

import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time

SESSD, WCHECK = sys.argv[1:3]
TIMEOUT = 5.0


def write_config(path, directory, *, log_level="info", prune=365, wtmp=False,
                 wtmp_path=None, db_path=None, socket_path=None):
    wtmp_path = wtmp_path or os.path.join(directory, "wtmp")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(
            "[general]\n"
            f"db_path = {db_path or os.path.join(directory, 'history.db')}\n"
            f"socket_path = {socket_path or os.path.join(directory, 'io.sessd')}\n"
            f"log_level = {log_level}\n"
            f"prune_after_days = {prune}\n"
            "live_state = disabled\n"
            "\n[shadow]\n"
            f"wtmp = {'true' if wtmp else 'false'}\n"
            f"wtmp_path = {wtmp_path}\n"
            "btmp = false\n"
            f"btmp_path = {os.path.join(directory, 'btmp')}\n"
        )


class Daemon:
    def __init__(self):
        self.directory = tempfile.mkdtemp(prefix="sessd-reload-")
        self.config = os.path.join(self.directory, "sessd.conf")
        self.socket = os.path.join(self.directory, "io.sessd")
        self.log_path = os.path.join(self.directory, "daemon.err")
        self.log_offset = 0
        self.process = None

    def start(self):
        write_config(self.config, self.directory)
        self.log = open(self.log_path, "wb")
        self.process = subprocess.Popen(
            [SESSD, "--foreground", "--config", self.config],
            stdout=subprocess.DEVNULL,
            stderr=self.log,
        )
        for _ in range(200):
            if os.path.exists(self.socket):
                return
            if self.process.poll() is not None:
                raise RuntimeError("daemon exited before ready")
            time.sleep(0.05)
        raise RuntimeError("daemon socket did not appear")

    def log_text(self):
        with open(self.log_path, "r", encoding="utf-8", errors="replace") as handle:
            handle.seek(self.log_offset)
            text = handle.read()
            self.log_offset = handle.tell()
            return text

    def wait_log(self, needle, timeout=TIMEOUT):
        deadline = time.time() + timeout
        text = ""
        while time.time() < deadline:
            text += self.log_text()
            if needle in text:
                return text
            time.sleep(0.05)
        raise AssertionError(f"missing log {needle!r}; got {text!r}")

    def sighup(self, needle):
        started = time.time()
        os.kill(self.process.pid, signal.SIGHUP)
        text = self.wait_log(needle)
        if time.time() - started > 2.0:
            raise AssertionError("reload took too long")
        return text

    def request(self, method, parameters):
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(TIMEOUT)
        try:
            client.connect(self.socket)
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

    def login(self, user, tty):
        event_id = f"reload-{user}-{tty}"
        return self.request(
            "io.sessd.LoginConfirmed",
            {"event_id": event_id, "user": user, "tty": tty, "service": "reload"},
        )

    def stop(self):
        if self.process is not None and self.process.poll() is None:
            self.process.send_signal(signal.SIGTERM)
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=10)
        if self.log is not None:
            self.log.close()
        for entry in os.listdir(self.directory):
            path = os.path.join(self.directory, entry)
            if os.path.isdir(path):
                continue
            os.unlink(path)
        os.rmdir(self.directory)


def wtmp_has(path, user):
    result = subprocess.run(
        [sys.executable, WCHECK, path, user, "login", "1"],
        capture_output=True,
        text=True,
        check=False,
    )
    return result.returncode == 0


def main() -> int:
    if os.environ.get("SESSD_RELOAD_TEST") != "1":
        print("reload-sighup: SKIP requires SESSD_RELOAD_TEST=1 (rootful job)")
        return 77
    if os.geteuid() != 0:
        print("reload-sighup: SKIP requires root for LoginConfirmed")
        return 77

    daemon = Daemon()
    failures = 0

    def check(name, condition, detail=""):
        nonlocal failures
        print(f"{name}={'ok' if condition else 'FAIL'} {detail}")
        if not condition:
            failures += 1

    try:
        daemon.start()
        write_config(daemon.config, daemon.directory)
        text = daemon.sighup("config reload: no changes")
        check("same_config", "no changes" in text)

        write_config(daemon.config, daemon.directory, log_level="debug")
        text = daemon.sighup("config reload: applied")
        check("log_level", "log_level=7" in text, text.strip().splitlines()[-1])

        write_config(daemon.config, daemon.directory, log_level="debug", prune=30)
        text = daemon.sighup("retention_days=30")
        check("prune_after_days", "retention_days=30" in text)

        wtmp_a = os.path.join(daemon.directory, "wtmp-a")
        write_config(daemon.config, daemon.directory, log_level="debug", prune=30,
                     wtmp=True, wtmp_path=wtmp_a)
        daemon.sighup("shadow=changed")
        daemon.login("reload-a", "pts/a")
        time.sleep(0.2)
        check("shadow_enable", wtmp_has(wtmp_a, "reload-a"))
        size_before = os.path.getsize(wtmp_a)

        write_config(daemon.config, daemon.directory, log_level="debug", prune=30,
                     wtmp=False, wtmp_path=wtmp_a)
        daemon.sighup("shadow=changed")
        daemon.login("reload-off", "pts/b")
        time.sleep(0.2)
        check("shadow_disable", os.path.getsize(wtmp_a) == size_before)

        wtmp_b = os.path.join(daemon.directory, "wtmp-b")
        write_config(daemon.config, daemon.directory, log_level="debug", prune=30,
                     wtmp=True, wtmp_path=wtmp_b)
        daemon.sighup("shadow=changed")
        daemon.login("reload-b", "pts/c")
        time.sleep(0.2)
        check("shadow_path", wtmp_has(wtmp_b, "reload-b"))

        moved_db = os.path.join(daemon.directory, "other.db")
        write_config(daemon.config, daemon.directory, log_level="debug", prune=30,
                     wtmp=True, wtmp_path=wtmp_b, db_path=moved_db)
        text = daemon.sighup("db_path is restart-only")
        daemon.request("io.sessd.Status", {})
        check("db_path_restart_only", "db_path is restart-only" in text)

        write_config(daemon.config, daemon.directory, log_level="not-a-level", prune=30,
                     wtmp=True, wtmp_path=wtmp_b)
        text = daemon.sighup("config reload failed")
        # The warning is emitted in more than one write, and the first read may
        # contain the final fragment already or it may arrive later. Do not
        # assume either timing, or the test becomes flaky on a fast machine.
        if "keeping current configuration" not in text:
            text += daemon.wait_log("keeping current configuration")
        daemon.request("io.sessd.Status", {})
        check("invalid_config", "keeping current configuration" in text)

        write_config(daemon.config, daemon.directory, log_level="debug", prune=30,
                     wtmp=True, wtmp_path=wtmp_b)
        daemon.sighup("config reload: no changes")
        text = daemon.sighup("config reload: no changes")
        check("repeat_sighup", "no changes" in text)
    except Exception as error:  # noqa: BLE001 - report the scenario failure
        print(f"reload-sighup FAIL exception={error}")
        failures += 1
    finally:
        daemon.stop()

    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
