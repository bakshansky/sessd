#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""F2-F4 large-history characterization: 1M sessions, latency, startup, RSS.

Run only in the isolated rootful integration job:

    SESSD_PERFORMANCE_TEST=1 large_history.py SESSD MIGRATE LAST2 WHO2 LASTLOG2 \
        --sessions 1000000 --users 100

The 768 MB wtmp is generated once under <build>/performance and is never
committed.  The database is rebuilt on every run so migration time is real.
"""

import argparse
import json
import math
import os
import select
import signal
import socket
import sqlite3
import struct
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "helpers"))
from daemon_launcher import daemon_argv
import tempfile
import time

DEFAULT_SESSIONS = 1_000_000
DEFAULT_USERS = 100
RECORD_SIZE = 384
UTMP = struct.Struct("<h2xi32s4s32s256s2hiii4i20s")
USER_PROCESS = 7
DEAD_PROCESS = 8
BASE_TIME = 1_600_000_000
ITERATIONS = 100
READY_TIMEOUT = 30.0
UNCLEAN_READY_TIMEOUT = 180.0

SESSD = MIGRATE = LAST2 = WHO2 = LASTLOG2 = ""


def build_root() -> str:
    return os.path.dirname(os.path.abspath(SESSD))


def wtmp_record(kind, user, line, host, pid, sec):
    return UTMP.pack(kind, pid, line.encode(), b"", user.encode(), host.encode(), 0, 0, 0, sec,
                     0, 0, 0, 0, 0, b"")


def generate_wtmp(path: str, users: int, pairs_per_user: int) -> None:
    records = users * pairs_per_user * 2 + users
    expected = records * RECORD_SIZE
    if os.path.exists(path) and os.path.getsize(path) == expected:
        print(f"large-history: reuse {path} ({expected} bytes, {records} records)")
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    print(f"large-history: generating {path} ({expected} bytes, {records} records)")
    clock = BASE_TIME
    with open(path, "wb") as handle:
        buffer = bytearray()
        for user_index in range(users):
            user = f"user{user_index}"
            for pair in range(pairs_per_user):
                line = f"pts/{pair % 1000}"
                pid = 100_000 + user_index * pairs_per_user + pair
                buffer += wtmp_record(USER_PROCESS, user, line, "192.0.2.10", pid, clock)
                buffer += wtmp_record(DEAD_PROCESS, user, line, "192.0.2.10", pid, clock + 30)
                clock += 60
                if len(buffer) >= 1024 * 1024:
                    handle.write(buffer)
                    buffer.clear()
        # One still-open session per user, with the newest timestamps, so last2 shows an open row for each user and the ordering stay deterministic.
        for user_index in range(users):
            user = f"user{user_index}"
            buffer += wtmp_record(USER_PROCESS, user, f"tty{user_index}", "", 900_000 + user_index,
                                  clock + user_index)
        handle.write(buffer)


def run_checked(command):
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"{command[0]} failed: {result.returncode}\n{result.stderr}")
    return result


def migrate(db_path: str, wtmp_path: str) -> float:
    started = time.perf_counter()
    run_checked([
        MIGRATE,
        "--db", db_path,
        "--wtmp", wtmp_path,
        "--btmp", "/dev/null",
        "--lastlog", "/dev/null",
    ])
    return time.perf_counter() - started


def start_daemon(config_path: str, ready_timeout: float = READY_TIMEOUT) -> tuple[subprocess.Popen, float]:
    read_fd, write_fd = os.pipe()
    env = dict(os.environ)
    env["SESSD_READY_FD"] = str(write_fd)
    started = time.perf_counter()
    daemon = subprocess.Popen(
        daemon_argv([SESSD, "--foreground", "--config", config_path], config_path),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        pass_fds=(write_fd,),
        env=env,
    )
    os.close(write_fd)
    try:
        ready, _, _ = select.select([read_fd], [], [], ready_timeout)
        if not ready:
            raise RuntimeError("daemon did not signal readiness")
        if os.read(read_fd, 1) != b"R":
            raise RuntimeError("daemon readiness byte missing")
    finally:
        os.close(read_fd)
    return daemon, time.perf_counter() - started


def stop_daemon(daemon: subprocess.Popen) -> None:
    if daemon.poll() is None:
        daemon.send_signal(signal.SIGTERM)
    try:
        daemon.wait(timeout=10)
    except subprocess.TimeoutExpired:
        daemon.kill()
        daemon.wait(timeout=10)


def call(socket_path: str, method: str, parameters: dict) -> None:
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(5.0)
    try:
        client.connect(socket_path)
        client.sendall(json.dumps({"method": method, "parameters": parameters}).encode() + b"\0")
        response = bytearray()
        while b"\0" not in response:
            chunk = client.recv(65536)
            if not chunk:
                raise RuntimeError("daemon closed the response")
            response.extend(chunk)
        parsed = json.loads(response.split(b"\0", 1)[0])
        if "error" in parsed:
            raise RuntimeError(parsed["error"])
    finally:
        client.close()


LAST2_QUERY = (
    "SELECT session_id, event_id, user, tty, host, service, timestamp_us, "
    "logout_us, status, type, pid FROM events "
    "WHERE type IN (1, 3) AND status IN (1, 2) AND user = ? "
    "ORDER BY timestamp_us DESC, id DESC LIMIT ?"
)


def check_last2_query_plan(db_path: str, failures: list[str]) -> None:
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        plan = [row[3] for row in conn.execute("EXPLAIN QUERY PLAN " + LAST2_QUERY,
                                               ("user0", 1000))]
    finally:
        conn.close()
    print("last2_query_plan = " + " | ".join(plan))
    if not any("idx_events_user_time" in detail for detail in plan):
        failures.append("last2 query plan does not use idx_events_user_time")
    if any(detail == "SCAN events" for detail in plan):
        failures.append("last2 query plan is a full table scan")


def percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    index = max(0, math.ceil(len(ordered) * fraction) - 1)
    return ordered[index]


def measure_command(command: list[str]) -> list[float]:
    for _ in range(5):
        subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    samples = []
    for _ in range(ITERATIONS):
        started = time.perf_counter()
        result = subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                check=False)
        if result.returncode != 0:
            raise RuntimeError(f"{command[0]} failed: {result.returncode}")
        samples.append((time.perf_counter() - started) * 1000.0)
    return samples


def measure_call(socket_path: str, method: str, parameters: dict) -> list[float]:
    for _ in range(5):
        call(socket_path, method, parameters)
    samples = []
    for _ in range(ITERATIONS):
        started = time.perf_counter()
        call(socket_path, method, parameters)
        samples.append((time.perf_counter() - started) * 1000.0)
    return samples


def daemon_rss_mb(pid: int) -> float:
    with open(f"/proc/{pid}/status", encoding="utf-8") as handle:
        for line in handle:
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) / 1024.0
    raise RuntimeError("VmRSS missing")


def last2_rss_mb(socket_path: str) -> float:
    pid = os.fork()
    if pid == 0:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, 1)
        os.dup2(devnull, 2)
        os.execv(LAST2, [LAST2, "--socket", socket_path, "-n", "10", "-u", "user0"])
        os._exit(127)
    _, status, usage = os.wait4(pid, 0)
    if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
        raise RuntimeError("last2 RSS probe failed")
    return usage.ru_maxrss / 1024.0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="F2-F4 large-history characterization")
    parser.add_argument("sessd")
    parser.add_argument("migrate")
    parser.add_argument("last2")
    parser.add_argument("who2")
    parser.add_argument("lastlog2")
    parser.add_argument("--sessions", type=int, default=DEFAULT_SESSIONS,
                        help="closed login/logout pairs (default: 1,000,000)")
    parser.add_argument("--users", type=int, default=DEFAULT_USERS,
                        help="users; must divide --sessions evenly (default: 100)")
    args = parser.parse_args()
    if args.sessions <= 0 or args.users <= 0:
        parser.error("--sessions and --users must be positive")
    if args.sessions % args.users != 0:
        parser.error("--sessions must be divisible by --users")
    return args


def main() -> int:
    if os.environ.get("SESSD_PERFORMANCE_TEST") != "1":
        print("large-history: SKIP requires SESSD_PERFORMANCE_TEST=1 (isolated rootful job)")
        return 77
    args = parse_args()
    global SESSD, MIGRATE, LAST2, WHO2, LASTLOG2
    SESSD = args.sessd
    MIGRATE = args.migrate
    LAST2 = args.last2
    WHO2 = args.who2
    LASTLOG2 = args.lastlog2

    pairs_per_user = args.sessions // args.users
    directory = os.path.join(build_root(), "performance")
    os.makedirs(directory, exist_ok=True)
    wtmp_path = os.path.join(directory, f"large_{args.sessions}_{args.users}.wtmp")
    generate_wtmp(wtmp_path, args.users, pairs_per_user)

    tmp = tempfile.mkdtemp(prefix="sessd-large-", dir=directory)
    db_path = os.path.join(tmp, "history.db")
    socket_path = os.path.join(tmp, "io.sessd")
    config_path = os.path.join(tmp, "sessd.conf")
    marker_path = os.path.join(tmp, ".clean_shutdown")
    with open(config_path, "w", encoding="utf-8") as handle:
        handle.write(
            "[general]\n"
            f"db_path = {db_path}\n"
            f"socket_path = {socket_path}\n"
            "live_state = disabled\n"
            "log_level = error\n"
        )

    failures = []

    def check(name: str, actual: float, target: float, unit: str = "ms") -> None:
        print(f"{name} = {actual:.2f}{unit} (target < {target}{unit})")
        if actual > target:
            failures.append(f"{name}: {actual:.2f}{unit} >= {target}{unit}")

    migrated = migrate(db_path, wtmp_path)
    print(f"migrate_1m = {migrated:.2f}s "
          "(informational; >60s is accepted for 1M sessions)")
    if migrated > 300.0:
        failures.append(f"migrate_1m: {migrated:.2f}s >= 300s sanity bound")
    check_last2_query_plan(db_path, failures)

    with open(marker_path, "wb") as handle:
        handle.write(b"")

    daemon, startup = start_daemon(config_path)
    try:
        check("startup_clean", startup * 1000.0, 500.0)
        last2_10 = measure_command([LAST2, "--socket", socket_path, "-n", "10", "-u", "user0"])
        last2_1000 = measure_command([LAST2, "--socket", socket_path, "-n", "1000", "-u", "user0"])
        who2 = measure_command([WHO2, "--socket", socket_path])
        lastlog2 = measure_command([LASTLOG2, "--socket", socket_path])
        status = measure_call(socket_path, "io.sessd.Status", {})
        last_daemon = measure_call(socket_path, "io.sessd.Last",
                                   {"user": "user0", "limit": 1000})
        check("last2_n10_p99", percentile(last2_10, 0.99), 50.0)
        check("last2_n1000_p99", percentile(last2_1000, 0.99), 200.0)
        check("who2_p99", percentile(who2, 0.99), 50.0)
        check("lastlog2_p99", percentile(lastlog2, 0.99), 50.0)
        check("status_p99", percentile(status, 0.99), 100.0)
        print(f"last_daemon_p99 = {percentile(last_daemon, 0.99):.2f}ms "
              "(informational server round-trip)")
        check("daemon_rss", daemon_rss_mb(daemon.pid), 150.0, "MB")
        check("last2_rss", last2_rss_mb(socket_path), 50.0, "MB")
        clients = []
        try:
            for _ in range(64):
                client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                client.settimeout(5.0)
                client.connect(socket_path)
                client.sendall(
                    json.dumps({
                        "method": "io.sessd.Last",
                        "parameters": {"user": "user0", "limit": 1000},
                    }).encode() + b"\0"
                )
                clients.append(client)
            time.sleep(1.0)
            # 150 MB base plus the bounded 64 x (64 KiB request + 512 KiB
            # response) buffer envelope; 200 MB catches a leak without
            # pretending the buffer cost is free.
            check("daemon_rss_64_clients", daemon_rss_mb(daemon.pid), 200.0, "MB")
        finally:
            for client in clients:
                client.close()
    finally:
        stop_daemon(daemon)

    # Unclean shutdown: kill -9 before the next start forces the full bounded
    # quick_check. There is no hard target; integrity wins over startup speed.
    if os.path.exists(marker_path):
        os.unlink(marker_path)
    daemon, unclean_startup = start_daemon(config_path, UNCLEAN_READY_TIMEOUT)
    print(f"startup_unclean = {unclean_startup * 1000.0:.2f}ms (informational, full quick_check)")
    stop_daemon(daemon)

    for entry in os.listdir(tmp):
        path = os.path.join(tmp, entry)
        if os.path.isdir(path):
            continue
        os.unlink(path)
    os.rmdir(tmp)

    if failures:
        for failure in failures:
            print(f"FAIL: {failure}", file=sys.stderr)
        return 1
    print("large-history: all performance targets passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
