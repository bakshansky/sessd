<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# 0005. Threading

## Context

The daemon accepts connections, parses requests, writes SQLite transactions,
monitors process exits, and runs maintenance. SQLite permits one writer at a
time. A writer thread would hide `fsync()` latency but adds a queue, shutdown
ordering, error propagation, and a second SQLite connection.

The load harness sends 1000 `LoginConfirmed` requests through 64 reused
connections and enforces `p99 < 200 ms` and `avg < 50 ms`; measured results are
in [performance.md](../testing/performance.md).

## Decision

Use one thread: a single `poll(2)` event loop with synchronous SQLite writes.

- No `pthread_create`, mutex, condition variable, or worker queue in `src/`.
- One SQLite handle owned by the daemon.
- The loop polls the signal self-pipe, the Varlink listener and clients, the
  logind D-Bus descriptor, the netlink connector, and the shadow inotify
  descriptor.
- Maintenance runs from the same loop on a timer.
- Signals only set `sig_atomic_t` flags or write to the self-pipe; `SIGPIPE` is
  ignored and `SIGHUP` sets `g_reload_pending`, an OR flag which the loop services
  without doing configuration work in the handler, because malloc and INI
  parsing are not async-signal-safe.
- One netlink drain is capped at 256 exit events so a fork storm cannot
  monopolize the loop; the remainder is handled on the next pass, thus clients
  still get served in a single process.
- A 60-second PENDING expiry timer feeds the poll timeout; the pid monitor owns
  it when active and a standalone deadline does so otherwise, so PENDING
  sessions expire without waiting for the daily maintenance pass.
- `util_uuid.c` uses a C11 64-bit atomic for the UUIDv7 timestamp/counter,
  because PAM may be called from multiple threads in the host service.
- `log.c` globals are written only from the loop (including SIGHUP reload);
  there is no concurrent writer.

## Consequences

No daemon-state locking or thread-safety review is required. A slow disk can
block the loop for one commit; PAM has a 500 ms deadline and spools the event,
so a login is not denied. `Status` and read queries wait behind the writer.

Shutdown is sequential: the Varlink server is destroyed first, which closes
clients and unlinks the socket; then the pid monitor, shadow, and live state
are torn down and the database is closed before a clean-shutdown marker is
written. `main()` returns 0 on success. TSan runs in CI for the UUIDv7 atomic
test and to catch a future thread introduction.
