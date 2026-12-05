<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Performance

The performance gate uses a real 1M-session history: 2,000,100 wtmp records
(384 bytes each, about 768 MB). The fixture is generated under
`<build>/performance/` and is not committed to repository.

## Fixture

`tests/integration/large_history.py` builds the database and the legacy files.
It checks:

- migration time and the `last2` query plan;
- `last2` query latency for 10 and 1000 rows;
- `who2`, `lastlog2`, and `Status` latency;
- clean and unclean startup;
- daemon and client RSS, including daemon RSS with 64 active clients.

`tests/integration/load_throughput.py` sends 1000 `LoginConfirmed` requests
through 64 reused connections. PAM itself opens a fresh connection for each
call, so the harness measures sustained scheduler and socket cost, not a
connection storm.

## Latest 1M-session run

Measured with the built binaries and
`SESSD_PERFORMANCE_TEST=1 large_history.py` on 2026-11-11:

- 1,000,000 sessions, 2,000,100 wtmp records, 768,038,400 bytes;
- 45.45 s migration;
- 52.98 ms clean startup;
- 762.89 ms unclean startup (informational full quick check).

| Metric | Result |
| :--- | ---: |
| `last2 -n 10` p99 | 2.65 ms |
| `last2 -n 1000` p99 | 43.49 ms |
| `who2` p99 | 1.87 ms |
| `lastlog2` p99 | 2.61 ms |
| `Status` p99 | 0.22 ms |
| `Last` daemon round-trip p99 | 29.38 ms (informational) |
| daemon RSS | 11.05 MB |
| `last2` RSS | 14.21 MB |
| daemon RSS, 64 clients | 32.04 MB |

The separate `load_throughput.py` harness enforces `avg < 50 ms` and
`p99 < 200 ms` over 1000 `LoginConfirmed` requests through 64 connections. It
requires root and runs in the rootful performance job. PAM latency runs in the
Alpine rootful PAM job: `pam-latency` checks `open` and `close` p99 below
500 ms, the same value as the module deadline. It is not part of the 1M-history
harness.

## Budgets

`tests/integration/large_history.py` enforces:

| Check | Budget |
| :--- | ---: |
| `last2 -n 10` p99 | < 50 ms |
| `last2 -n 1000` p99 | < 200 ms |
| `who2` p99 | < 50 ms |
| `lastlog2` p99 | < 50 ms |
| `Status` p99 | < 100 ms |
| clean startup | < 500 ms |
| daemon RSS | < 150 MB |
| `last2` RSS | < 50 MB |
| daemon RSS with 64 clients | < 200 MB |
| migration | < 300 s sanity bound; > 60 s is informational |

`tests/integration/load_throughput.py` enforces `avg < 50 ms`,
`p99 < 200 ms` over 1000 requests through 64 reused connections.

The 1M-session fixture is large enough to expose a regression in an index, a
query plan, or response construction. The performance job runs on a dedicated
runner after the other jobs. This keeps competing builds from turning a p99 gate
red.

## Local run

```sh
meson setup build -Dtests=true
ninja -C build
SESSD_PERFORMANCE_TEST=1 python3 tests/integration/large_history.py \
  build/sessd build/tools/sessd-migrate \
  build/clients/last2 build/clients/who2 build/clients/lastlog2 \
  --sessions 1000000 --users 100
SESSD_LOAD_TEST=1 python3 tests/integration/load_throughput.py \
  build/sessd build/tools/sessd-inspect
```

Both scripts skip unless their environment gate is set. `load_throughput.py`
also skip without root. The scripts need a writable temporary directory and
enough disk for the fixture. Run the load harness on an otherwise idle machine;
a competing build invalidates the latency numbers.

## What is measured

- **Startup:** open, schema check, quick check, spool replay, socket
  creation, readiness signal.
- **Read path:** SQLite query, session assembly, JSON construction, socket
  write.
- **Write path:** spool write (PAM), Varlink request, SQLite transaction,
  `lastlog` trigger, reply.
- **Memory:** daemon RSS with and without clients; `last2` RSS from `wait4` on
  the probe child.

The 64-connection cap is a DoS guard, not a throughput target. The load harness
reuses 64 connections for 1000 requests, so it measures sustained throughput on
one process rather than connection churn.
