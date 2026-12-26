<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Test helpers

## wtmp_check.py

`wtmp_check.py` validates and counts fixed 384-byte legacy utmp records. The
fixtures are committed, not generated ad hoc, so offline legacy-reader
integration tests are reproducible and a failure point at a script we can debug.

Why Python:

- The Debian and Alpine integration images already have `python3`.
- Alpine's only `last` is BusyBox, which uses musl's 400-byte `struct utmpx`
  and cannot read the 384-byte sessd file.
- The parser is independent of the host C library ABI, so a bug in the writer
  or a host-layout assumption is visible rather than silently accepted.

On-disk layout: Linux x86_64 legacy record, 384 bytes.

| Offset | Size | Field |
| ---: | ---: | :--- |
| 0 | 2 | `ut_type` |
| 2 | 2 | padding |
| 4 | 4 | `ut_pid` |
| 8 | 32 | `ut_line` |
| 40 | 4 | `ut_id` |
| 44 | 32 | `ut_user` |
| 76 | 256 | `ut_host` |
| 332 | 4 | `ut_exit` |
| 336 | 4 | `ut_session` |
| 340 | 4 | `tv_sec` |
| 344 | 4 | `tv_usec` |
| 348 | 16 | `ut_addr_v6` |
| 364 | 20 | reserved |

The `struct` format is `<h2xi32s4s32s256s2hiii4i20s`. `USER_PROCESS` is 7 and
`DEAD_PROCESS` is 8.

```sh
wtmp_check.py FILE USER login|logout|failed MIN [--allow-trailing]
wtmp_check.py --write DIRECTORY
```

The first form checks one file. `--allow-trailing` accepts the final partial
record used by truncation tests; without it a file whose size is not a multiple
of 384 is rejected. The tool prints the matching record count and exits non-zero
below `MIN`. Every record must have a positive `tv_sec`, which stops a zeroed-out
record from counting as a login. The `--write` form regenerates the committed
fixtures.

## Golden harnesses

Both harnesses capture stdout, stderr, and exit status and compare each with
checked-in fixtures. They run the client with `TZ=UTC LC_ALL=C LANG=C`.

`cli_golden.sh` starts a real daemon against a temporary database, seeds three
fixed sessions and one failed event, and runs one client. Text output is
normalized for the temporary path and for `still logged in` and duration
formatting. Invocations containing `--json` are compared byte-for-byte. Callers
set `CLI_GOLDEN_SESSD`, `CLI_GOLDEN_CLIENT`, `CLI_GOLDEN_NAME`, and
`CLI_GOLDEN_SOURCE`, then call `cli_golden_init`, `cli_golden_case`,
`cli_golden_case_fake` (fixed Varlink response), and `cli_golden_finish`.
Fixtures live under `tests/fixtures/cli/<NAME>/`.

`tool_golden.sh` starts no daemon: the client owns its input files and database.
Callers set `TOOL_GOLDEN_CLIENT`, `TOOL_GOLDEN_NAME`, and `TOOL_GOLDEN_SOURCE`,
then call `tool_golden_init`, `tool_golden_case`, and `tool_golden_finish`.
Fixtures live under `tests/fixtures/tools/<NAME>/`. The harness also provides
`tool_golden_compare_file` for extra captured files. Text output is normalized
for temporary paths and host-dependent values. `--json` invocations are strict
by default; `TOOL_GOLDEN_JSON_HOST_NORMALIZE=1` opts into normalizing host
fields (`db_size_bytes`, boot ids) for `sessd-inspect`.

Drivers and their clients:

| Driver | Client |
| :--- | :--- |
| `migrate_golden.sh` | `sessd-migrate` |
| `inspect_golden.sh` | `sessd-inspect` |
| `main_lifecycle_golden.sh` | `test-main-lifecycle` |
| `live_state_golden.sh` | `test-live-state` |
| `daemon_detach_golden.sh` | `test-daemon-detach` |

Local update mode (`CLI_GOLDEN_UPDATE=1` / `TOOL_GOLDEN_UPDATE=1`) rewrites the
fixtures and prints what was written. It also requires
`SESSD_GOLDEN_ALLOW_UPDATE=1` and an interactive TTY, and refuses to run when any
CI/automation marker is set (the full marker list lives in
[cli_golden.sh](cli_golden.sh) and [tool_golden.sh](tool_golden.sh)). These
guards keep a regression from being hidden by replacing expected output with
actual output. Inspect the diff before committing.

## State writers and fakes

- `fake_varlink_server.py SOCKET RESPONSE_FILE` -- serves one fixed Varlink
  response on a UNIX socket. Every request gets the same payload: the response
  file stripped of its trailing newline plus one NUL byte. It writes a `.ready`
  marker after `listen()`, so clients do not connect before the socket accepts.
- `lastlog2_write.py --write DIRECTORY` -- writes lastlog2 SQLite fixtures in
  the util-linux `Lastlog2` schema; `Time` is in seconds.
- `wtmpdb_write.py --write DIRECTORY` -- writes wtmpdb SQLite fixtures in the
  `wtmp` schema; login and logout times are in microseconds.
- `lastlog_state.py DB` -- prints sessd lastlog rows sorted by user as
  `user|timestamp_us|tty|host|service`, with `NULL` shown as an empty field.
- `migrate_state.py DB` -- prints a deterministic summary of a migrated
  database: events sorted by `event_id`, sorted counts, and `lastlog_entries`.

`migrate_golden.sh` uses the two print helpers to capture `.state` and
`.lastlog` fixtures through `tool_golden_compare_file`.
