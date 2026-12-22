<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# 0001. Storage and session model

## Context

`sessd` must store login/logout history with 64-bit timestamps, survive crashes,
support per-user last-login queries, and remain operable on glibc and musl
systems without a separate database service. The daemon is the only writer;
clients and PAM never open the database directly.

A login can be committed to storage before the process crashes and the client
receives the session id. A retry must not create a duplicate, and a PENDING
request must not be resurrected after a restart. The public API exposes
sessions, not raw event rows, so clients do not pair rows and compute duration
or "still logged in" state themselves.

## Decision

### SQLite

Use SQLite 3.37 or newer with WAL journaling. The database is
`/var/lib/sessd/history.db`, owned by `sessd:sessd`, mode `0600`.

- `PRAGMA journal_mode = WAL`
- `PRAGMA synchronous = NORMAL`
- `PRAGMA foreign_keys = ON`
- `PRAGMA trusted_schema = OFF`
- busy timeout 5000 ms

A singleton lock on `<db_path>.lock` (`flock`, `LOCK_EX | LOCK_NB`) keeps a
second daemon from opening the same file. A held lock returns `-EBUSY` at open.

`auto_vacuum` stays off. Enabling it adds ptrmap pages to new databases and
changes the bytes of existing ones, including the golden fixtures. Space is
reclaimed by the offline `sessd-inspect --vacuum` operation, which runs
`PRAGMA wal_checkpoint(TRUNCATE)` then `VACUUM`.

The schema is version 1 and is recorded in `PRAGMA user_version`. It contains:

- `events`: the append-oriented login, logout, reboot, and failed-login
  journal;
- `lastlog`: one row per user, updated by triggers on confirmed logins.

The daemon runs `PRAGMA quick_check(1)` with a 50 ms budget at startup. After
an unclean shutdown it runs a full `PRAGMA quick_check` with a 5 s budget.
Maintenance repeats the bounded check. The bounded check keeps startup fast.
Corruption, disk-full, read-only, busy, and I/O write failures set a sticky
degraded reason: writes return `DatabaseUnavailable`, PAM spools events, reads
continue.

Pruning deletes batches of 10000 rows and never removes an open session. A new
database is initialized at schema version 1. A newer `user_version` is rejected
with `-ENOTSUP`. Startup does not recreate or silently discard the file.

### Session state machine

Use `event_id` (client-generated UUIDv7) as the idempotency key and
`session_id` (daemon-generated UUIDv7) as the public identity.

- `Login` inserts PENDING. A repeated `event_id` returns the original session.
- `Confirm` promotes PENDING to CONFIRMED. Confirming a CONFIRMED session is
  idempotent.
- `LoginConfirmed` is the atomic PAM path: insert CONFIRMED directly.
- `Logout` closes a CONFIRMED session by `session_id` or `event_id`.
  Attribute-only logout is not supported: it is ambiguous when a user has
  several sessions on the same tty.
- `LoginFailed` inserts a FAILED/CLOSED row and does not touch active sessions.
- PENDING rows older than 60 seconds become ABORTED.
- Boot recovery closes CONFIRMED sessions whose `boot_id` differs from the
  current boot.
- The PID monitor closes sessions whose process exited; a replayed session has
  `pid=0` and is not matched.

Automatic closure writes `logout_us = login_us`, the last moment the session is
known to exist. An explicit PAM logout keeps its real timestamp.

### Read model

The daemon exposes sessions, not events:

- `Who` returns CONFIRMED login rows with no logout.
- `Last` returns CONFIRMED/CLOSED login and imported reboot rows, newest first,
  with `user`, `limit`, `since_us`, and `until_us` filters.
- `Lastlog` returns one row per user present in the `lastlog` table; it does not
  synthesize users who have never logged in.
- `Status` reports daemon and database health.

## Consequences

The single-writer constraint is handled by the single-threaded daemon and the
`.lock` singleton lock. In WAL mode readers do not block the writer. A corrupt
database enters a degraded state that needs operator action.

The PENDING window is bounded and recoverable. A lost reply is eventually
ABORTED, not resurrected. PAM uses the atomic confirmed path, so a user is not
left waiting out the 60-second PENDING window.
