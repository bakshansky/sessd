<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Migration

`sessd-migrate` imports login history into the sessd SQLite database. It is an
offline administrative tool: stop `sessd` first, or run it against a copy.
Opening the database read-write takes an exclusive, non-blocking `flock` on
`<db_path>.lock`, the singleton writer lock; if another writer (the daemon or a
second migrator) holds it, the open fails with `-EBUSY`. `--dry-run` opens the
database read-only, takes no lock, and writes nothing. If the database does not
exist, dry-run assumes an empty history.

The database uses WAL mode; `auto_vacuum` stays off, and space is reclaimed by
`sessd_db_vacuum()` (`VACUUM`).

The decisions behind the importer is recorded in
[ADR-0010](../adr/0010-legacy-and-migration.md). Command-line options, exit
status, and the full counter list are in
[`sessd-migrate(8)`](../man/sessd-migrate.8). To inspect an external historical
file without importing it, use `last2 -f FILE` or `lastb2 -f FILE`.

`sessd-migrate` is strictly a one-way offline importer of external historical
files (wtmp, btmp, lastlog, wtmpdb, lastlog2). sessd does not write
wtmp/btmp/lastlog at runtime: SQLite is the sole authoritative runtime store,
and PAM/native tools already write wtmp. There is no `--from-sessd-v1` option;
a previous sessd database is already in the current schema and needs no
import.

## What is imported

| Source | Option | Content | Destination |
| :--- | :--- | :--- | :--- |
| `wtmp` | `--wtmp` | successful logins and logouts | `events` rows |
| `btmp` | `--btmp` | failed logins | `events` rows with `type=FAILED` |
| `lastlog` | `--lastlog` | sparse per-UID last-login rows | `lastlog` table |
| `wtmpdb` | `--from-wtmpdb` | SQLite sessions, boot, runlevel | `events` rows |
| `lastlog2` | `--from-lastlog2` | SQLite per-user last login | `lastlog` table |

Binary paths have defaults. SQLite paths are explicit: there is no probing or
guessed default. A missing or mismatched SQLite source is an error. The wtmpdb
reader requires all eight columns `ID`, `Type`, `User`, `Login`, `Logout`, `TTY`,
`RemoteHost`, `Service`; the lastlog2 reader requires `Name`, `Time`, `TTY`,
`RemoteHost`, `Service`. Missing columns exit 1.

## Deterministic identity

Every imported binary login gets stable IDs, so re-running the import does not
create duplicates:

```text
# wtmp
event_id   = uuid5("wtmp:{user}:{login_us}:{tty}:{pid}")
# btmp
event_id   = uuid5("btmp:{user}:{timestamp_us}:{tty}:{pid}")
# session for either source
session_id = uuid5("session:{event_id}:0::0")
```

The `sessd_wtmp_make_name()` helper formats these names; the trailing
`:0::0` in the session name is part of the helper's generic
`prefix:user:time:tty:pid` shape, not a separate timestamp. The prefix is
required because a wtmp login and a btmp failure can share user, timestamp,
tty, and pid. `SESSD_NAMESPACE_SESSD` is
`7d3e9a42-6b1c-5f80-9a2d-4c8e1b7f3a60` in `include/sessd/common.h`.
Insertion uses the unique `event_id` constraint: an existing row is reused,
never duplicated.

A wtmpdb row uses its own stable ID:

```text
event_id   = uuid5("wtmpdb:{ID}")
session_id = uuid5("session:{event_id}:0::0")
```

This keeps SQLite sessions distinct from binary `wtmp:` and `btmp:` rows even
when user, tty, and timestamps match.

## Pairing logins and logouts

For binary wtmp, a logout closes the newest open login with the same
`(user, tty, pid)`:

- an empty logout user ignores the user field, and a zero pid is a wildcard;
  tty must still match;
- a login without a logout is imported as `CLOSED` with
  `logout_us = login_us` and counted as `orphan_logins`;
- a logout without a login is skipped with a warning and counted as
  `orphan_logouts`;
- a logout earlier than its login is closed at the login time and counted as a
  `clock_regressions` entry.

Native wtmpdb stores `Login` and optional `Logout` in one `USER_PROCESS` row.
The adapter closes that row from `Logout`; it does not pair by timestamp. A
logout earlier than login is clamped and counted as a clock regression.

## wtmpdb mapping

The upstream wtmpdb `Type` values are not the legacy utmp values:

| Type | Meaning | sessd action |
| :--- | :--- | :--- |
| 0 | EMPTY | skip with a warning |
| 1 | BOOT_TIME | import as `REBOOT`, user `reboot`, tty `~` |
| 2 | RUNLEVEL | skip with a warning |
| 3 | USER_PROCESS | import as `LOGIN`, close from `Logout` |
| other | unknown | skip with a warning |

The required table is:

```sql
CREATE TABLE wtmp(
  ID INTEGER PRIMARY KEY,
  Type INTEGER,
  User TEXT NOT NULL,
  Login INTEGER,
  Logout INTEGER,
  TTY TEXT,
  RemoteHost TEXT,
  Service TEXT
) STRICT;
```

`Service` is preserved when present; otherwise the row uses `wtmpdb`. The
`wtmpdb:` event-id prefix is the provenance.

## lastlog2 mapping

The required table is:

```sql
CREATE TABLE Lastlog2(
  Name TEXT PRIMARY KEY,
  Time INTEGER,
  TTY TEXT,
  RemoteHost TEXT,
  Service TEXT
);
```

`Time` is in seconds and is converted to microseconds. `Time=0` or `NULL`
means "never logged in" and is skipped with a warning. The lastlog upsert keeps
the newest timestamp, so binary lastlog and lastlog2 can be merged and a re-run
is idempotent.

## Record handling

- Binary wtmp/btmp are read one 384-byte record at a time. The `tv_sec` field
  is decoded as unsigned 32-bit, so post-2038 timestamps remain positive.
  A truncated trailing record increments `corrupted_records`; complete records
  are still imported.
- Binary records with a non-positive timestamp are skipped as corrupted.
- Binary lastlog is a sparse file of 292-byte records indexed by UID. Each
  record is decoded from raw little-endian bytes: the timestamp field is read
  as an unsigned 32-bit value, so post-2038 times stay positive instead of
  appearing as 1901 (Y2038). The fixed 292-byte layout is used regardless of
  libc -- musl's `struct lastlog` is padded to 296 bytes, so the file is never
  read through the libc struct. UIDs are resolved with `getpwuid`; unknown UIDs
  are counted and skipped. `--no-resolve` skips the binary lastlog import
  entirely. The file size is checked with `ftello()` before import: a length
  that is not a multiple of 292 bytes is a truncated record, counted as
  corruption and skipped.
- An existing lastlog row is replaced only by a newer timestamp.
- wtmpdb rows with a missing or invalid user/login time, or oversized strings,
  are skipped with a warning. A missing table or column is a schema mismatch and
  exits 1.
- lastlog2 rows with a missing user, zero/NULL/out-of-range time, or oversized
  fields are skipped with a warning. A missing table or column exits 1.
- All writes share one transaction. A schema mismatch or write failure rolls
  the whole import back.

## Usage

```sh
# inspect without writing
sessd-migrate --dry-run

# default binary files into /var/lib/sessd/history.db
sessd-migrate

# explicit binary copies
sessd-migrate --db /var/lib/sessd/history.db \
              --wtmp /var/log/wtmp --btmp /var/log/btmp \
              --lastlog /var/log/lastlog

# SQLite sources; paths are required
sessd-migrate --from-wtmpdb /var/lib/wtmpdb/wtmp.db
sessd-migrate --from-lastlog2 /var/lib/lastlog/lastlog2.db

# merge binary and SQLite history
sessd-migrate --wtmp /var/log/wtmp.1 --from-wtmpdb /var/lib/wtmpdb/wtmp.db
```

On success or dry-run the command prints counters such as `records_read`,
`sessions_paired`, `orphan_logins`, and `corrupted_records`, plus an estimated
database growth. The complete list is in the
[`sessd-migrate(8)` `OUTPUT` section](../man/sessd-migrate.8).

## Verification

```sh
sessd-inspect --json
last2 --since 2020-01-01
last2 -f /var/log/wtmp.1
who2
lastlog2 -u alice
```

Imported history uses the same read model as live sessions. The deterministic
IDs are the provenance.

## Rollback

The importer only inserts or updates rows; it never deletes user data. Restore
the database file and its `-wal`/`-shm` from the backup taken before the
import, or remove the database and let the daemon create an empty one.
Re-running the import after a rollback is safe because the IDs are
deterministic.

## Limitations

Failed logins are imported from btmp, and live PAM authfail observations are
produced by the `authfail` hook. Publickey failures are outside PAM
authentication and are not recorded. See
[../limitations.md](../limitations.md).
