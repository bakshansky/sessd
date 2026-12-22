<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# 0010. Legacy files and migration

## Context

Some installations still run classic `last`, `lastb`, `who`, and `lastlog`
against the binary wtmp/btmp/lastlog files. Existing systems also have years of
history in those files and in SQLite wtmpdb/lastlog2 databases.

The legacy records are fixed 384-byte structures with 32-bit seconds, so a
timestamp alone cannot identify a login uniquely. Pairing a logout by timestamp
alone is wrong when two sessions share a tty. Corrupt or truncated files must
not stop the import of complete records. Re-running an import must not duplicate
history.

## Decision

### Shadow writer

`sessd` can append a compatibility copy to `/var/log/wtmp` and
`/var/log/btmp`; both writers are off by default.

- The on-disk layout is an explicit internal 384-byte structure, not the host
  `struct utmp`, because glibc and musl disagree on field sizes and a host
  struct would make a cross-built binary misread the file. Field offsets are
  checked with `_Static_assert`.
- Login records are `USER_PROCESS`; logout records are `DEAD_PROCESS`; failed
  attempts are `USER_PROCESS` records in btmp.
- Records with a timestamp outside the unsigned 32-bit seconds range are
  skipped with a warning, because the on-disk `tv_sec` field is `uint32_t` and
  a truncated value would place the login at the wrong date.
- The writer follows logrotate with inotify (`IN_MOVE_SELF`,
  `IN_DELETE_SELF`) and reopens the target, otherwise it keeps writing to an
  inode that `who` no longer reads.
- A shadow failure logs a warning and never rejects a login or logout, because
  the compatibility copy is a convenience and SQLite is authoritative.
- Classic `who`/`lastlog` are not updated.

### Migration

`sessd-migrate` is an offline administrator tool.

- Binary wtmp/btmp/lastlog are the default sources. wtmpdb and lastlog2 are
  imported only with explicit `--from-wtmpdb PATH` / `--from-lastlog2 PATH`,
  because silently reading a second database could mix two histories which
  disagree about the same user.
- Binary login identity is deterministic through `sessd_wtmp_make_name()`:
  wtmp uses `wtmp:{user}:{login_us}:{tty}:{pid}`, btmp uses
  `btmp:{user}:{timestamp_us}:{tty}:{pid}`, and the session id is a second
  UUIDv5 of `session:{event_id}:0::0`. wtmpdb uses `wtmpdb:{ID}`. The unique
  event-id constraint makes re-runs idempotent.
- A logout closes the newest open login with the same `(user, tty, pid)`. An
  empty logout user or a zero pid is a wildcard and is not matched; tty must
  match. This prevents a logout from attaching to an arbitrary login.
- Orphan logins are imported as CLOSED with `logout_us = login_us` so they do
  not stay "open" forever; orphan logouts are skipped with a warning because
  there is no login to attach them to. A logout before its login is clamped and
  counted as a clock regression instead of producing a negative duration.
- wtmpdb `BOOT_TIME` maps to `REBOOT`; `RUNLEVEL` and unknown types are skipped.
  wtmpdb `USER_PROCESS` carries `Login` and optional `Logout`.
- lastlog2 `Time` is in seconds and is converted to microseconds. Zero or NULL
  means "never logged in" and the row is skipped with a warning.
- `--dry-run` opens the database read-only and reports all counters without
  writing, so an administrator can check the anomaly counts before committing.
- All writes share one transaction; a schema mismatch or write failure rolls
  the import back, leaving no half-imported history to clean up by hand.

The binary decoders are independent of the host libc headers so a musl build
and a glibc build read the same bytes from the same file. Records are
little-endian on-disk layouts: wtmp/btmp is a 384-byte structure and lastlog a
292-byte one, with the time fields decoded as `uint32_t` seconds so a post-2038
value is not mistaken for a pre-1970 date. Lastlog file size is validated with
`ftello()` before import (a multiple of 292 bytes), so a truncated record is
rejected before it can produce a garbage timestamp.

### Offline clients and failed logins

- `last2 -f FILE` reads a rotated wtmp file with the same parser and pairing
  rules as the importer.
- `lastb2 -f FILE` reads a rotated btmp file.
- Live failed logins are produced by the PAM `authfail` hook and stored as
  FAILED/CLOSED rows; `Lastb` is root-only like classic `lastb`.
- Publickey failures are not recorded because OpenSSH does not call PAM
  authentication for publickey, so the module has no hook to observe them.

## Consequences

Legacy consumers can keep reading a compatible wtmp/btmp copy, while SQLite is
the authoritative history. The compatibility copy is limited to the unsigned
32-bit seconds range (through 2106); sessd clients are not, since their
timestamps are 64-bit.

Imports can be interrupted and re-run without duplicates. Administrators can
inspect the expected growth and anomaly counters before writing. The Alpine
BusyBox `last` cannot read the 384-byte file; use `last2`.
