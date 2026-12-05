<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Integrity and maintenance

`sessd-inspect` is the offline diagnostic tool. It opens the database directly;
it does not use the Varlink socket. Stop the daemon for write operations.

```sh
sessd-inspect --stats
sessd-inspect --stats --json
sessd-inspect --integrity-check
sessd-inspect --vacuum
```

The default database is `/var/lib/sessd/history.db`; use `--db PATH` for a
copy or an alternate location.

## `--stats`

Prints:

- `schema_version`;
- `db_size_bytes` and `wal_size_bytes`;
- `events_total`, `events_confirmed`, `events_pending`, `events_closed`,
  `events_aborted`;
- `lastlog_entries`;
- `oldest_event_us` and `newest_event_us`;
- `current_boot_id` and `oldest_boot_id_in_db`;
- `integrity_check`, which is `skipped` in `--stats` mode.

`--json` return the same fields as a JSON object. Use it for monitoring and
for a quick check before and after a migration.

`--stats` is read-only and can run while the daemon is running. A busy database
is reported as an error.

## `--integrity-check`

Runs the full `PRAGMA integrity_check`, scans every page, and reports all
errors. It is read-only and does not take the singleton write lock, so it can
run while the daemon is active. A busy database is reported as an error. Exit
status:

| Status | Meaning |
| :--- | :--- |
| `0` | healthy; `integrity_check = ok` |
| `1` | the check could not run (missing file, permission denied, lock, I/O error) |
| `2` | corruption detected |

On exit `2`, preserve the file and its `-wal`/`-shm` before attempting
recovery. `--stats` and the default report return `0` on success and `1` on
error; they do not run the full check.

## `--vacuum`

Checkpoints and truncates the WAL, then runs `VACUUM`. It needs a read-write
handle and an exclusive lock. `auto_vacuum` is not enabled, so reclaiming space
is a manual task: run this command offline when free pages have accumulated.

If the daemon is running, `sessd_db_vacuum()` returns `-EBUSY` for
`SQLITE_BUSY`/`SQLITE_LOCKED`. `sessd-inspect` prints the SQLite lock
diagnostic (for example, `database is locked`) and exits `1`. Stop the service
first:

```sh
sudo systemctl stop sessd
sudo sessd-inspect --vacuum
sudo systemctl start sessd
```

On OpenRC, runit, and Slackware use the corresponding stop/start commands from
[service.md](service.md).

Vacuum is not a repair operation. It reclaims free pages and truncate the WAL;
it does not fix corruption.

## Corruption recovery

1. Stop the daemon. PAM keeps spooling new events.
2. Copy `history.db`, `history.db-wal`, and `history.db-shm` aside.
3. Run `sessd-inspect --integrity-check --json` on the copy.
4. If the database is corrupt, move it and its sidecars out of
   `/var/lib/sessd`, leaving the spool in place.
5. Start the daemon. It creates an empty database and replays the spool.
6. Verify with `last2`, `who2`, and `sessd-inspect --stats`.

There is no automatic repair. A degraded database stays degraded until the
daemon is restarted with a healthy file.

## Backups

Use SQLite's online backup API or stop the daemon and copy the database with its
WAL and SHM files. Copying only `history.db` while the WAL contains committed
transactions loses data.

```sh
sudo systemctl stop sessd
sudo cp -a /var/lib/sessd/history.db \
           /var/lib/sessd/history.db-wal \
           /var/lib/sessd/history.db-shm /path/to/backup/
sudo systemctl start sessd
```

The PAM spool is separate state. Back it up if a daemon outage is in progress,
because it contains events that have not reached SQLite yet.
