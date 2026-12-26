<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Troubleshooting

Start with the service state and the daemon log:

```sh
systemctl status sessd        # systemd
journalctl -u sessd -n 100    # systemd
rc-service sessd status       # OpenRC
tail -n 100 /var/log/sessd.log
sv status sessd               # runit
/etc/rc.d/rc.sessd status     # Slackware
```

## The daemon exits at startup

The first startup check rejects an invalid privilege environment:

- `sessd must not run as root` -- start it through the service manager or a
  `setpriv` wrapper; the binary exits when `geteuid() == 0`.
- `requires zero capabilities` / `capabilities present` -- the effective,
  permitted, bounding, or ambient capability set is not empty, or `NoNewPrivs`
  is not set. Check `CapabilityBoundingSet=` in the unit and
  `setpriv --bounding-set=-all --no-new-privs` in runit/Slackware/OpenRC.
- `SO_PEERPIDFD unavailable` -- the kernel is older than Linux 6.5. The daemon
  needs `SO_PEERPIDFD` to monitor live sessions without capabilities.
- `configuration error` -- fix the reported file and line. Invalid values fail
  startup instead of being replaced by defaults.
- `database open failed` / `database permissions failed` -- ensure
  `/var/lib/sessd` is `0700 sessd:sessd` and `history.db` is `0600
  sessd:sessd`. The daemon applies `umask(0077)` and chmods the database, but
  it cannot repair a directory it cannot traverse.
- `live-state init failed` with `live_state = enabled` -- systemd-logind is not
  available. In `enabled` mode a missing bus is fatal; use `auto` or `disabled`,
  or start logind.
- socket bind failure -- another process owns `/run/sessd/io.sessd`, or the
  runtime directory is not writable by `sessd`.

## A PAM login is not recorded

1. Confirm the session line is in the correct service file:

   ```pam
   session optional pam_sessd.so
   ```

2. Confirm the service actually calls PAM. BusyBox `login`, `su`, and `crond`
   do not; use a PAM-enabled service or direct Varlink clients on Alpine.
3. Check the spool:

   ```sh
   ls -l /var/lib/sessd/spool
   ```

   Files remain when daemon was unavailable. They are replayed at startup
   or before the next PAM hook.
4. Check `sessd --version` and the module's `GetInfo.api_version` handshake.
   A version mismatch keeps events in the spool; it does not fall back to a
   different login method.
5. OpenSSH publickey failures are not a PAM authentication failure. They are
   not recorded by the authfail hook.

## The database is degraded

Call `io.sessd.Status` -- it reports `db_ok`, `db_degraded`, and
`db_degraded_reason`. `sessd-inspect --stats --json` is an offline cross-check:

```sh
varlinkctl call /run/sessd/io.sessd io.sessd.Status '{}'
sessd-inspect --stats --json
```

`Status` is a Varlink method, not a client flag; the shipped clients do not
expose it.

Reasons are `corruption`, `disk_full`, `readonly`, `busy`, and `io_error`;
`none` means healthy. The mapping is: a positive `quick_check` result gives
`corruption`; SQLite `SQLITE_CORRUPT`, `SQLITE_FULL`, `SQLITE_READONLY`, and
`SQLITE_BUSY`/`SQLITE_LOCKED` give `corruption`, `disk_full`, `readonly`, and
`busy` respectively; any other write error gives `io_error`. A failed write
always sets the sticky degraded state, even when a later `quick_check` looks
clean. The first reason wins: subsequent failures refresh `db_ok` but never
overwrite `db_degraded_reason` until the daemon restarts with a healthy file. The same bounded check runs at startup, on `Status`, and during daily
maintenance. While degraded, writes return `DatabaseUnavailable`, PAM spools
events, and reads still work. `db_degraded` and its reason stay set until the
daemon restarts with a healthy file. The periodic health check refreshes
`db_ok` at most every 5 s; a failed write marks `db_ok` false immediately.

- `disk_full`: free space in the filesystem holding `/var/lib/sessd`.
- `readonly`: remount the filesystem read-write, then restart the daemon.
- `busy`: stop a second writer or long-running inspection, then restart.
- `corruption`: preserve a copy, run `sessd-inspect --integrity-check`, move
  the database and its `-wal`/`-shm` aside, restart, and replay the spool.
  There is no automatic repair.

See [integrity.md](integrity.md).

## A client cannot connect

```sh
ls -l /run/sessd/io.sessd
who2 --socket /run/sessd/io.sessd
```

- `PermissionDenied` on `lastb2` is expected: `Lastb` is root-only.
- A missing socket means the daemon is not running or failed to bind. Check
  the log.
- If the socket exists but the client times out, check connection and message
  limits in [../security.md](../security.md); a stuck client is closed after
  the idle timeout.

## Sessions do not close

A live PAM session closes when the daemon's `poll(2)` loop sees the peer pidfd
from `SO_PEERPIDFD` become readable as the process exits. A replayed login has
no live peer pidfd and stays open until a PAM logout or retention. A
containerized daemon must run with `--pid=host` so `SO_PEERPIDFD` returns a host
pidfd. See [../limitations.md](../limitations.md).

## Historical data looks wrong

Use `last2 --json` to see exact microsecond timestamps and `source`. Imported
rows are identified by deterministic event IDs; they are not marked with a
separate flag. sessd does not write wtmp or btmp; verify an external historical
source file with:

```sh
last2 -f /var/log/wtmp.1
sudo lastb2 -f /var/log/btmp.1
```

For a suspected import problem, run `sessd-migrate --dry-run` first. It reports
orphans, corrupt records, clock regressions, and the estimated growth without
writing.
