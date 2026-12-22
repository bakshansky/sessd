<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# 0007. Core boundary and configuration

## Context

The daemon and administrative tools share logging, time/UUID/string helpers,
and configuration parsing. The PAM module and clients must not inherit
daemon-only code such as SQLite or systemd. A single monolithic library pulls
daemon dependencies into `sshd`; duplicating helpers creates divergent
implementations.

The daemon also needs a small, reviewable configuration surface with a defined
reload policy.

## Decision

### Archives

- `sessd_core`: `config.c`, `log.c`, `util_time.c`, `util_string.c`,
  `util_uuid.c`.
- `sessd-db`: `db.c`, `db_migrate.c`; depends on `sessd_core` and SQLite.
- `sessd-wtmp`: `util_wtmp.c` and `util_string.c`; libc-only and shared by
  `last2`, `lastb2`, and `sessd-migrate`.
- `sessd_daemon`: daemon-only code, including `spool_replay.c`.
- `src/pam/spool.c` is a shared source compiled into both the daemon and the
  PAM module; it is not a library dependency.
- PAM and clients never link `sessd_daemon` or `sessd-db`.

### Configuration

Use an INI file. The conventional path is `/etc/sessd/sessd.conf`, read when
passed through `--config`; the daemon applies built-in defaults when no path is
given:

```ini
[general]
db_path = /var/lib/sessd/history.db
socket_path = /run/sessd/io.sessd
log_level = info
prune_after_days = 365
live_state = auto

[shadow]
wtmp = false
btmp = false
wtmp_path = /var/log/wtmp
btmp_path = /var/log/btmp
```

Validation:

- `log_level` is `error`, `warn`, `info`, or `debug` (case-insensitive).
- `prune_after_days` is `1..36500`.
- `live_state` is `auto`, `enabled`, or `disabled`.
- shadow flags are booleans: `true`, `yes`, `1`, `false`, `no`, `0`.
- paths must fit `SESSD_MAX_PATH_LEN`.
- unknown keys are counted and ignored with a warning, so a typo does not break
  a daemon already running with a known-good config.

At startup, an invalid value is a usage error. On `SIGHUP`, the daemon re-reads
the file and applies `log_level`, `prune_after_days`, and shadow flags/paths.
`db_path`, `socket_path`, and `live_state` are restart-only; a changed value is
ignored with a warning, because reopening the socket mid-flight could orphan
clients on the old one. An invalid reload keeps the current configuration.

## Consequences

The dependency direction is explicit: core and database code never reference
daemon, Varlink, live-state, or shadow code. PAM and client binaries stay small
and do not pull SQLite/systemd.

The reload surface is limited to values that can be changed safely in a running
process. A path or live-state change requires a restart and is logged rather
than partially applied.
