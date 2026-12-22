<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Configuration

`sessd` reads an INI file only when `--config PATH` is given; there is no
implicit default path. Distribution packages and service units pass
`--config /etc/sessd/sessd.conf`, so that is the conventional location.
Without `--config`, the daemon uses built-in defaults and reads no file.
Section and key names, and enumerated values such as `log_level`, `live_state`,
and shadow booleans, are matched case-insensitively; path values are
case-sensitive. Comments start with `#`; blank lines are ignored.

Distribution packages install the default file as `/etc/sessd/sessd.conf`.
`meson install` installs the same content as `/etc/sessd/sessd.conf.example`
so a source install does not overwrite a local configuration; copy it to
`sessd.conf` and edit the copy. This page is the Markdown rendering of
[`sessd.conf(5)`](../man/sessd.conf.5), which is normative for the key set,
defaults, and accepted values.

## Example

The full DEFAULTS ini block is in
[`sessd.conf(5)`](../man/sessd.conf.5). A minimal configuration that
overrides the database path sets `db_path` under `[general]`; all other keys
keep their defaults.

## `[general]`

| Key | Default | Values |
| :--- | :--- | :--- |
| `db_path` | `/var/lib/sessd/history.db` | path to the SQLite file and its `-wal`/`-shm` sidecars; relative values resolve against the daemon's working directory. |
| `socket_path` | `/run/sessd/io.sessd` | path to the Varlink UNIX socket; relative values resolve against the daemon's working directory. |
| `log_level` | `info` | `error`, `warn`, `info`, `debug`. |
| `prune_after_days` | `365` | `1` to `36500` days. |
| `live_state` | `auto` | `auto`, `enabled`, `disabled`. |

`live_state` is a startup-only choice:

- `auto` tries systemd-logind and falls back to standalone with a warning.
- `enabled` requires systemd-logind; startup fails if it is unavailable.
- `disabled` uses the PAM read model and PID monitoring only.

## `[shadow]`

The legacy compatibility writer is off by default.

| Key | Default | Meaning |
| :--- | :--- | :--- |
| `wtmp` | `false` | append 384-byte login/logout records to `wtmp_path`. |
| `btmp` | `false` | append failed-login records to `btmp_path`. |
| `wtmp_path` | `/var/log/wtmp` | target file for successful sessions. |
| `btmp_path` | `/var/log/btmp` | target file for failed logins. |

The writer never denies a login. A missing or unwritable target logs a warning
and leaves the writer inactive. Timestamps past the unsigned 32-bit range
(2106) are skipped with a warning.

## SIGHUP reload

`SIGHUP` re-reads the configuration without restarting the daemon; the
[`sessd.conf(5)` `SIGHUP` section](../man/sessd.conf.5) is normative for the
reload semantics. With the systemd unit, use:

```sh
sudo systemctl reload sessd
```

The following keys are applied at runtime:

- `log_level`;
- `prune_after_days`;
- `shadow.wtmp`, `shadow.btmp`, `shadow.wtmp_path`, `shadow.btmp_path`.

These keys are restart-only and a changed value is ignored with a warning:

- `db_path`;
- `socket_path`;
- `live_state`.

If the new file cannot be parsed, the daemon keeps the current configuration
and logs the error with the line number. Unknown keys are counted and ignored;
they do not fail startup, but the daemon logs a warning after logging is
initialized. A failure to apply a shadow or log change keeps the previous
value.

## Validation and startup

An invalid value in the file used at startup is a usage error: `db_path` or
`socket_path` too long, an unknown `log_level`, `prune_after_days` outside
`1..36500`, an unknown `live_state`, or a non-boolean shadow flag. Invalid
configuration is not silently replaced by defaults.

The daemon applies `umask(0077)` before opening the database. The database and
its sidecars are forced to `0600`; the socket directory is `0755` and the
socket is `0666` so local clients can connect. See
[../security.md](../security.md).
