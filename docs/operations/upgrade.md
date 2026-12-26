<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Upgrade

Upgrade the packages and restart the daemon. The SQLite schema is checked on
open; a new database is initialized at version 1, and a newer version is
rejected. State in `/var/lib/sessd` is preserved by the packages. Version 0.1.0
uses the zero-capability `SO_PEERPIDFD` architecture and no longer writes
wtmp/btmp/lastlog; existing SQLite history and the PAM spool need no conversion.

## Before upgrading

Take consistent backup while the daemon is stopped, or use SQLite's online
backup API:

```sh
sudo systemctl stop sessd
sudo cp -a /var/lib/sessd/history.db \
           /var/lib/sessd/history.db-wal \
           /var/lib/sessd/history.db-shm /path/to/backup/
sudo systemctl start sessd
```

If a hot copy is required, use `sqlite3 /var/lib/sessd/history.db ".backup
'/path/to/backup.db'"`; do not copy only the main file while the WAL is active.

The PAM module and daemon exchange an exact `api_version`. Upgrade
`libpam-sessd`/`sessd-pam` and the daemon together. A mismatch is safe: PAM
keeps events in the spool instead of sending an incompatible request, but new
sessions are not recorded until both sides match.

## Distribution commands

Debian/Ubuntu:

```sh
sudo apt update
sudo apt install --only-upgrade sessd libpam-sessd sessd-clients sessd-tools
```

Fedora, Rocky Linux, openSUSE:

```sh
sudo dnf upgrade sessd libpam-sessd sessd-clients sessd-tools
# or
sudo zypper update sessd libpam-sessd sessd-clients sessd-tools
```

Arch Linux:

```sh
sudo pacman -U ./sessd-*.pkg.tar.zst ./libpam-sessd-*.pkg.tar.zst \
    ./sessd-clients-*.pkg.tar.zst ./sessd-tools-*.pkg.tar.zst
```

Alpine:

```sh
sudo apk upgrade sessd sessd-pam sessd-clients sessd-tools
```

Void Linux:

```sh
sudo xbps-install -Su sessd sessd-pam sessd-clients sessd-tools
```

Gentoo:

```sh
sudo emerge -u sys-apps/sessd
```

Slackware:

```sh
sudo upgradepkg /var/tmp/sessd-0.1.0-x86_64-1_sessd.txz
```

## After upgrading

Restart the daemon with the command for the init system in use; see
[Service management](service.md) for the systemd, OpenRC, runit, and Slackware
restart commands. Then verify:

```sh
sessd --version
sessd-inspect --stats
who2
last2 -n 5
```

The daemon requires Linux >= 6.5 for `SO_PEERPIDFD` and runs as `sessd:sessd`
with zero Linux capabilities (`CapInh=CapPrm=CapEff=CapBnd=CapAmb=0`,
`NoNewPrivs=1`). The service manager or init script clears the bounding set and
sets no-new-privs; no `AmbientCapabilities`, `capsh --addamb`, or
`setpriv --inh-caps`/`--ambient-caps` are needed. If an older service unit or
script still grants capabilities, update it before starting the new daemon,
which fails closed on any capability bit.

SQLite is the sole authoritative runtime store. sessd does not write
wtmp/btmp/lastlog; PAM and native tools already write wtmp. Historical files
remain readable offline with `last2 -f`/`lastb2 -f` and importable with
`sessd-migrate`; there is no `--from-sessd-v1` conversion step.

The packages treat `/etc/sessd/sessd.conf` as a configuration file: Debian
marks it conffile, RPM uses `%config(noreplace)`, Void lists it in `conf_files`,
Arch uses `backup=()`, and Gentoo protects it. Alpine has no `backup=` entry,
so a new default replaces the local file. Compare the packaged default with
the local file after upgrade; remove any obsolete `[shadow]` section and its
four keys, which are ignored with a warning.

## Schema and state

The daemon initializes an empty database at schema version 1 and accepts that
version on later starts. A newer schema version is rejected with `-ENOTSUP`,
and startup aborts without modifying the file. The PAM spool is not discarded
on upgrade; pending events are replayed by the new daemon.

The packages do not delete `/var/lib/sessd` on upgrade. Removal behavior
differs by distribution:

- Debian: `remove` stops the service and clears the spool; `purge` removes state
  and the `sessd` account.
- RPM (`%postun`) and Void (`REMOVE`) and Gentoo (final unmerge): stop the unit
  and clear state on final removal.
- Alpine: `pre-deinstall` stops the service; `post-deinstall` removes state.
- Arch: `pre_remove` disables the service; `post_remove` clears state.
- Slackware: no removal hook -- stop the service, `removepkg`, and delete
  `/var/lib/sessd` and `/run/sessd` manually.

See the package-specific pages under `docs/packaging/` before removing
packages.

## Rollback

There is no in-place downgrade of the database. To roll back:

1. Stop the daemon.
2. Restore the database backup and its `-wal`/`-shm`.
3. Install the previous package version.
4. Start the daemon and verify with `sessd-inspect --stats` and `last2`.
