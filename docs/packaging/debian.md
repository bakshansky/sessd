<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# sessd -- Debian and Ubuntu package

## Source tarball

Build from this tree. Do not download a release tarball.

```sh
rm -rf build-dist
tools/dev/make-dist.sh build-dist
dpkg-buildpackage -us -uc -b
```

The script reads the version from `meson.build` and uses `git archive`, so the
tarball is local and changes with the tree. Run `dpkg-buildpackage` from the
repository root, where the `debian` symlink resides. The build enables
`-Daudit=enabled`, so `libaudit-dev` is a required build dependency; it is
listed in `debian/control`.

## Build

`debian/rules` uses `dh` with the Meson build system. It selects systemd
automatically and enables PAM and audit. Keep `-Dtests=false`:

```sh
meson setup build --prefix=/usr -Dsystemd=auto \
  -Dpam=enabled -Daudit=enabled -Dtests=false \
  -Dpamdir=/usr/lib/$(dpkg-architecture -qDEB_HOST_MULTIARCH)/security
meson compile -C build
```

Run it through `dpkg-buildpackage` from the repository root. Build deps are
listed in `debian/control`: `debhelper-compat`, `meson`, `ninja-build`,
`pkg-config`, `libsqlite3-dev`, `libjansson-dev`, `libpam0g-dev`,
`libaudit-dev`, `libsystemd-dev`. See `debian/control` for the exact list.

## Install

```sh
sudo apt install ./sessd_*.deb ./libpam-sessd_*.deb \
    ./sessd-clients_*.deb ./sessd-tools_*.deb
```

Install into a staging dir with `DESTDIR`. The binary packages are:

| Package | Content |
| --- | --- |
| `sessd` | daemon, systemd unit, sysusers/tmpfiles, config, man5/man8, AppArmor profile |
| `libpam-sessd` | `pam_sessd.so`, `README.pam`, pam-auth-update profile, example PAM service, man8 |
| `sessd-clients` | `last2`, `who2`, `lastlog2`, `lastb2`, man1 |
| `sessd-tools` | `sessd-migrate`, `sessd-inspect`, man8 |

Only the `sessd` package owns `/etc/sessd/sessd.conf.example` and the AppArmor
profile. The PAM docs and example ship in `libpam-sessd`, not in the daemon:
most users install only `sessd`, and a README about a module they do not have
would just confuse them. The Meson copy of the systemd unit is dropped so
`dh_installsystemd` can place it at the path used by the target release
(`/lib` on Debian 12, `/usr/lib` on newer ones).

The postinst creates the `sessd` account via `systemd-sysusers`, with an
`adduser` fallback for non-systemd installs, and sets these paths:

| Path | Mode / owner | Purpose |
| --- | --- | --- |
| `/etc/sessd/sessd.conf` | 0644 root:root | configuration |
| `/var/lib/sessd` | 0700 sessd:sessd | state and history.db |
| `/var/lib/sessd/spool` | 2770 root:sessd | PAM fallback spool |
| `/run/sessd` | 0755 sessd:sessd | runtime socket |

The postinst also resets `history.db`, WAL and SHM to `sessd:sessd` with mode
`0600` to fix root-owned files left by older installs. Join `sessd` to group
`utmp` when that group exists, for the optional wtmp/btmp writer. The daemon
runs as `sessd:sessd` and refuses to run as root.

## Config

`/etc/sessd/sessd.conf`. Marked as a config / noreplace file so local edits
survive upgrades. Ship `sessd.conf.example` in the `sessd` package only.

## Service

Service manager: systemd. The service is not enabled automatically.

```sh
sudo systemctl enable --now sessd
```

The unit runs as `sessd:sessd` with `CAP_NET_ADMIN` and `CAP_SYS_PTRACE`. See
[../security.md](../security.md) for the sandbox.

## PAM (opt-in)

The `pam-auth-update` profile adds `session optional pam_sessd.so`; it never
denies a login. Installing the module changes nothing until the profile is
enabled, for example with `sudo pam-auth-update`. The authfail hook is opt-in.
See [../usage/pam.md](../usage/pam.md). `/etc/pam.d/sessd-example` is an
inactive template.

## Removal

```sh
sudo apt remove sessd libpam-sessd sessd-clients sessd-tools
sudo apt purge sessd libpam-sessd sessd-clients sessd-tools
```

Stop the service first if the package manager does not do it. `remove` stops
the service and clears the spool; `purge` removes state and the `sessd` account.
Upgrades keep state: the history database is user data. Clear
`/var/lib/sessd` and `/run/sessd` on final purge only.

## Notes

- `debian/copyright` records the dual license, MIT OR Apache-2.0. The full texts
  are in upstream `LICENSE-MIT` and `LICENSE-APACHE`; `NOTICE` holds the
  attribution. Apache-2.0 users can also read the text under
  `/usr/share/common-licenses/Apache-2.0`.
- aarch64: build on an aarch64 host or in a container, or use the
  distribution's cross-building infrastructure. A cross-build is a validation
  gate only; see [cross-aarch64.md](cross-aarch64.md).
