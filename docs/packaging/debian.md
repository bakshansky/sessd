<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# sessd -- Debian and Ubuntu package

## Source tarball

Build from this tree as described in [source tarball](conventions.md#source-tarball).

```sh
rm -rf build-dist
tools/dev/make-dist.sh build-dist
dpkg-buildpackage -us -uc -b
```

Run `dpkg-buildpackage` from the repository root, where the `debian` symlink
resides. The build enables `-Daudit=enabled`, so `libaudit-dev` is a required
build dependency; it is listed in `debian/control`.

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

The binary packages follow [binary packages](conventions.md#binary-packages). The
PAM docs and example ship in `libpam-sessd`, not in the daemon: most users
install only `sessd`, and a README about a module they do not have would just
confuse them. The Meson copy of the systemd unit is dropped so
`dh_installsystemd` can place it at the path used by the target release
(`/lib` on Debian 12, `/usr/lib` on newer ones).

Ownership of the example config and AppArmor profile follows
[ownership of example config and profile](conventions.md#ownership-of-example-config-and-profile).

The postinst creates the `sessd` account via `systemd-sysusers`, with an
`adduser` fallback for non-systemd installs. Installed paths and modes follow
[installed paths and modes](conventions.md#installed-paths-and-modes).

The postinst also resets `history.db`, WAL and SHM to `sessd:sessd` with mode
`0600` to fix root-owned files left by older installs. See
[service account](conventions.md#service-account) for the rule that the daemon
refuses to run as root and needs Linux >= 6.5 (`SO_PEERPIDFD`) with no
capabilities.

## Config

`/etc/sessd/sessd.conf`. Marked as a config / noreplace file so local edits
survive upgrades.

## Service

Service manager: systemd. The service is not enabled automatically.

```sh
sudo systemctl enable --now sessd
```

The unit runs as `sessd:sessd` with no Linux capabilities on Linux >= 6.5
(`SO_PEERPIDFD`). See [../security.md](../security.md) for the sandbox.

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

See [Removal and upgrades](conventions.md#removal-and-upgrades). `remove` stops
the service and clears the spool; `purge` removes state and the `sessd` account.
Clear `/var/lib/sessd` and `/run/sessd` on final purge only.

## Notes

- `debian/copyright` records the dual license, MIT OR Apache-2.0. The full texts
  are in upstream `LICENSE-MIT` and `LICENSE-APACHE`; `NOTICE` holds the
  attribution. Apache-2.0 users can also read the text under
  `/usr/share/common-licenses/Apache-2.0`.
- aarch64: build on an aarch64 host or in a container, or use the
  distribution's cross-building infrastructure. See [aarch64](conventions.md#aarch64)
  and [cross-aarch64.md](cross-aarch64.md).
