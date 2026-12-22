<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# sessd -- Slackware package

## Source tarball

Build from this tree as described in [source tarball](conventions.md#source-tarball).

```sh
tools/dev/make-dist.sh build-dist
cp build-dist/sessd-0.1.0.tar.gz packaging/slackware/
```

There is no checksum file in this package: the SlackBuild unpacks the local
tarball directly, so no digest is pinned against a published release.

## Build

The SlackBuild targets a stock Slackware 15.0 system: systemd, PAM and audit
are disabled, shadow is enabled. Keep `-Dtests=false`:

```sh
meson setup build --prefix=/usr --libdir=/usr/lib64 --mandir=/usr/man \
  --buildtype=release \
  -Dsystemd=disabled -Dpam=disabled -Dshadow=enabled \
  -Daudit=disabled -Dtests=false
meson compile -C build
```

Run it through `./sessd.SlackBuild` in `packaging/slackware/`. Slackware 15.0
ships Meson 0.59.4, below the project minimum of 0.61.0; install a newer Meson
first with `python3 -m pip install --upgrade meson`, or the script stops at its
version check. Build deps are listed in `slack-required`: binutils, flex,
icu4c, jansson, kernel-headers, meson, ninja, pkg-config, sqlite, util-linux.

## Install

```sh
sudo installpkg /var/tmp/sessd-0.1.0-x86_64-1_sessd.txz
```

`OUTPUT`, `TMP`, `BUILD`, `ARCH` and `TAG` can be overridden in the usual
SlackBuild way. The package is a single `.txz`; it does not use split packages:

| Package | Content |
| --- | --- |
| `sessd` | daemon, `/etc/rc.d/rc.sessd`, config, clients, tools, man pages |

Ownership of the example config and AppArmor profile follows
[ownership of example config and profile](conventions.md#ownership-of-example-config-and-profile),
so there is no other stage to conflict with them. `doinst.sh` creates the
`sessd` account and group and sets the paths in
[installed paths and modes](conventions.md#installed-paths-and-modes).

See [service account](conventions.md#service-account) for the `utmp` group and the
rule that the daemon refuses to run as root.

## Config

`/etc/sessd/sessd.conf`. The SlackBuild ships it as `sessd.conf.new`, and
`doinst.sh` moves it into place only when no local config exists.

## Service

Service manager: rc.sessd. The service is not enabled automatically.

```sh
sudo /etc/rc.d/rc.sessd start
sudo /etc/rc.d/rc.sessd status
```

To start at boot, add `/etc/rc.d/rc.sessd start` to `/etc/rc.d/rc.local`.
`rc.sessd` starts the daemon as `sessd:sessd` through `setpriv` with
`CAP_NET_ADMIN` and `CAP_SYS_PTRACE`; it assume `setpriv` is installed, which
`util-linux` in `slack-required` provides.

## PAM (opt-in)

See [PAM stacks](conventions.md#pam-stacks). The native package installs no PAM
module: to use PAM, build from source with `-Dpam=enabled` and configure the
service as described in [pam.md](../usage/pam.md). The authfail hook is optional
and documented in `README.pam`. Slackware's `login`, `su` and `crond` do not
call PAM.

## Removal

```sh
sudo /etc/rc.d/rc.sessd stop
sudo removepkg sessd
sudo rm -rf /var/lib/sessd /run/sessd
```

See [Removal and upgrades](conventions.md#removal-and-upgrades). Slackware has
no removal hook, so `removepkg` leaves the history database in place. Delete it
yourself only after reviewing `/etc/sessd/sessd.conf`, on final removal.

## Notes

- Slackware 15.0 ships Meson 0.59.4; the build needs >= 0.61.0.
- Man pages go to `/usr/man` and are gzipped by the SlackBuild.
- aarch64: build on an aarch64 host or in a container. See
  [aarch64](conventions.md#aarch64) and [cross-aarch64.md](cross-aarch64.md).
