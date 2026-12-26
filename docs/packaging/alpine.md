<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# sessd -- Alpine Linux package

## Source tarball

Build from this tree as described in [source tarball](conventions.md#source-tarball).

```sh
tools/dev/make-dist.sh build-dist
cp build-dist/sessd-0.1.0.tar.gz packaging/alpine/
```

`sha512sums="SKIP ..."` in the `APKBUILD` is intentional: a locally made tarball
cannot match a digest pinned for a release. Run `abuild checksum` from the
built tarball before a real build, or apk rejects the file.

## Build

The APKBuild disables systemd and audit, and enables PAM for the subpackage:

```sh
meson setup build --prefix=/usr --buildtype=release \
  -Dsystemd=disabled -Dpam=enabled -Daudit=disabled -Dtests=false
meson compile -C build
```

Run it through `abuild -r` in `packaging/alpine/`. `abuild` runs unprivileged
with `alpine-sdk` installed; installing the APKs needs root. Build deps:
`meson`, `ninja`, `gcc`, `musl-dev`, `sqlite-dev`, `jansson-dev`,
`linux-pam-dev`, `linux-headers`. See `APKBUILD` for the exact list.

## Install

```sh
abuild -r
```

The subpackages follow [binary packages](conventions.md#binary-packages). Alpine
names the PAM subpackage `sessd-pam`, adds `sessd-doc` for the man pages, and
drops the systemd, tmpfiles and sysusers trees because it uses OpenRC: two
supervisors would fight over the daemon.

Ownership of the example config and AppArmor profile follows
[ownership of example config and profile](conventions.md#ownership-of-example-config-and-profile).

The pre-install script creates the `sessd` account and group and sets the
paths in [installed paths and modes](conventions.md#installed-paths-and-modes).

See [service account](conventions.md#service-account) for the rule that the
daemon refuses to run as root and needs Linux >= 6.5 (`SO_PEERPIDFD`) with no
capabilities. The spool is written by root and read as group `sessd`.

## Config

`/etc/sessd/sessd.conf`.

## Service

Service manager: OpenRC. The service is not enabled automatically.

```sh
sudo rc-update add sessd default && sudo rc-service sessd start
```

The daemon runs as `sessd:sessd` with no Linux capabilities on Linux >= 6.5
(`SO_PEERPIDFD`).

## PAM (opt-in)

See [PAM stacks](conventions.md#pam-stacks). An apk install would overwrite
local edits and break other services. Installing the module changes nothing
until the session hook is added by hand, as described in
`/usr/share/doc/sessd-pam/README.pam`:

```
session optional pam_sessd.so
```

`/etc/pam.d/sessd-example` is an inactive template; see
[pam.md](../usage/pam.md). The authfail hook is optional and documented in
`README.pam`. BusyBox `login`, `su` and `crond` do not call PAM, so the hook
applies only to PAM-aware services.

## Removal

```sh
sudo apk del sessd sessd-pam sessd-clients sessd-tools sessd-doc
```

See [Removal and upgrades](conventions.md#removal-and-upgrades). Pre- and
post-deinstall scripts clear `/var/lib/sessd` and `/run/sessd` on final removal
only.

## Notes

- `sha512sums` is `SKIP` until regenerated with `abuild checksum`.
- Man pages are gzipped by the `package()` function; `sessd-doc` owns them.
- aarch64: build on an aarch64 host or in a container. See
  [aarch64](conventions.md#aarch64) and [cross-aarch64.md](cross-aarch64.md).
