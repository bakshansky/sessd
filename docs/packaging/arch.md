<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# sessd -- Arch Linux package

## Source tarball

Build from this tree as described in [source tarball](conventions.md#source-tarball).

```sh
tools/dev/make-dist.sh build-dist
cp build-dist/sessd-0.1.0.tar.gz packaging/arch/
```

`sha256sums=('SKIP')` in the `PKGBUILD` is intentional: a digest pinned to a
published release do not match a tarball built from the working tree.
Regenerate it from the built tarball before a real build, or pacman rejects
the file.

## Build

The `PKGBUILD` enables systemd, PAM and audit. Keep `-Dtests=false`:

```sh
meson setup build --prefix=/usr --sbindir=/usr/bin --buildtype=release \
  -Dsystemd=enabled -Dpam=enabled -Daudit=enabled -Dtests=false
meson compile -C build
```

Run it through `makepkg -si` in `packaging/arch/`. `makepkg` must run as an
unprivileged user; installing needs root. Build deps: `meson`, `ninja`, `gcc`,
`pkgconf`, `sqlite`, `jansson`, `pam`, `systemd`, `audit`, `doxygen`, `python`.
See `PKGBUILD` for exact list.

## Install

```sh
makepkg -si
```

The binary packages follow [binary packages](conventions.md#binary-packages). In
this split util-linux already owns `/usr/bin/lastlog2`, so the client is
installed as `sessd-lastlog2`, with its man page renamed to match.

Ownership of the example config and AppArmor profile follows
[ownership of example config and profile](conventions.md#ownership-of-example-config-and-profile);
the other stages remove both to avoid a file conflict.

The install script creates the `sessd` account and group and sets the paths in
[installed paths and modes](conventions.md#installed-paths-and-modes).

See [service account](conventions.md#service-account) for the rule that the
daemon refuses to run as root and needs Linux >= 6.5 (`SO_PEERPIDFD`) with no
capabilities.

## Config

`/etc/sessd/sessd.conf`. It is a backup file, so local edits survive upgrades.

## Service

Service manager: systemd. The service is not enabled automatically.

```sh
sudo systemctl enable --now sessd
```

The daemon runs as `sessd:sessd` with no Linux capabilities on Linux >= 6.5
(`SO_PEERPIDFD`).

## PAM (opt-in)

See [PAM stacks](conventions.md#pam-stacks). Dropping a hook into
`/etc/pam.d/system-auth` would affect every service, not just the one you care
about. Installing the module changes nothing until you add a line to the
desired service, for example `/etc/pam.d/sshd` or `/etc/pam.d/system-login`:

```
session optional pam_sessd.so
```

`/etc/pam.d/sessd-example` is an inactive template; see
[pam.md](../usage/pam.md). `README.pam` ships in `libpam-sessd`; the authfail
hook is optional and documented there.

## Removal

```sh
sudo pacman -Rns sessd libpam-sessd sessd-clients sessd-tools
```

See [Removal and upgrades](conventions.md#removal-and-upgrades). `pre_remove`
stops and disables `sessd.service`; `post_remove` reloads systemd and deletes
`/var/lib/sessd` and `/run/sessd` on final removal only.

## Notes

- `sha256sums` is `SKIP` until a real digest from the built tarball is set.
- aarch64: build on an aarch64 host or in a container. See
  [aarch64](conventions.md#aarch64) and [cross-aarch64.md](cross-aarch64.md).
