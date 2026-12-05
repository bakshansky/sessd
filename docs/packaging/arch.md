<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# sessd -- Arch Linux package

## Source tarball

Build from this tree. Do not download a release tarball.

```sh
tools/dev/make-dist.sh build-dist
cp build-dist/sessd-0.1.0.tar.gz packaging/arch/
```

The script reads the version from `meson.build` and uses `git archive`, so the
tarball is local and changes with the tree. `sha256sums=('SKIP')` in the
`PKGBUILD` is intentional: a digest pinned to a published release do not
match a tarball built from the working tree. Regenerate it from the built
tarball before a real build, or pacman rejects the file.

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

Install into a staging dir with `DESTDIR`. The split packages are:

| Package | Content |
| --- | --- |
| `sessd` | daemon, systemd unit, sysusers/tmpfiles, config, man5/man8, AppArmor profile |
| `libpam-sessd` | `pam_sessd.so`, `README.pam`, example PAM service, man8 |
| `sessd-clients` | `last2`, `who2`, `sessd-lastlog2`, `lastb2`, man1 |
| `sessd-tools` | `sessd-migrate`, `sessd-inspect`, man8 |

Only the `sessd` package owns `/etc/sessd/sessd.conf.example` and the AppArmor
profile at `/etc/apparmor.d/usr.sbin.sessd`. The other stages remove them to
avoid a file conflict. util-linux already owns `/usr/bin/lastlog2`, so the
client is installed as `sessd-lastlog2`, with its man page renamed to match.

The install script creates the `sessd` account and group, plus these paths:

| Path | Mode / owner | Purpose |
| --- | --- | --- |
| `/etc/sessd/sessd.conf` | 0644 root:root | configuration |
| `/var/lib/sessd` | 0700 sessd:sessd | state and history.db |
| `/var/lib/sessd/spool` | 2770 root:sessd | PAM fallback spool |
| `/run/sessd` | 0755 sessd:sessd | runtime socket |

Join `sessd` to group `utmp` when that group exists, for the optional wtmp/btmp
writer. The daemon runs as `sessd:sessd` and refuses to run as root.

## Config

`/etc/sessd/sessd.conf`. It is a backup file, so local edits survive upgrades.
Ship `sessd.conf.example` in the `sessd` package only.

## Service

Service manager: systemd. The service is not enabled automatically.

```sh
sudo systemctl enable --now sessd
```

The daemon needs `CAP_NET_ADMIN` and `CAP_SYS_PTRACE`.

## PAM (opt-in)

No package edits a PAM stack: dropping a hook into `/etc/pam.d/system-auth`
would affect every service, not just the one you care about. Installing the
module changes nothing until you add a line to the desired service, for example
`/etc/pam.d/sshd` or `/etc/pam.d/system-login`:

```
session optional pam_sessd.so
```

`/etc/pam.d/sessd-example` is an inactive template; it takes effect only when
a service of that name uses it. See `README.pam` shipped in `libpam-sessd`;
the authfail hook is optional and documented there.

## Removal

```sh
sudo pacman -Rns sessd libpam-sessd sessd-clients sessd-tools
```

Stop the service first if the package manager does not do it. `pre_remove`
stops and disables `sessd.service`; `post_remove` reloads systemd and deletes
`/var/lib/sessd` and `/run/sessd` on final removal only. Upgrades keep state:
the history database is user data.

## Notes

- `sha256sums` is `SKIP` until a real digest from the built tarball is set.
- The AppArmor profile and the example config come only from `sessd`; the other
  packages drop both from their stages.
- aarch64: build on an aarch64 host or in a container. A cross-build is a
  validation gate only; see `cross-aarch64.md`.
