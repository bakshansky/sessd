<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# sessd -- Alpine Linux package

## Source tarball

Build from this tree. Do not download a release tarball.

```sh
tools/dev/make-dist.sh build-dist
cp build-dist/sessd-0.1.0.tar.gz packaging/alpine/
```

The script reads the version from `meson.build` and uses `git archive`, so the
tarball is local and changes with the tree. `sha512sums="SKIP ..."` in the
`APKBUILD` is intentional: a locally made tarball cannot match a digest pinned
for a release. Run `abuild checksum` from the built tarball before a real
build, or apk rejects the file.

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

Install into a staging dir with `DESTDIR`. The subpackages are:

| Package | Content |
| --- | --- |
| `sessd` | daemon, OpenRC script, config |
| `sessd-pam` | `pam_sessd.so`, `README.pam`, example PAM service |
| `sessd-clients` | `last2`, `who2`, `lastlog2`, `lastb2`, man1 |
| `sessd-tools` | `sessd-migrate`, `sessd-inspect`, man8 |
| `sessd-doc` | man pages |

Only the `sessd` package owns `/etc/sessd/sessd.conf.example` and the AppArmor
profile. The systemd, tmpfiles and sysusers trees are dropped: Alpine uses
OpenRC, and two supervisors would fight over the daemon.

The pre-install script creates the `sessd` account and group, plus these paths:

| Path | Mode / owner | Purpose |
| --- | --- | --- |
| `/etc/sessd/sessd.conf` | 0644 root:root | configuration |
| `/var/lib/sessd` | 0700 sessd:sessd | state and history.db |
| `/var/lib/sessd/spool` | 2770 root:sessd | PAM fallback spool |
| `/run/sessd` | 0755 sessd:sessd | runtime socket |

Join `sessd` to group `utmp` when that group exists, for the optional wtmp/btmp
writer. The daemon runs as `sessd:sessd` and refuses to run as root. The spool
is written by root and read as group `sessd`.

## Config

`/etc/sessd/sessd.conf`. Ship `sessd.conf.example` in the `sessd` package only.

## Service

Service manager: OpenRC. The service is not enabled automatically.

```sh
sudo rc-update add sessd default && sudo rc-service sessd start
```

The daemon needs `CAP_NET_ADMIN` and `CAP_SYS_PTRACE`.

## PAM (opt-in)

No package edits a PAM stack: an apk install would overwrite local edits and
break other services. Installing the module changes nothing until the session
hook is added by hand, as described in `/usr/share/doc/sessd-pam/README.pam`:

```
session optional pam_sessd.so
```

`/etc/pam.d/sessd-example` is an inactive template; it takes effect only when
a service of that name uses it. The authfail hook is optional and documented in
`README.pam`. BusyBox `login`, `su` and `crond` do not call PAM, so the hook
applies only to PAM-aware services.

## Removal

```sh
sudo apk del sessd sessd-pam sessd-clients sessd-tools sessd-doc
```

Stop the service first if the package manager does not do it. Pre- and
post-deinstall scripts clear `/var/lib/sessd` and `/run/sessd` on final removal
only. Upgrades keep state: the history database is user data.

## Notes

- `sha512sums` is `SKIP` until regenerated with `abuild checksum`.
- Man pages are gzipped by the `package()` function; `sessd-doc` owns them.
- aarch64: build on an aarch64 host or in a container. A cross-build is a
  validation gate only; see `cross-aarch64.md`.
