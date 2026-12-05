<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# sessd -- Void Linux package

## Source tarball

Build from this tree. Do not download a release tarball.

```sh
tools/dev/make-dist.sh build-dist
```

The script reads the version from `meson.build` and uses `git archive`, so the
tarball is local and changes with the tree. Place it at
`hostdir/sources/sessd-0.1.0/`; xbps-src does not look in parent directory.
The `checksum` in the template is an all-zero placeholder; regenerate it from
the built tarball before a real build, or xbps rejects the file:

```sh
mkdir -p void-packages/hostdir/sources/sessd-0.1.0
cp build-dist/sessd-0.1.0.tar.gz void-packages/hostdir/sources/sessd-0.1.0/
git clone --depth=1 https://github.com/void-linux/void-packages
cp -r packaging/void/srcpkgs/sessd void-packages/srcpkgs/
for p in sessd-pam sessd-clients sessd-tools; do
    ln -s sessd "void-packages/srcpkgs/$p"
done
```

`version` and `revision` stay separate: xbps-src rejects a dash in `version`,
and a packaging-only change bumps only `revision`.

## Build

The template disables systemd and audit, and enables PAM:

```sh
meson setup build --prefix=/usr -Dsystemd=disabled \
  -Dpam=enabled -Daudit=disabled -Dtests=false
meson compile -C build
```

Run it through `./xbps-src pkg sessd` in `void-packages/`. xbps-src must run on
a Void host (or the official Void container) as an unprivileged user; the build
needs a privileged container for `xbps-uchroot`. Build deps: `pkgconf`,
`sqlite-devel`, `jansson-devel`, `pam-devel`, `linux-headers`. See `template`
for the exact list.

## Install

```sh
sudo xbps-install -R hostdir/binpkgs sessd sessd-pam sessd-clients sessd-tools
```

Install into a staging dir with `DESTDIR`. The subpackages are:

| Package | Content |
| --- | --- |
| `sessd` | daemon, runit service, config, man5/man8 |
| `sessd-pam` | `pam_sessd.so`, `README.pam`, example PAM service, man8 |
| `sessd-clients` | `last2`, `who2`, `lastlog2`, `lastb2`, man1 |
| `sessd-tools` | `sessd-migrate`, `sessd-inspect`, man8 |

Only the `sessd` package owns `/etc/sessd/sessd.conf.example` and the AppArmor
profile. Each subpackage needs a `srcpkgs/<subpkg> -> sessd` symlink. The
template use explicit `mv` operations because this xbps-src version's `vmove`
moves the containing directory when given a file path.

`conf_files` lists `/etc/sessd/sessd.conf` and `/etc/pam.d/sessd-example`, so
both survive upgrades. The `system_accounts` trigger creates the `sessd`
account and adds it to group `utmp` at configure time; `pre_install` must not
run `useradd` on the build host. `make_dirs` sets the state paths:

| Path | Mode / owner | Purpose |
| --- | --- | --- |
| `/etc/sessd/sessd.conf` | 0644 root:root | configuration |
| `/var/lib/sessd` | 0700 sessd:sessd | state and history.db |
| `/var/lib/sessd/spool` | 2770 root:sessd | PAM fallback spool |
| `/run/sessd` | 0755 sessd:sessd | runtime socket |

The setgid bit on the spool keeps new files group-writable. The daemon runs as
`sessd:sessd` and refuses to run as root.

## Config

`/etc/sessd/sessd.conf`. Marked as a conf file so local edits survive upgrades.
Ship `sessd.conf.example` in the `sessd` package only.

## Service

Service manager: runit. The service is not enabled automatically.

```sh
sudo ln -s /etc/sv/sessd /var/service/sessd
sudo sv start sessd
```

The run script recreates the state dirs at start, then starts the daemon as
`sessd:sessd` through `setpriv`: it clears the bounding set, grants only
`CAP_NET_ADMIN` and `CAP_SYS_PTRACE` as inherited and ambient capabilities,
and sets `no-new-privs`. `OPTS` is split into arguments on purpose, so a user
can override the config path in `conf`. `finish` removes the Varlink socket
`/run/sessd/io.sessd`. Service files live in `srcpkgs/sessd/files/sessd/`.

## PAM (opt-in)

No package edits a PAM stack. Installing the module changes nothing until the
session hook is added by hand as described in
`/usr/share/doc/sessd-pam/README.pam`. `/etc/pam.d/sessd-example` is an inactive
template; it takes effect only when a service of that name uses it. The authfail
hook is optional and documented there.

## Removal

```sh
sudo xbps-remove -R sessd sessd-pam sessd-clients sessd-tools
```

Stop the service first if the package manager does not do it. The `REMOVE` script
clears `/var/lib/sessd` and `/run/sessd` on final removal only. Upgrades keep
state: the history database is user data that must survive a version bump.

## Notes

- `checksum` is an all-zero placeholder until regenerated from the tarball.
- `vsv sessd` registers the runit service; the generated `log` directory is
  dropped from the staged tree.
- aarch64: build on an aarch64 host or in a container. A cross-build is a
  validation gate only; see `cross-aarch64.md`.
