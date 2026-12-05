<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# sessd -- Gentoo package

## Source tarball

Build from this tree. Do not download a release tarball.

```sh
tools/dev/make-dist.sh build-dist
cp build-dist/sessd-0.1.0.tar.gz /var/cache/distfiles/
```

The script reads the version from `meson.build` and uses `git archive`, so the
tarball is local and changes with the tree. `SRC_URI` is a local filename, so
Portage cannot fetch it; place it in distfiles by hand. The shipped `Manifest`
holds zero placeholder checksums. Regenerate it from a real tarball with
`ebuild sessd-0.1.0.ebuild manifest`, or Portage reject distfile as
corrupted.

## Build

The ebuild maps `pam` and `systemd` USE flags onto the project options and
disables audit:

```sh
meson setup build --prefix=/usr \
  -Dpam=<enabled|disabled> -Dsystemd=<enabled|disabled> \
  -Daudit=disabled -Dtests=false
meson compile -C build
```

Run it through `emerge` in the overlay. Link the overlay into Portage and allow
the `~amd64` keyword first:

```sh
ln -s /path/to/sessd/packaging/gentoo /var/db/repos/local
cat >/etc/portage/repos.conf/local.conf <<'CONF'
[local]
location = /var/db/repos/local
masters = gentoo
auto-sync = no
CONF
mkdir -p /etc/portage/package.accept_keywords
echo 'sys-apps/sessd ~amd64' >>/etc/portage/package.accept_keywords/sessd

sudo USE='pam -systemd' emerge --ask sys-apps/sessd   # OpenRC
sudo USE='pam systemd' emerge --ask sys-apps/sessd    # systemd
```

Build deps: `virtual/pkgconfig`, plus `dev-db/sqlite:3`, `dev-libs/jansson`,
`sys-libs/pam` when `pam` is set, `sys-apps/systemd` when `systemd` is set, and
`acct-group/sessd` / `acct-user/sessd` otherwise. See the ebuild for the exact
list.

## Install

```sh
sudo USE='pam -systemd' emerge --ask sys-apps/sessd
```

Install into a staging dir with `DESTDIR`. The ebuild installs from a single
`sys-apps/sessd` package; the binary set depends on the USE flags:

| Package | Content |
| --- | --- |
| `sys-apps/sessd` | daemon, config, man5/man8, clients, tools; OpenRC script or systemd unit |

Only this package owns `/etc/sessd/sessd.conf.example` and the AppArmor
profile, so no two stages fight over them. With `-systemd` the ebuild depend
on `acct-group/sessd` and `acct-user/sessd` and installs the OpenRC script; with
`systemd` it installs the systemd unit and applies sysusers/tmpfiles.

The ebuild owns these paths directly:

| Path | Mode / owner | Purpose |
| --- | --- | --- |
| `/etc/sessd/sessd.conf` | 0644 root:root | configuration |
| `/var/lib/sessd` | 0700 sessd:sessd | state and history.db |
| `/var/lib/sessd/spool` | 2770 root:sessd | PAM fallback spool |
| `/run/sessd` | 0755 sessd:sessd | runtime socket |

Join `sessd` to group `utmp` when that group exists, for the optional wtmp/btmp
writer. The daemon runs as `sessd:sessd` and refuses to run as root.

## Config

`/etc/sessd/sessd.conf`. Keep local edits; the ebuild does not overwrite an
existing config. Ship `sessd.conf.example` in the `sessd` package only.

## Service

Service manager: OpenRC or systemd, selected by the `systemd` USE flag. The
service is not enabled automatically.

```sh
sudo rc-update add sessd default && sudo rc-service sessd start   # OpenRC
sudo systemctl enable --now sessd                                 # systemd
```

The daemon needs `CAP_NET_ADMIN` and `CAP_SYS_PTRACE`.

## PAM (opt-in)

No package edits a PAM stack. Installing with `USE=pam` changes nothing until
the session hook is added by hand. See `/usr/share/doc/sessd-0.1.0/README.pam`
and the inactive `/etc/pam.d/sessd-example`; it takes effect only when a
service of that name uses it. The authfail hook is optional and documented in
`README.pam`.

## Removal

```sh
sudo emerge --unmerge sys-apps/sessd
```

Stop the service first if the package manager does not do it. `pkg_prerm`
stops the service, so the process is gone before its files are pulled from
under it. `pkg_postrm` clears `/var/lib/sessd` and `/run/sessd` on final unmerge
only; a version upgrade keeps state, because the history database is user data.

## Notes

- The ebuild declares `LICENSE="MIT"` because Gentoo's `LICENSE` field cannot
  express `MIT OR Apache-2.0`. Do not list both; that becomes an AND requirement.
- The shipped `Manifest` holds zero checksums until regenerated.
- aarch64: build on an aarch64 host or in a container. A cross-build is a
  validation gate only; see `cross-aarch64.md`.
