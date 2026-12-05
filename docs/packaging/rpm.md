<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# sessd -- RPM package

## Source tarball

Build from this tree. Do not download a release tarball.

```sh
tools/dev/make-dist.sh build-dist
# Place sessd-0.1.0.tar.gz in SOURCES/
rpmbuild -ba packaging/rpm/sessd.spec
```

The script reads the version from `meson.build` and uses `git archive`, so the
tarball is local and changes with the tree. The spec sets
`%global project_version 0.1.0` from that version. `Source1-3` (`sessd.conf`,
`README.pam`, `sessd-example`) are not separate files in `SOURCES/`: `%prep`
copies them out of the unpacked tarball
(`config/sessd.conf`, `contrib/pam/README.pam`, `contrib/pam/sessd-example`),
so they stay in sync with the release.

## Build

The spec enables systemd, PAM and audit explicitly, so the build does not
depend on host headers. Keep `-Dtests=false`:

```sh
meson setup build --prefix=/usr -Dsystemd=enabled \
  -Dpam=enabled -Daudit=enabled -Dtests=false
meson compile -C build
```

Run it through `rpmbuild -ba packaging/rpm/sessd.spec`. BuildRequires are
`gcc`, `libaudit-devel`, `meson`, `ninja` (`ninja-build` on Fedora/Rocky),
`pkgconfig(sqlite3)`, `pkgconfig(jansson)`, `pam-devel`,
`pkgconfig(libsystemd)`, and `systemd-rpm-macros`. See `sessd.spec` for the
exact list.

## Install

```sh
sudo dnf install sessd libpam-sessd sessd-clients sessd-tools
# or: sudo zypper install sessd libpam-sessd sessd-clients sessd-tools
```

Install into a staging dir with `DESTDIR`. The binary packages are:

| Package | Content |
| --- | --- |
| `sessd` | daemon, `sessd.service`, sysusers/tmpfiles, config, man5/man8, AppArmor profile |
| `libpam-sessd` | `pam_sessd.so`, `README.pam`, example PAM service, man8 |
| `sessd-clients` | `last2`, `who2`, `lastlog2`, `lastb2`, man1 |
| `sessd-tools` | `sessd-migrate`, `sessd-inspect`, man8 |

Only the `sessd` package owns `/etc/sessd/sessd.conf.example` and the AppArmor
profile. All four packages carry `%license LICENSE-MIT LICENSE-APACHE`
(MIT OR Apache-2.0). `%pre` creates the `sessd` group and account; `%post`
applies sysusers/tmpfiles and sets these paths:

| Path | Mode / owner | Purpose |
| --- | --- | --- |
| `/etc/sessd/sessd.conf` | 0644 root:root | configuration |
| `/var/lib/sessd` | 0700 sessd:sessd | state and history.db |
| `/var/lib/sessd/spool` | 2770 root:sessd | PAM fallback spool |
| `/run/sessd` | 0755 sessd:sessd | runtime socket |
| `/etc/apparmor.d/usr.sbin.sessd` | 0644 root:root | AppArmor profile |

Join `sessd` to group `utmp` when that group exists, for the optional wtmp/btmp
writer. The daemon runs as `sessd:sessd` and refuses to run as root.

## Config

`/etc/sessd/sessd.conf`. Marked as `%config(noreplace)` so local edits survive
upgrades. Ship `sessd.conf.example` in the `sessd` package only.

## Service

Service manager: systemd. `%systemd_post` registers `sessd.service`. The
service is not enabled automatically.

```sh
sudo systemctl enable --now sessd
```

The unit runs as `sessd:sessd` with `CAP_NET_ADMIN` and `CAP_SYS_PTRACE`. See
[../security.md](../security.md) for the sandbox.

## PAM (opt-in)

No package edits a PAM stack. Installing `libpam-sessd` changes nothing until
the session hook is added to the service you want to record, for example
`/etc/pam.d/sshd` or an authselect profile:

```
session optional pam_sessd.so
```

Do not edit `/etc/pam.d/system-auth` directly. `/etc/pam.d/sessd-example` is an
inactive template; it takes effect only when a service of that name uses it.
The authfail hook is optional and documented in `README.pam`; publickey
failures do not reach PAM. See [../usage/pam.md](../usage/pam.md).

## Removal

```sh
sudo dnf remove sessd libpam-sessd sessd-clients sessd-tools
# or: sudo zypper remove sessd libpam-sessd sessd-clients sessd-tools
```

Stop the service first if the package manager does not do it. `%systemd_preun`
stops the unit; `%postun` clears state on final removal only. Upgrades keep
state: the history database is user data.

## Notes

- `%prep` copies `sessd.conf`, `README.pam` and `sessd-example` out of the
  tarball so they stay in sync with the release.
- `%changelog` starts at the upstream 0.1.0 release; packaging-only changes
  bump the `Release` field.
- aarch64: build on an aarch64 host or in a container, or use
  `rpmbuild --target aarch64` with the cross toolchain. See
  [cross-aarch64.md](cross-aarch64.md).
