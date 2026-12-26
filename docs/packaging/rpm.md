<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# sessd -- RPM package

## Source tarball

Build from this tree as described in [source tarball](conventions.md#source-tarball).

```sh
tools/dev/make-dist.sh build-dist
# Place sessd-0.1.0.tar.gz in SOURCES/
rpmbuild -ba packaging/rpm/sessd.spec
```

The spec sets `%global project_version 0.1.0` from that version. `Source1-3`
(`sessd.conf`, `README.pam`, `sessd-example`) are not separate files in
`SOURCES/`: `%prep` copies them out of the unpacked tarball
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

The binary packages follow [binary packages](conventions.md#binary-packages). All
four packages carry `%license LICENSE-MIT LICENSE-APACHE` (MIT OR Apache-2.0).

Ownership of the example config and AppArmor profile follows
[ownership of example config and profile](conventions.md#ownership-of-example-config-and-profile).
`%pre` creates the `sessd` group and account; `%post` applies sysusers/tmpfiles
and sets the paths in [installed paths and modes](conventions.md#installed-paths-and-modes).
RPM additionally ships the AppArmor profile at
`/etc/apparmor.d/usr.sbin.sessd` with mode `0644 root:root`.

See [service account](conventions.md#service-account) for the rule that the
daemon refuses to run as root and needs Linux >= 6.5 (`SO_PEERPIDFD`) with no
capabilities.

## Config

`/etc/sessd/sessd.conf`. Marked as `%config(noreplace)` so local edits survive
upgrades.

## Service

Service manager: systemd. `%systemd_post` registers `sessd.service`. The
service is not enabled automatically.

```sh
sudo systemctl enable --now sessd
```

The unit runs as `sessd:sessd` with no Linux capabilities on Linux >= 6.5
(`SO_PEERPIDFD`). See [../security.md](../security.md) for the sandbox.

## PAM (opt-in)

See [PAM stacks](conventions.md#pam-stacks). Installing `libpam-sessd` changes
nothing until the session hook is added to the service you want to record, for
example `/etc/pam.d/sshd` or an authselect profile:

```
session optional pam_sessd.so
```

Do not edit `/etc/pam.d/system-auth` directly. `/etc/pam.d/sessd-example` is an
inactive template; see [pam.md](../usage/pam.md). The authfail hook is optional
and documented in `README.pam`; publickey failures do not reach PAM.

## Removal

```sh
sudo dnf remove sessd libpam-sessd sessd-clients sessd-tools
# or: sudo zypper remove sessd libpam-sessd sessd-clients sessd-tools
```

See [Removal and upgrades](conventions.md#removal-and-upgrades). `%systemd_preun`
stops the unit; `%postun` clears state on final removal only.

## Notes

- `%prep` copies `sessd.conf`, `README.pam` and `sessd-example` out of the
  tarball so they stay in sync with the release.
- `%changelog` starts at the upstream 0.1.0 release; packaging-only changes
  bump the `Release` field.
- aarch64: build on an aarch64 host or in a container, or use
  `rpmbuild --target aarch64` with the cross toolchain. See
  [aarch64](conventions.md#aarch64) and [cross-aarch64.md](cross-aarch64.md).
