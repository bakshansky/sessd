<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# sessd -- Void Linux package

## Source tarball

Build from this tree as described in [source tarball](conventions.md#source-tarball).

```sh
tools/dev/make-dist.sh build-dist
```

Place the tarball at `hostdir/sources/sessd-0.1.0/`; xbps-src does not look in
parent directory. The `checksum` in the template is an all-zero placeholder;
regenerate it from the built tarball before a real build, or xbps rejects the
file:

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

The subpackages follow [binary packages](conventions.md#binary-packages). Each
subpackage needs a `srcpkgs/<subpkg> -> sessd` symlink. The template use
explicit `mv` operations because this xbps-src version's `vmove` moves the
containing directory when given a file path.

Ownership of the example config and AppArmor profile follows
[ownership of example config and profile](conventions.md#ownership-of-example-config-and-profile).

`conf_files` lists `/etc/sessd/sessd.conf` and `/etc/pam.d/sessd-example`, so
both survive upgrades. The `system_accounts` trigger creates the `sessd`
account; `pre_install` must not run `useradd` on the build host. `make_dirs`
sets the paths in [installed paths and modes](conventions.md#installed-paths-and-modes).

See [service account](conventions.md#service-account) for the `utmp` group and the
rule that the daemon refuses to run as root. The setgid bit on the spool keeps
new files group-writable.

## Config

`/etc/sessd/sessd.conf`. Marked as a conf file so local edits survive upgrades.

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

See [PAM stacks](conventions.md#pam-stacks). Installing the module changes
nothing until the session hook is added by hand as described in
`/usr/share/doc/sessd-pam/README.pam`. `/etc/pam.d/sessd-example` is an inactive
template; see [pam.md](../usage/pam.md). The authfail hook is optional and
documented there.

## Removal

```sh
sudo xbps-remove -R sessd sessd-pam sessd-clients sessd-tools
```

See [Removal and upgrades](conventions.md#removal-and-upgrades). The `REMOVE`
script clears `/var/lib/sessd` and `/run/sessd` on final removal only.

## Notes

- `checksum` is an all-zero placeholder until regenerated from the tarball.
- `vsv sessd` registers the runit service; the generated `log` directory is
  dropped from the staged tree.
- aarch64: build on an aarch64 host or in a container. See
  [aarch64](conventions.md#aarch64) and [cross-aarch64.md](cross-aarch64.md).
