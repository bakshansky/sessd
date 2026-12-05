<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Release process

This is the checklist for `v0.1.0`. The version lives in `meson.build`; all
package metadata, man pages, and fixtures must match it. sessd is in beta: the
Varlink/PAM API version and the database schema version are current values
read from the code (reported by `tools/dev/version.sh check`). They may change
independently of the package version.

## Pre-tag gates

- [ ] `meson.build` is `version: '0.1.0'`.
- [ ] `packaging/debian/changelog` is `0.1.0`.
- [ ] RPM `Version`/`Release` are `0.1.0`/`1`.
- [ ] Arch `pkgver`/`_srcver`, Alpine `pkgver`, Void `version`, Gentoo ebuild
      name/`S`, and Slackware `VERSION`/`SRCVER` are `0.1.0`.
- [ ] Man pages report `sessd 0.1.0`.
- [ ] `sessd --version` prints `sessd 0.1.0`.
- [ ] Note the current API and schema values (`tools/dev/version.sh check`, informational).
- [ ] `meson test -C build` is 48/48 (22 unit, 1 unit-heavy, 25 integration).
- [ ] ASan+UBSan and TSan suites pass.
- [ ] Valgrind and the fuzz smoke pass.
- [ ] The package matrix passes: Debian/Ubuntu, Fedora/Rocky/openSUSE, Arch,
      Alpine, Void, Gentoo, and Slackware install/start/remove.
- [ ] The systemd VM live-state and containerized jobs pass.
- [ ] AppArmor enforcement passes; SELinux is verified where available.
- [ ] Cross-build, qemu-user, qemu-system, and `pahole` ABI checks pass.
- [ ] The 1M-session performance gate passes.
- [ ] Doxygen builds with `WARN_AS_ERROR=YES`.
- [ ] All Markdown links resolve.

## Build the release artifact

```sh
rm -rf build-dist
tools/dev/make-dist.sh build-dist
sha256sum build-dist/sessd-0.1.0.tar.gz
```

Expected artifact: `sessd-0.1.0.tar.gz` with the versioned top directory
`sessd-0.1.0/` and a `.sha256sum` sidecar. `make-dist.sh` exports the committed
tree with `git archive`, sorts entries, and normalizes owner, group, mtime and
gzip header, so the tarball is byte-reproducible. It refuse to run on a dirty
tree. `packaging/**` and the root `debian` symlink are export-ignored through
`.gitattributes`; the aarch64 cross file stays in `contrib/cross/`. The
packaging trees carry `SKIP`/placeholder checksums by design: they are
templates, not release recipes, so do not pin release checksums into them.

## Tag and publish

```sh
git tag -s v0.1.0 -m "sessd v0.1.0"
git push origin v0.1.0
```

Publish:

- the source tarball and its SHA-256 checksum;
- the release notes from [CHANGELOG.md](../../CHANGELOG.md);
- the Doxygen HTML artifact;
- package artifacts for the supported distributions, when the release channel
  provides them.

## Post-tag

- [ ] Verify the tag points at the tested commit.
- [ ] Verify the tarball unpacks as `sessd-0.1.0/`.
- [ ] Verify `sessd --version` from a clean package install.
- [ ] Verify the release notes link in [CHANGELOG.md](../../CHANGELOG.md) and
      the changelog entry in `docs/README.md` resolve.
- [ ] Announce the supported platforms and the known limitations.

## Supported platforms

Debian 12/13, Ubuntu 22.04/24.04, Fedora 42, Rocky Linux 10, openSUSE
Tumbleweed, Arch Linux, Alpine 3.22, Void Linux, Gentoo Linux, and Slackware
15.0. aarch64 is validated through QEMU; physical aarch64 hardware is not part
of the release evidence.
