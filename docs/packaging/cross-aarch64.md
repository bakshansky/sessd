<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# sessd -- cross-build for aarch64

Distribution packages for aarch64 are built natively by each distribution; the
cross-build is a validation gate, not a replacement for a native package build.
The cross file, build commands, test details, CI order, and limitations live in
[../testing/aarch64.md](../testing/aarch64.md).

## Cross file

`contrib/cross/aarch64.ini` defines the toolchain (`aarch64-linux-gnu-gcc`,
`aarch64-linux-gnu-cpp`, `aarch64-linux-gnu-ar`, `aarch64-linux-gnu-strip`),
`qemu-aarch64-static` as `exe_wrapper`, and the host as Linux/aarch64 with
`cpu_family = 'aarch64'`, `cpu = 'aarch64'`, and `endian = 'little'`. It sets
`pkg_config_libdir` to
`/usr/lib/aarch64-linux-gnu/pkgconfig:/usr/share/pkgconfig`.

## Packaging

- [Debian](debian.md) and [Ubuntu](debian.md): build on the target
  architecture or use the distribution's cross-building infrastructure.
- [RPM](rpm.md): `rpmbuild --target aarch64` with the cross toolchain.
- [Arch](arch.md), [Alpine](alpine.md), [Void](void.md),
  [Gentoo](gentoo.md), [Slackware](slackware.md): build on an aarch64 host or
  in an aarch64 container. These recipes create the same account,
  zero-capability privilege model, and spool permissions as on x86_64.

## CI order

The aarch64 job chain and the independent performance job are described in
[aarch64.md#ci-order](../testing/aarch64.md#ci-order).
