<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# sessd -- cross-build for aarch64

aarch64 validation has three layers: a cross-build that runs most unit tests
under qemu-user, an ABI comparison with pahole, and a qemu-system guest that
runs the full suite natively. Distribution packages are built natively by each
distribution. The cross-build is a validation gate; it do not replace a
native package build. Physical aarch64 hardware is not part of release
validation.

## Cross file

`contrib/cross/aarch64.ini` defines the toolchain (`aarch64-linux-gnu-gcc`,
`aarch64-linux-gnu-cpp`, `aarch64-linux-gnu-ar`, `aarch64-linux-gnu-strip`),
`qemu-aarch64-static` as `exe_wrapper`, and the host as Linux/aarch64 with
`cpu_family = 'aarch64'`, `cpu = 'aarch64'`, and `endian = 'little'`. It sets
`pkg_config_libdir` to
`/usr/lib/aarch64-linux-gnu/pkgconfig:/usr/share/pkgconfig`.

## Build and test

On a Debian 13 host, install the cross toolchain and arm64 development
packages:

```sh
dpkg --add-architecture arm64
apt-get update
apt-get install -y gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu \
  libc6-dev-arm64-cross qemu-user-static pkg-config \
  libc6-dev:arm64 libsqlite3-dev:arm64 libjansson-dev:arm64 \
  libpam0g-dev:arm64 libpam-modules:arm64 libsystemd-dev:arm64 \
  libaudit-dev:arm64
```

Then configure and build:

```sh
meson setup build-aarch64 --cross-file contrib/cross/aarch64.ini -Dtests=true
meson compile -C build-aarch64
```

The three validation layers are:

- `tests/integration/aarch64_cross_test.sh` cross-builds, registers the
  `qemu-aarch64` binfmt handler for the child processes that the Python/C tests
  exec, and runs 21 of 22 unit tests under qemu-user. `pid-monitor` is excluded:
  qemu-user cannot attach to the netlink process connector. Install
  `libpam-modules:arm64` so the `pam-stack` test loads aarch64 `pam_permit.so`
  and `pam_deny.so`; the host copy has the wrong architecture.
- `tests/integration/aarch64_qemu_system_test.sh` boots a Debian 13 arm64 guest
  with `qemu-system-aarch64 -M virt -cpu cortex-a72`, mounts the source tree
  through virtiofs, and runs the full 48-test Meson suite natively as root. The
  netlink test runs explicitly first and fails on a TAP SKIP, which Meson would
  otherwise count as a pass. This is the authoritative integration gate: it
  covers the process connector, `SO_PEERCRED`, PAM, and the integration scripts.
- `tests/integration/aarch64_abi_test.sh` builds x86_64 and aarch64 binaries
  with DWARF and compares `sessd_utmp_record` and `sessd_legacy_utmp` with
  `pahole -F dwarf`. Both are 384 bytes with identical field offsets on the two
  architectures. The script ignores pahole's unrelated non-zero exit after it
  prints the type, but requires non-empty, identical output.

## Packaging

- [Debian](debian.md) and [Ubuntu](debian.md): build on the target
  architecture or use the distribution's cross-building infrastructure.
- [RPM](rpm.md): `rpmbuild --target aarch64` with the cross toolchain.
- [Arch](arch.md), [Alpine](alpine.md), [Void](void.md),
  [Gentoo](gentoo.md), [Slackware](slackware.md): build on an aarch64 host or
  in an aarch64 container. These recipes creates the same account, capabilities,
  and spool permissions as on x86_64.

## CI order

On the VM runner, `aarch64-abi` and `aarch64-qemu-system` both depend on
`cross-aarch64`; they do not depend on each other. The performance job waits
for all three. The exact workflow is `.forgejo/workflows/ci.yml`; see
[../development/ci.md](../development/ci.md).

## Limitations

Physical aarch64 hardware, firmware, and distribution packages are not tested.
The QEMU evidence covers the ABI, the unit suite, and the full integration
suite, not hardware-specific behavior. See
[../testing/aarch64.md](../testing/aarch64.md) for the test details and
[../limitations.md](../limitations.md) for the known gaps.
