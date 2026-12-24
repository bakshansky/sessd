<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# aarch64

CI validates aarch64 natively on GitHub-hosted `ubuntu-24.04-arm`. The local
cross-build, qemu-user, qemu-system, and ABI scripts below are retained as
developer tools; physical aarch64 hardware is not part of release validation.

## 1. Cross-build and qemu-user (local)

Install the Debian aarch64 cross toolchain and arm64 development packages on a
Debian 13 host, then configure with `contrib/cross/aarch64.ini`:

```sh
dpkg --add-architecture arm64
apt-get update
apt-get install -y gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu \
  libc6-dev-arm64-cross qemu-user-static pkg-config \
  libc6-dev:arm64 libsqlite3-dev:arm64 libjansson-dev:arm64 \
  libpam0g-dev:arm64 libpam-modules:arm64 libsystemd-dev:arm64 \
  libaudit-dev:arm64

meson setup build-aarch64 \
    --cross-file contrib/cross/aarch64.ini \
    -Dtests=true
meson compile -C build-aarch64
```

See [../packaging/cross-aarch64.md](../packaging/cross-aarch64.md) for the cross
file contents and the distro build notes.

`tests/integration/aarch64_cross_test.sh` runs the unit suite under qemu-user
(`qemu-aarch64-static` in the cross file, with binfmt registration for the
child processes the Python/C tests exec). It enumerates the suite with
`meson test -C build-aarch64 --list --suite unit` and excludes `pid-monitor`,
which qemu-user cannot attach to the netlink process connector. The passing
count must equal the enumerated count. PAM modules for arm64 are installed so
the `pam-stack` test loads real `pam_permit.so`/`pam_deny.so`.

## 2. qemu-system integration (local)

`tests/integration/aarch64_qemu_system_test.sh`:

1. downloads or reuses a Debian 13 arm64 cloud image;
2. creates a qcow2 overlay, an AAVMF variable store, and a cloud-init seed;
3. starts `virtiofsd` with the source tree as the shared directory;
4. boots `qemu-system-aarch64 -M virt -cpu cortex-a72` with UEFI firmware;
5. mounts the source tree through virtiofs;
6. installs native build dependencies and builds in `/home/ci`;
7. runs the full Meson suite as root; enumerate it with
   `meson test -C build --list`.

The netlink test runs explicitly first and fails on `# SKIP` -- a TAP SKIP would
otherwise be counted as a pass by Meson. The local qemu-system script exercises
the process connector, `SO_PEERCRED`, PAM, the integration scripts, and the
1M-UUID unit test.

The guest uses TCG, so the build and suite are slower than native x86_64. The
script downloads the base image when it is not cached locally.

## 3. ABI check (local)

`tests/integration/aarch64_abi_test.sh` builds x86_64 and aarch64 binaries with
DWARF and compares the legacy structures:

```sh
pahole -F dwarf -C sessd_utmp_record build-abi-x86/sessd
pahole -F dwarf -C sessd_utmp_record build-abi-aarch64/sessd
pahole -F dwarf -C sessd_legacy_utmp build-abi-x86/tools/sessd-migrate
pahole -F dwarf -C sessd_legacy_utmp build-abi-aarch64/tools/sessd-migrate
```

Both structures are 384 bytes with identical field offsets on the two
architectures (little-endian aarch64 per `contrib/cross/aarch64.ini`). The
compatibility file format is explicit; it does not depend on the host
`struct utmp`. The script tolerates pahole's unrelated non-zero exit after it
prints the DWARF type, but requires non-empty, identical output.

## CI order

There is no cross or QEMU chain in CI. The `aarch64-native` job in
`.github/workflows/ci-deep.yml` runs natively on GitHub-hosted
`ubuntu-24.04-arm` (no QEMU, no cross toolchain, no guest image), configures
with `-Dtests=true -Dpam=enabled -Dsystemd=enabled`, runs the full Meson test
suite under aarch64, and rejects unexpected SKIPs. The `matrix-manifest` and
`performance` jobs are separate `ci-deep.yml` jobs with no dependency on it.
See [../development/ci.md](../development/ci.md).

## Limitations

Physical aarch64 hardware, firmware, and distribution packages are not tested.
The native aarch64 job and the local QEMU scripts cover the ABI, the unit
suite, and the full integration suite, not hardware-specific behavior. See
[../limitations.md](../limitations.md).
