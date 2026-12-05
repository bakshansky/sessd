<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# aarch64 builds and tests

Three layers:

1. **Cross-build + qemu-user** -- `contrib/cross/aarch64.ini` cross-compiles
   with the Debian aarch64 toolchain. `exe_wrapper = 'qemu-aarch64-static'`
   makes Meson run the unit binaries under qemu-user; `endian = 'little'`
   matches the little-endian target required by the legacy utmp readers.
2. **qemu-system** -- a Debian 13 arm64 cloud image boots under
   `qemu-system-aarch64`; the source tree is mounted through virtiofs and the
   full suite runs natively in the VM.
3. **ABI check** -- `pahole` compares the on-disk utmp structures between
   x86_64 and aarch64 builds.

## Cross-build and qemu-user

On a Debian 13 host:

```sh
dpkg --add-architecture arm64
apt-get update
apt-get install -y gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu \
    libc6-dev-arm64-cross qemu-user-static pkg-config
apt-get install -y libc6-dev:arm64 libsqlite3-dev:arm64 \
    libjansson-dev:arm64 libpam0g-dev:arm64 libpam-modules:arm64 \
    libsystemd-dev:arm64 libaudit-dev:arm64
```

```sh
meson setup build-aarch64 --cross-file contrib/cross/aarch64.ini -Dtests=true
meson compile -C build-aarch64
```

`qemu-user` lacks the netlink process connector, so `pid-monitor` is skipped:
21 of 22 unit executables run. The emulated connector never delivers events,
so the test would fail if forced on. `tests/integration/aarch64_cross_test.sh`
runs the sequence with `--timeout-multiplier 10` for TCG emulation, wich is
much slower than real hardware. Install `libpam-modules:arm64` so the
`pam-stack` test loads aarch64 `pam_permit.so`
and `pam_deny.so`; with only the host copy, PAM rejects the guest modules as
the wrong architecture.

## qemu-system integration

`tests/integration/aarch64_qemu_system_test.sh`:

1. downloads (or reuses) the Debian 13 `genericcloud-arm64.qcow2` image;
2. creates a qcow2 overlay, an AAVMF variable store, and a cloud-init seed;
3. starts `virtiofsd` with the source tree as the shared directory;
4. boots `qemu-system-aarch64 -M virt -cpu cortex-a72` with UEFI firmware;
5. mounts the source tree with `mount -t virtiofs repo /mnt/repo`;
6. installs native build dependencies and builds in `/home/ci`;
7. runs the full 48-test Meson suite as root.

This job is authoritative aarch64 integration gate. It covers the netlink
process connector, `SO_PEERCRED`, PAM, the integration scripts, and the
1M-UUID unit test. The netlink test runs first and fails on a `# SKIP`, so a
broken netlink path cannot hide behind a later skip.

The base image is cached at
`/var/lib/sessd-aarch64/debian-13-genericcloud-arm64.qcow2`. The VM is 1 GiB,
2 vCPUs, and uses TCG, so the cycle is slower than on x86_64.

## ABI check

`tests/integration/aarch64_abi_test.sh` builds both binaries with DWARF and
compares:

```sh
pahole -F dwarf -C sessd_utmp_record build-abi-x86/sessd
pahole -F dwarf -C sessd_utmp_record build-abi-aarch64/sessd
pahole -F dwarf -C sessd_legacy_utmp build-abi-x86/tools/sessd-migrate
pahole -F dwarf -C sessd_legacy_utmp build-abi-aarch64/tools/sessd-migrate
```

Both structures are 384 bytes on both architectures, with identical offsets
and one 2-byte hole after `ut_type`. Matching offsets matter more than the
total size here: these records are written to disk and read back by the
migration tools, so a silent layout change on one architecture corrupt that
data. `pahole` 1.30 prints the requested type then exits non-zero on a BTF
fallback for DWARF5 binaries; the check reads the type output and ignores that
exit status, which otherwise gives a false alarm on every build.

## CI jobs

- **Cross-build aarch64 (qemu-user)** -- `debian-systemd-vm`; 21/22 unit tests.
- **ABI check (pahole)** -- `debian-systemd-vm`; structure comparison.
- **Integration aarch64 (qemu-system)** -- `debian-systemd-vm`; full 48-test
  suite in the arm64 VM.

The performance job waits for all three; on the single VM runner they run
sequentially.
