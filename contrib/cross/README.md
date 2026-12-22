<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# aarch64 cross builds

`contrib/cross/aarch64.ini` sets the aarch64 toolchain, the Linux/aarch64 host
(little-endian), and `qemu-aarch64-static` as Meson's `exe_wrapper` so unit
binaries run under qemu-user. Cross-compilation is a validation gate; packages
are built natively by each distribution.

Configure and compile with the commands in
[build.md](../../docs/development/build.md#cross-build) and
[aarch64.md](../../docs/testing/aarch64.md#1-cross-build-and-qemu-user).

Full build/test details, the three validation layers, the CI order, and
limitations live in
[docs/testing/aarch64.md](../../docs/testing/aarch64.md). Packaging notes and
the distro build matrix live in
[docs/packaging/cross-aarch64.md](../../docs/packaging/cross-aarch64.md).
