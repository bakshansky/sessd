#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Cross-build sessd for aarch64 and run the unit suite under qemu-user.
#
# qemu-user cannot attach to the netlink process connector, so the
# pid-monitor unit test is excluded here. The qemu-system integration job
# covers it natively.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
REPO=${1:-"$ROOT"}
BUILD=${BUILD_DIR:-"$REPO/build-aarch64-ci"}

fail() {
	echo "aarch64-cross: $*" >&2
	exit 1
}

[ "$(id -u)" -eq 0 ] || fail "must run as root"
[ -f "$REPO/contrib/cross/aarch64.ini" ] || fail "cross file is missing"

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq \
	build-essential meson ninja-build gcc-aarch64-linux-gnu \
	binutils-aarch64-linux-gnu libc6-dev-arm64-cross qemu-user-static \
	pkg-config
dpkg --add-architecture arm64
apt-get update -qq
apt-get install -y -qq \
	libc6-dev:arm64 libsqlite3-dev:arm64 libjansson-dev:arm64 \
	libpam0g-dev:arm64 libpam-modules:arm64 libsystemd-dev:arm64 \
	libaudit-dev:arm64

# The Python unit tests and the C main test exec the built aarch64 binaries
# as child processes. qemu-user's exe_wrapper cannot intercept those execs;
# the kernel binfmt handler can. Make sure the VM has it registered.
if [ ! -e /proc/sys/fs/binfmt_misc/qemu-aarch64 ]; then
	systemctl restart systemd-binfmt >/dev/null 2>&1 || true
fi
[ -e /proc/sys/fs/binfmt_misc/qemu-aarch64 ] ||
	fail "qemu-aarch64 binfmt is not registered"

rm -rf "$BUILD"
meson setup "$BUILD" "$REPO" \
	--cross-file "$REPO/contrib/cross/aarch64.ini" \
	-Dtests=true >/tmp/aarch64-cross-setup.log 2>&1 ||
	{ tail -100 /tmp/aarch64-cross-setup.log >&2; fail "meson setup failed"; }
meson compile -C "$BUILD" >/tmp/aarch64-cross-build.log 2>&1 ||
	{ tail -100 /tmp/aarch64-cross-build.log >&2; fail "cross build failed"; }

unit_tests=$(meson test -C "$BUILD" --list --suite unit |
	sed 's|^sessd:unit / ||')
run_tests=$(printf '%s\n' "$unit_tests" | grep -v '^pid-monitor$')
run_count=$(printf '%s\n' "$run_tests" | grep -c .)
[ "$run_count" -gt 0 ] || fail "the unit suite is empty"

# Meson's default 30-second timeout is too short for the qemu-user db test.
# The multiplier does not hide failures; it accounts for TCG emulation.
# shellcheck disable=SC2086
meson test -C "$BUILD" --print-errorlogs --timeout-multiplier 10 \
	$run_tests >/tmp/aarch64-cross-test.log 2>&1 || true
cat /tmp/aarch64-cross-test.log

ok=$(grep -E '^Ok:' /tmp/aarch64-cross-test.log | awk '{print $2}')
fail_count=$(grep -E '^Fail:' /tmp/aarch64-cross-test.log | awk '{print $2}')
timeout_count=$(grep -E '^Timeout:' /tmp/aarch64-cross-test.log | awk '{print $2}')
[ "$ok" = "$run_count" ] || fail "expected $run_count passing tests, got ${ok:-0}"
[ "$fail_count" = "0" ] || fail "$fail_count unit tests failed"
[ "$timeout_count" = "0" ] || fail "$timeout_count unit tests timed out"

echo "aarch64-cross: $ok/$run_count unit tests passed"
echo "aarch64-cross: SKIP pid-monitor (qemu-user does not support netlink process connector)"
