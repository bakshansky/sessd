#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# The on-disk utmp layout is an ABI: a struct that differs by one padding byte
# between x86_64 and aarch64 makes wtmp copied from another host unreadable.
# Compare the two layouts with pahole so a cross-build cannot silently ship it.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
REPO=${1:-"$ROOT"}
X86_BUILD=${X86_BUILD:-"$REPO/build-abi-x86"}
ARM_BUILD=${ARM_BUILD:-"$REPO/build-abi-aarch64"}

fail() {
	echo "aarch64-abi: $*" >&2
	exit 1
}

[ "$(id -u)" -eq 0 ] || fail "must run as root"
[ -f "$REPO/contrib/cross/aarch64.ini" ] || fail "cross file is missing"

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq \
	build-essential meson ninja-build pahole \
	gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu \
	libc6-dev-arm64-cross
dpkg --add-architecture arm64
apt-get update -qq
apt-get install -y -qq \
	libc6-dev:arm64 libsqlite3-dev:arm64 libjansson-dev:arm64 \
	libpam0g-dev:arm64 libpam-modules:arm64 libsystemd-dev:arm64 \
	libaudit-dev:arm64

rm -rf "$X86_BUILD" "$ARM_BUILD"
meson setup "$X86_BUILD" "$REPO" -Dtests=false --buildtype=debugoptimized \
	>/tmp/aarch64-abi-x86-setup.log 2>&1 ||
	{ tail -80 /tmp/aarch64-abi-x86-setup.log >&2; fail "x86 setup failed"; }
meson compile -C "$X86_BUILD" >/tmp/aarch64-abi-x86-build.log 2>&1 ||
	{ tail -80 /tmp/aarch64-abi-x86-build.log >&2; fail "x86 build failed"; }

meson setup "$ARM_BUILD" "$REPO" --cross-file "$REPO/contrib/cross/aarch64.ini" \
	-Dtests=false --buildtype=debugoptimized >/tmp/aarch64-abi-arm-setup.log 2>&1 ||
	{ tail -80 /tmp/aarch64-abi-arm-setup.log >&2; fail "aarch64 setup failed"; }
meson compile -C "$ARM_BUILD" >/tmp/aarch64-abi-arm-build.log 2>&1 ||
	{ tail -80 /tmp/aarch64-abi-arm-build.log >&2; fail "aarch64 build failed"; }

# pahole 1.30 prints the requested type but then exits non-zero while trying to
# fall back to BTF on these DWARF5 binaries. Keep stdout; treat the output, not
# that unrelated exit status, as the check.
for struct in sessd_utmp_record sessd_legacy_utmp; do
	case "$struct" in
		sessd_utmp_record) binary_x86="$X86_BUILD/sessd"; binary_arm="$ARM_BUILD/sessd" ;;
		sessd_legacy_utmp) binary_x86="$X86_BUILD/tools/sessd-migrate"; binary_arm="$ARM_BUILD/tools/sessd-migrate" ;;
	esac
	pahole -F dwarf -C "$struct" "$binary_x86" 2>/dev/null >"/tmp/$struct-x86.txt" || true
	pahole -F dwarf -C "$struct" "$binary_arm" 2>/dev/null >"/tmp/$struct-aarch64.txt" || true
	[ -s "/tmp/$struct-x86.txt" ] || fail "pahole produced no $struct for x86_64"
	[ -s "/tmp/$struct-aarch64.txt" ] || fail "pahole produced no $struct for aarch64"
	grep -q 'size: 384' "/tmp/$struct-x86.txt" || fail "$struct is not 384 bytes on x86_64"
	grep -q 'size: 384' "/tmp/$struct-aarch64.txt" || fail "$struct is not 384 bytes on aarch64"
	if ! diff -u "/tmp/$struct-x86.txt" "/tmp/$struct-aarch64.txt"; then
		fail "$struct layout differs between x86_64 and aarch64"
	fi
	echo "aarch64-abi: $struct matches (384 bytes)"
done

echo "aarch64-abi: all structure layouts match"
