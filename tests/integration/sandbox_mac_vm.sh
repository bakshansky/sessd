#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Root-only sandbox and MAC check for the systemd VM.
#
# The VM runner's git user is allowed to run only
# /usr/local/bin/live-state-systemd.sh through sudo. The CI job asks the
# root-owned wrapper to stage /etc/sessd/sandbox-vm.marker, then calls
# --packages with the resulting staging id. sessd_package_test.sh detects only
# that root-owned staging-level marker and execs this script as root: apt,
# dpkg, apparmor_parser, and systemctl need real root, and this routing keeps
# sudoers narrow instead of granting the git user a blanket passwordless sudo.

set -eu

ROOT=${1:?usage: sandbox_mac_vm.sh REPO_DIR}
WORK=$(mktemp -d /tmp/sessd-sandbox-mac.XXXXXX)

cleanup() {
	rm -rf "$WORK"
}
trap cleanup 0 1 2 15

fail() {
	echo "sandbox-mac: $*" >&2
	journalctl -u sessd.service -n 200 --no-pager >&2 || true
	systemctl status sessd.service --no-pager -l >&2 || true
	exit 1
}

export DEBIAN_FRONTEND=noninteractive
apt-get -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 -o Acquire::Retries=3 update -qq ||
	fail "apt-get update failed"
apt-get -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 -o Acquire::Retries=3 install -y -qq \
	build-essential debhelper meson ninja-build pkg-config \
	libsqlite3-dev libjansson-dev libpam0g-dev libsystemd-dev \
	python3 strace fakeroot ||
	fail "cannot install build dependencies"
apt-get -y -qq install apparmor apparmor-utils >/dev/null 2>&1 || true
apt-get -y -qq install selinux-policy-dev >/dev/null 2>&1 || true

mkdir -p "$WORK/source"
tar -C "$ROOT" --exclude=.git --exclude='build*' --exclude='__pycache__' \
	-cf - . | tar -C "$WORK/source" -xf -
cd "$WORK/source"

dpkg-buildpackage -us -uc -b || fail "dpkg-buildpackage failed"
apt-get -y -qq install \
	"$WORK"/sessd_*.deb \
	"$WORK"/libpam-sessd_*.deb \
	"$WORK"/sessd-clients_*.deb \
	"$WORK"/sessd-tools_*.deb ||
	fail "cannot install the built packages"

meson setup build-mac -Dtests=true -Dpam=enabled >/dev/null ||
	fail "meson setup failed"
ninja -C build-mac tests/integration/pam-harness >/dev/null ||
	fail "cannot build pam-harness"

SESSD_SANDBOX_TEST=1 "$WORK/source/tests/integration/systemd_sandbox_vm.sh" ||
	fail "sandbox, load, or shadow-writer test failed"
SESSD_MAC_TEST=1 "$WORK/source/tests/integration/mac_test_vm.sh" \
	"$WORK/source/build-mac/tests/integration/pam-harness" ||
	fail "AppArmor/SELinux test failed"

echo "sandbox-mac: ok"
