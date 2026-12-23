#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Root-only wrapper for the systemd VM runner. Only this script is allowed via
# sudoers: the inner tests need root, but granting the git user a blanket sudo
# would let a test escape into the host. Keep the privilege in one place, and
# restore /etc/pam.d/su and remove the test user on every exit so a failed run
# cannot leave the next one with a modified PAM stack.
#
# Root NEVER invokes Meson or Ninja here: `meson test` runs `ninja build.ninja`
# -> `meson --internal regenerate` before any test, which parses and executes
# git-controlled meson.build (run_command, cc.links, configure_file) as root,
# even with --no-rebuild after staging (build.ninja records absolute source
# paths from the unprivileged checkout). Instead, this wrapper calls root-owned
# checks directly and relies on the build tree produced by the unprivileged
# git user; SESSD_SYSTEMD_TEST=1 is supplied by the wrapper's own environment.
set -eu

MODE=both
case "${1:-}" in
	--chaos)
		MODE=chaos
		shift
		;;
	--coverage)
		MODE=coverage
		shift
		;;
	--systemd-privileges)
		MODE=systemd-privileges
		shift
		;;
	--containerized)
		MODE=containerized
		shift
		;;
	--packages)
		MODE=packages
		shift
		;;
	--rpm)
		MODE=rpm
		shift
		;;
	--arch)
		MODE=arch
		shift
		;;
	--alpine)
		MODE=alpine
		shift
		;;
	--void)
		MODE=void
		shift
		;;
	--gentoo)
		MODE=gentoo
		shift
		;;
	--slackware)
		MODE=slackware
		shift
		;;
	--slackware-build)
		MODE=slackware-build
		shift
		;;
	--slackware-install)
		MODE=slackware-install
		shift
		;;
	--aarch64-system)
		MODE=aarch64-system
		shift
		;;
	--aarch64-cross)
		MODE=aarch64-cross
		shift
		;;
	--aarch64-abi)
		MODE=aarch64-abi
		shift
		;;
esac

BUILD=${1:?usage: live-state-systemd.sh [--chaos|--coverage|--systemd-privileges|--containerized|--packages|--rpm|--arch|--alpine|--void|--gentoo|--slackware|--slackware-build|--slackware-install|--aarch64-system|--aarch64-cross|--aarch64-abi] BUILD_DIR [REPO_DIR]}
ROOT=${2:-$(pwd)}
TEST_USER=sessdtest
BACKUP=$(mktemp /tmp/sessd-pam-su.XXXXXX)

cp /etc/pam.d/su "$BACKUP"

cleanup() {
	status=$?

	cp "$BACKUP" /etc/pam.d/su
	rm -f "$BACKUP"
	# Root-owned cleanup of the host service started by systemd-privileges:
	# previously the CI job called `sudo systemctl stop sessd.service` and
	# `sudo userdel -r sessdtest` directly, bypassing argv-pinned sudoers.
	systemctl stop sessd.service >/dev/null 2>&1 || true
	if id "$TEST_USER" >/dev/null 2>&1; then
		userdel -r "$TEST_USER" >/dev/null 2>&1 || true
	fi
	if ! systemctl is-active --quiet systemd-logind; then
		systemctl start systemd-logind >/dev/null 2>&1 || true
	fi
	if ! systemctl is-active --quiet systemd-logind; then
		echo "live-state-systemd: ERROR logind is not active after tests" >&2
	fi
	if id git >/dev/null 2>&1; then
		chown -Rh --no-dereference git:git "$BUILD" >/dev/null 2>&1 || true
	fi
	exit "$status"
}
trap cleanup EXIT INT TERM

if ! id "$TEST_USER" >/dev/null 2>&1; then
	useradd -m -s /bin/bash "$TEST_USER"
fi

# Direct root-owned check entrypoints: no `meson test`, no `ninja`, no
# REGENERATE_BUILD under UID 0. `$BUILD` is the already-built tree handed over
# by the unprivileged git user (or its staged snapshot).
run_chaos() {
	"$ROOT/tests/integration/live_state_systemd.sh" "$BUILD"
}

# The `live-state` unit test is a C harness that needs no root privileges; it
# must already have been run by the unprivileged build step. Root only runs
# the live systemd/PAM/logind checks and collects gcovr coverage data.
run_coverage() {
	[ -x "$BUILD/test-live-state" ] ||
		{ echo "live-state-systemd: ERROR $BUILD/test-live-state missing (build as git)" >&2; exit 1; }
	"$BUILD/test-live-state"
	run_chaos
	gcovr --root "$ROOT" --filter '.*live_state_systemd\.c$' \
		--xml -o "$BUILD/coverage-vm-live-state.xml" \
		--fail-under-line 85 "$BUILD"
	gcovr --root "$ROOT" --filter '.*live_state_systemd\.c$' "$BUILD"
}

# SESSD_SYSTEMD_TEST=1 comes from the wrapper, not from Meson's per-test env;
# systemd_privileges.sh prints "systemd-privileges: ok" on success and exits 77
# (SKIP) when the host lacks systemd/sessd.service.
run_systemd_privileges() {
	SESSD_SYSTEMD_TEST=1 "$ROOT/tests/integration/systemd_privileges.sh"
}

run_containerized() {
	"$ROOT/tests/integration/sessd_containerized.sh" "$BUILD" "$ROOT"
}

run_packages() {
	"$ROOT/tests/integration/sessd_package_test.sh" "$ROOT" "$BUILD"
}

run_rpm() {
	"$ROOT/tests/integration/sessd_rpm_package_test.sh" "$ROOT"
}

run_arch() {
	"$ROOT/tests/integration/sessd_arch_package_test.sh" "$ROOT"
}

run_alpine() {
	"$ROOT/tests/integration/sessd_alpine_package_test.sh" "$ROOT"
}

run_void() {
	"$ROOT/tests/integration/sessd_void_package_test.sh" "$ROOT"
}

run_gentoo() {
	"$ROOT/tests/integration/sessd_gentoo_package_test.sh" "$ROOT"
	"$ROOT/tests/integration/sessd_gentoo_systemd_package_test.sh" "$ROOT"
}

run_slackware() {
	"$ROOT/tests/integration/sessd_slackware_package_test.sh" "$ROOT" all
}

run_slackware_build() {
	"$ROOT/tests/integration/sessd_slackware_package_test.sh" "$ROOT" build
}

run_slackware_install() {
	"$ROOT/tests/integration/sessd_slackware_package_test.sh" "$ROOT" install
}

run_aarch64_system() {
	"$ROOT/tests/integration/aarch64_qemu_system_test.sh" "$ROOT"
}

run_aarch64_cross() {
	"$ROOT/tests/integration/aarch64_cross_test.sh" "$ROOT"
}

run_aarch64_abi() {
	"$ROOT/tests/integration/aarch64_abi_test.sh" "$ROOT"
}

case "$MODE" in
	chaos)
		run_chaos
		;;
	coverage|both)
		run_coverage
		;;
	systemd-privileges)
		run_systemd_privileges
		;;
	containerized)
		run_containerized
		;;
	packages)
		run_packages
		;;
	rpm)
		run_rpm
		;;
	arch)
		run_arch
		;;
	alpine)
		run_alpine
		;;
	void)
		run_void
		;;
	gentoo)
		run_gentoo
		;;
	slackware)
		run_slackware
		;;
	slackware-build)
		run_slackware_build
		;;
	slackware-install)
		run_slackware_install
		;;
	aarch64-system)
		run_aarch64_system
		;;
	aarch64-cross)
		run_aarch64_cross
		;;
	aarch64-abi)
		run_aarch64_abi
		;;
esac
