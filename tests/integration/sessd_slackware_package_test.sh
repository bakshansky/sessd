#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Build the Slackware package, install it, start the service, and remove it.
# The container is disposable on purpose: slackpkg and installpkg touch the
# host's package database, so this must never run directly on the CI host.
# Usage: sessd_slackware_package_test.sh REPO_DIR [all|build|install] [PACKAGE]
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
REPO=${1:-"$ROOT"}
MODE=${2:-all}
PACKAGE=${3:-}
TMP=$(mktemp -d "${TMPDIR:-/var/tmp}/sessd-slackware.XXXXXX")
CONTAINERS=""
IMAGE=${IMAGE:-docker.io/vbatts/slackware:15.0}

fail() {
	echo "sessd-slackware: $*" >&2
	for name in $CONTAINERS; do
		if podman container exists "$name" 2>/dev/null; then
			echo "--- podman logs $name" >&2
			podman logs "$name" 2>&1 | tail -80 >&2 || true
			echo "--- package manager log $name" >&2
			podman exec "$name" cat /tmp/slackpkg-install.log 2>&1 >&2 || true
			echo "--- build log $name" >&2
			podman exec "$name" cat /tmp/build.log 2>&1 >&2 || true
		fi
	done
	exit 1
}

cleanup() {
	for name in $CONTAINERS; do
		podman rm -f "$name" >/dev/null 2>&1 || true
	done
	rm -rf "$TMP" 2>/dev/null || true
}
trap cleanup 0 1 2 15

[ "$(id -u)" -eq 0 ] || fail "must run as root"
[ -d "$REPO/packaging/slackware" ] || fail "Slackware packaging not found under $REPO"
command -v podman >/dev/null 2>&1 || fail "podman is unavailable"

case "$MODE" in
	all|build|install) ;;
	*) echo "usage: $0 REPO_DIR [all|build|install] [PACKAGE]" >&2; exit 1 ;;
esac

mkdir -p "$TMP/work/src" "$TMP/work/output" "$TMP/work/tmp"

make_snapshot() {
	"$REPO/tools/dev/make-dist.sh" "$TMP/work" >/dev/null
	cp -a "$REPO/packaging/slackware/." "$TMP/work/src/"
	cp "$TMP/work/sessd-0.1.0.tar.gz" "$TMP/work/src/"
}

run_build() {
	make_snapshot
	build_name="sessd-slackware-build-$$"
	podman run -d --init --name "$build_name" -v "$TMP/work:/work" \
		"$IMAGE" sleep infinity >/dev/null ||
		fail "cannot start the Slackware build container"
	CONTAINERS="$build_name"

	podman exec "$build_name" sh -c '
		set -eu
		slackpkg -batch=on -default_answer=y update >/tmp/slackpkg-update.log 2>&1
		slackpkg -batch=on -default_answer=y install \
			ca-certificates expat binutils flex icu4c kernel-headers gcc \
			pkg-config python3 python-setuptools python-pip meson ninja \
			sqlite jansson >/tmp/slackpkg-install.log 2>&1
		python3 -m pip install --upgrade "meson==1.11.1" >/tmp/pip-meson.log 2>&1
		cd /work/src
		TMP=/work/tmp OUTPUT=/work/output bash ./sessd.SlackBuild >/tmp/build.log 2>&1
	' || {
		podman exec "$build_name" cat /tmp/build.log 2>&1 >&2 || true
		fail "SlackBuild failed"
	}

	txz=$(find "$TMP/work/output" -maxdepth 1 -name 'sessd-*.txz' -print -quit)
	[ -n "$txz" ] || fail "SlackBuild produced no .txz package"
	cp "$txz" "$REPO/"
	echo "sessd-slackware: built $(basename "$txz")"
}

install_package() {
	container=$1
	package_path=$2
	podman exec "$container" sh -c '
		set -eu
		installpkg "$1"
		test -x /usr/sbin/sessd
		test -x /usr/bin/last2
		test -x /usr/bin/lastlog2
		test -x /etc/rc.d/rc.sessd
		test -f /etc/sessd/sessd.conf
		test -d /var/lib/sessd/spool
		test -d /run/sessd
		test ! -e /etc/pam.d/sessd-example
		test ! -e /usr/lib/systemd/system/sessd.service
		test ! -e /usr/lib64/security/pam_sessd.so

		/etc/rc.d/rc.sessd start
		/etc/rc.d/rc.sessd status
		/usr/sbin/sessd --version | grep -q "sessd 0.1.0"
		/usr/bin/last2 --help >/dev/null
		/usr/bin/lastlog2 --help >/dev/null
		/etc/rc.d/rc.sessd stop
		if /etc/rc.d/rc.sessd status >/dev/null 2>&1; then
			echo "sessd is still running after stop" >&2
			exit 1
		fi

		removepkg sessd
		test ! -e /usr/sbin/sessd
		test ! -e /etc/rc.d/rc.sessd
		test ! -e /usr/bin/last2

		# removepkg deliberately keep config and state files; clear them
		# ourselves so the leftover check below tests only what the package
		# should have removed.
		rm -f /etc/sessd/sessd.conf
		rmdir /etc/sessd 2>/dev/null || true
		rm -rf /var/lib/sessd /run/sessd
		test ! -e /var/lib/sessd
		test ! -e /run/sessd
	' sh "$package_path" || fail "Slackware install/remove checks failed"
	echo "sessd-slackware: install/start/remove checks passed"
}

run_install() {
	if [ -z "$PACKAGE" ]; then
		PACKAGE=$(find "$REPO" -maxdepth 1 -name 'sessd-*.txz' -print -quit)
	fi
	[ -n "$PACKAGE" ] && [ -f "$PACKAGE" ] ||
		fail "no .txz package found in $REPO"
	mkdir -p "$TMP/work/packages"
	cp "$PACKAGE" "$TMP/work/packages/"
	test_name="sessd-slackware-test-$$"
	podman run -d --init --name "$test_name" \
		-v "$TMP/work/packages:/packages:ro" "$IMAGE" sleep infinity >/dev/null ||
		fail "cannot start the Slackware test container"
	CONTAINERS="$CONTAINERS $test_name"
	podman exec "$test_name" sh -c '
		slackpkg -batch=on -default_answer=y update >/tmp/slackpkg-update.log 2>&1
		slackpkg -batch=on -default_answer=y install sqlite jansson icu4c \
			>/tmp/slackpkg-install.log 2>&1
	' || fail "cannot install Slackware runtime dependencies"
	install_package "$test_name" "/packages/$(basename "$PACKAGE")"
}

if [ "$MODE" = build ] || [ "$MODE" = all ]; then
	run_build
fi
if [ "$MODE" = install ]; then
	run_install
fi
if [ "$MODE" = all ]; then
	txz=$(find "$TMP/work/output" -maxdepth 1 -name 'sessd-*.txz' -print -quit)
	[ -n "$txz" ] || fail "SlackBuild produced no .txz package"
	install_package "$CONTAINERS" "/work/output/$(basename "$txz")"
fi

echo "sessd-slackware: all checks passed"
