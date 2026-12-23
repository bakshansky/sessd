#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Build the Void package with xbps-src, install it, check the service and PAM
# layout, then remove it and verify cleanup.
# Usage: sessd_void_package_test.sh REPO_DIR
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
REPO=${1:-"$ROOT"}
TMP=$(mktemp -d "${TMPDIR:-/var/tmp}/sessd-void.XXXXXX")
CONTAINERS=""

fail() {
	echo "sessd-void: $*" >&2
	for name in $CONTAINERS; do
		if podman container exists "$name" 2>/dev/null; then
			echo "--- podman logs $name" >&2
			podman logs "$name" 2>&1 | tail -80 >&2 || true
			echo "--- service log $name" >&2
			podman exec "$name" cat /var/log/sessd.log 2>&1 >&2 || true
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
[ -d "$REPO/packaging/void" ] || fail "Void packaging not found under $REPO"
command -v podman >/dev/null 2>&1 || fail "podman is unavailable"

mkdir -p "$TMP/work" "$TMP/work/binpkgs"

# Use the reproducible release tarball.
"$REPO/tools/dev/make-dist.sh" "$TMP/work" >/dev/null

cat >"$TMP/build.sh" <<'BUILD'
#!/bin/sh
set -eu
xbps-install -Suy xbps >/tmp/xbps.log 2>&1
xbps-install -y base-devel bash util-linux shadow git >/tmp/xbps.log 2>&1
useradd -m -s /bin/bash builder
usermod -aG xbuilder builder
git config --global --add safe.directory /repo
git clone --depth=1 https://github.com/void-linux/void-packages.git /work/void-packages >/tmp/clone.log 2>&1
chown -R builder:builder /work/void-packages
su - builder -c 'cd /work/void-packages && XBPS_CHROOT_CMD=uchroot ./xbps-src binary-bootstrap' >/tmp/bootstrap.log 2>&1
mkdir -p /work/void-packages/srcpkgs/sessd
cp -a /repo/packaging/void/srcpkgs/sessd/. /work/void-packages/srcpkgs/sessd/
for p in sessd-pam sessd-clients sessd-tools; do
	rm -rf "/work/void-packages/srcpkgs/$p"
	ln -s sessd "/work/void-packages/srcpkgs/$p"
done
mkdir -p /work/void-packages/hostdir/sources/sessd-0.1.0
cp /work/sessd-0.1.0.tar.gz \
	/work/void-packages/hostdir/sources/sessd-0.1.0/
# The template pins the tarball checksum; no rewrite needed.
chown -R builder:builder /work/void-packages/srcpkgs/sessd \
	/work/void-packages/hostdir/sources
su - builder -c 'cd /work/void-packages && XBPS_CHROOT_CMD=uchroot ./xbps-src pkg sessd'
BUILD
chmod 0755 "$TMP/build.sh"

build_name="sessd-void-build-$$"
podman run -d --privileged --name "$build_name" \
	-v "$REPO:/repo:Z" -v "$TMP/work:/work:Z" -v "$TMP/build.sh:/script:ro" \
	ghcr.io/void-linux/void-glibc sleep infinity >/dev/null ||
	fail "cannot start the Void build container"
CONTAINERS="$CONTAINERS $build_name"
podman exec "$build_name" sh /script >"$TMP/build.log" 2>&1 || {
	tail -100 "$TMP/build.log" >&2
	fail "xbps-src failed"
}
podman cp "$build_name:/work/void-packages/hostdir/binpkgs/." "$TMP/work/binpkgs/" ||
	fail "cannot copy built packages"
ls "$TMP/work/binpkgs"/*.xbps >/dev/null 2>&1 || fail "xbps-src produced no packages"
podman rm -f "$build_name" >/dev/null 2>&1 || true
CONTAINERS=""

test_name="sessd-void-test-$$"
podman run -d --init --name "$test_name" \
	-v "$TMP/work/binpkgs:/packages:ro" ghcr.io/void-linux/void-glibc sleep infinity >/dev/null ||
	fail "cannot start the Void test container"
CONTAINERS="$CONTAINERS $test_name"

podman exec "$test_name" sh -c 'xbps-install -Suy xbps >/tmp/xbps.log 2>&1; xbps-install -S -y runit pam >>/tmp/xbps.log 2>&1' ||
	fail "xbps bootstrap failed"
pam_before=$(podman exec "$test_name" sh -c \
	'sha256sum /etc/pam.d/system-login /etc/pam.d/system-auth 2>/dev/null || true' |
	sha256sum | awk '{print $1}')
podman exec "$test_name" sh -c 'xbps-install -R /packages -y sessd sessd-pam sessd-clients sessd-tools' ||
	fail "xbps-install failed"
podman exec "$test_name" test -f /etc/sessd/sessd.conf || fail "config is missing"
podman exec "$test_name" test -f /etc/pam.d/sessd-example || fail "PAM example is missing"
podman exec "$test_name" test -f /usr/share/doc/sessd-pam/README.pam || fail "README.pam is missing"
podman exec "$test_name" test -x /usr/bin/sessd || fail "sessd is missing"
podman exec "$test_name" sh -c \
	'mkdir -p /run/runit/runsvdir/current; ln -sfn /etc/sv/sessd /var/service/sessd; runsvdir -P /var/service >/tmp/runsvdir.log 2>&1 & sleep 2; sv start sessd'
podman exec "$test_name" sh -c 'sleep 1; sv status sessd' | grep -q '^run:' ||
	fail "runit service is not running"
podman exec "$test_name" /usr/bin/sessd --version | grep -q "sessd 0.1.0" ||
	fail "sessd --version failed"
podman exec "$test_name" /usr/bin/last2 --help >/dev/null || fail "last2 failed"
podman exec "$test_name" /usr/bin/lastlog2 --help >/dev/null || fail "lastlog2 failed"
[ "$pam_before" = "$(podman exec "$test_name" sh -c \
	'sha256sum /etc/pam.d/system-login /etc/pam.d/system-auth 2>/dev/null || true' |
	sha256sum | awk '{print $1}')" ] || fail "PAM configuration changed"

podman exec "$test_name" sh -c \
	'xbps-remove -R -y sessd sessd-pam sessd-clients sessd-tools' ||
	fail "xbps-remove failed"
if podman exec "$test_name" sh -c '
	for d in /proc/[0-9]*; do
		[ "$(cat "$d/comm" 2>/dev/null)" = sessd ] && exit 0
	done
	exit 1
'; then
	fail "sessd is still running after removal"
fi
for path in /usr/bin/sessd /etc/sessd/sessd.conf /etc/pam.d/sessd-example \
			/var/lib/sessd /run/sessd /etc/sv/sessd; do
	if podman exec "$test_name" test -e "$path"; then
		fail "$path remains after removal"
	fi
done
podman exec "$test_name" test ! -e /usr/lib/security/pam_sessd.so ||
	fail "PAM module remains after removal"
podman exec "$test_name" test ! -e /usr/lib64/security/pam_sessd.so ||
	fail "PAM module remains after removal"
[ "$pam_before" = "$(podman exec "$test_name" sh -c \
	'sha256sum /etc/pam.d/system-login /etc/pam.d/system-auth 2>/dev/null || true' |
	sha256sum | awk '{print $1}')" ] || fail "PAM configuration changed on removal"

echo "sessd-void: all checks passed"
