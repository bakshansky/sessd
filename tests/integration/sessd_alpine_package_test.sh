#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Build the Alpine packages from the release tarball, install them, check the
# service, clients and PAM layout, then remove and verify cleanup.
# Usage: sessd_alpine_package_test.sh REPO_DIR
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
REPO=${1:-"$ROOT"}
TMP=$(mktemp -d /tmp/sessd-alpine.XXXXXX)
CONTAINERS=""

fail() {
	echo "sessd-alpine: $*" >&2
	for name in $CONTAINERS; do
		if podman container exists "$name" 2>/dev/null; then
			echo "--- podman logs $name" >&2
			podman logs "$name" 2>&1 | tail -80 >&2 || true
			echo "--- service log $name" >&2
			podman exec "$name" sh -c 'logread 2>/dev/null | grep -i sessd || cat /var/log/sessd.log' 2>&1 >&2 || true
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
[ -d "$REPO/packaging/alpine" ] || fail "Alpine packaging not found under $REPO"
command -v podman >/dev/null 2>&1 || fail "podman is unavailable"

mkdir -p "$TMP/work" "$TMP/packages"

cat >"$TMP/build.sh" <<'BUILD'
#!/bin/sh
set -eu
apk update >/tmp/apk.log 2>&1
apk add alpine-sdk openrc meson git tar gzip sqlite-dev jansson-dev linux-pam-dev linux-headers >/tmp/apk.log 2>&1
adduser -D builder
addgroup builder abuild
chown builder /work
git -c core.hooksPath=/dev/null -c core.fsmonitor=false \
	-c safe.directory=/repo --no-optional-locks status --porcelain >/dev/null
cd /repo
tools/dev/make-dist.sh /tmp/dist >/dev/null
cp /tmp/dist/sessd-0.1.0.tar.gz /work/
# The pre-install script creates the account before files are unpacked.
cp /repo/packaging/alpine/APKBUILD \
	/repo/packaging/alpine/sessd.pre-install \
	/repo/packaging/alpine/sessd.pre-deinstall \
	/repo/packaging/alpine/sessd.post-deinstall \
	/repo/packaging/alpine/sessd.post-upgrade \
	/work/
chown builder /work/*
su - builder -c 'abuild-keygen -a -n'
cp /home/builder/.abuild/*.rsa.pub /etc/apk/keys/
su - builder -c 'cd /work && abuild checksum && abuild -r'
mkdir -p /work/out
find /home/builder /work -name '*.apk' -exec cp {} /work/out/ \;
BUILD
chmod 0755 "$TMP/build.sh"

build_name="sessd-alpine-build-$$"
podman run -d --name "$build_name" \
	-v "$REPO:/repo:Z" -v "$TMP/work:/work:Z" -v "$TMP/build.sh:/script:ro" \
	alpine:3.22 sleep infinity >/dev/null ||
	fail "cannot start the Alpine build container"
CONTAINERS="$CONTAINERS $build_name"
podman exec "$build_name" sh /script >"$TMP/build.log" 2>&1 || {
	tail -100 "$TMP/build.log" >&2
	fail "abuild failed"
}
podman cp "$build_name:/work/out/." "$TMP/packages/" ||
	fail "cannot copy built APKs"
ls "$TMP/packages"/*.apk >/dev/null 2>&1 || fail "abuild produced no APKs"
podman rm -f "$build_name" >/dev/null 2>&1 || true
CONTAINERS=""

test_name="sessd-alpine-test-$$"
podman run -d --init --name "$test_name" \
	-v "$TMP/packages:/packages:ro" alpine:3.22 sleep infinity >/dev/null ||
	fail "cannot start the Alpine test container"
CONTAINERS="$CONTAINERS $test_name"

podman exec "$test_name" sh -c 'apk update >/tmp/apk.log 2>&1' ||
	fail "apk update failed"
pam_before=$(podman exec "$test_name" sh -c \
	'sha256sum /etc/pam.d/base-session 2>/dev/null || true' | awk '{print $1}')

podman exec "$test_name" sh -c 'apk add --allow-untrusted /packages/sessd-*.apk' ||
	fail "apk install failed"
podman exec "$test_name" sh -c 'apk info -L sessd-pam | grep -E "pam_sessd.so|README.pam|sessd-example"' ||
	fail "PAM files are missing"
podman exec "$test_name" test -e /etc/init.d/sessd ||
	fail "OpenRC script is missing"
podman exec "$test_name" test -e /etc/sessd/sessd.conf ||
	fail "config is missing"
podman exec "$test_name" sh -c 'mkdir -p /run/openrc && touch /run/openrc/softlevel'
podman exec "$test_name" rc-service sessd start || fail "OpenRC start failed"
podman exec "$test_name" rc-service sessd status >/dev/null ||
	fail "OpenRC service is not running"
podman exec "$test_name" /usr/sbin/sessd --version | grep -q "sessd 0.1.0" ||
	fail "sessd --version failed"
podman exec "$test_name" /usr/bin/last2 --help >/dev/null ||
	fail "last2 --help failed"
podman exec "$test_name" /usr/bin/lastlog2 --help >/dev/null ||
	fail "lastlog2 --help failed"
[ "$pam_before" = "$(podman exec "$test_name" sh -c \
	'sha256sum /etc/pam.d/base-session 2>/dev/null || true' | awk '{print $1}')" ] ||
	fail "package installation changed a PAM file"

# pre-deinstall stops the service; post-deinstall removes state.
podman exec "$test_name" sh -c \
	'apk del sessd sessd-pam sessd-clients sessd-tools sessd-doc' ||
	fail "apk removal failed"
if podman exec "$test_name" sh -c 'ps -ef | grep -q "[s]essd"'; then
	fail "sessd is still running after removal"
fi
podman exec "$test_name" sh -c \
	'! find /usr/lib -name pam_sessd.so 2>/dev/null | grep -q .' ||
	fail "PAM module remains after removal"
for path in /usr/sbin/sessd /etc/init.d/sessd /etc/sessd/sessd.conf \
			/etc/pam.d/sessd-example /var/lib/sessd /run/sessd /var/log/sessd.log; do
	if podman exec "$test_name" test -e "$path"; then
		fail "$path remains after removal"
	fi
done
[ "$pam_before" = "$(podman exec "$test_name" sh -c \
	'sha256sum /etc/pam.d/base-session 2>/dev/null || true' | awk '{print $1}')" ] ||
	fail "package removal changed a PAM file"

echo "sessd-alpine: all checks passed"
