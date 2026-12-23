#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Build the Arch package, install it under systemd, check the service, clients
# and PAM layout, reinstall, then remove and verify cleanup.
# Usage: sessd_arch_package_test.sh REPO_DIR
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
REPO=${1:-"$ROOT"}
TMP=$(mktemp -d /tmp/sessd-arch.XXXXXX)
CONTAINERS=""

fail() {
	echo "sessd-arch: $*" >&2
	for name in $CONTAINERS; do
		if podman container exists "$name" 2>/dev/null; then
			echo "--- podman logs $name" >&2
			podman logs "$name" 2>&1 | tail -80 >&2 || true
			echo "--- journal $name" >&2
			podman exec "$name" journalctl -u sessd --no-pager -n 80 2>&1 >&2 || true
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
[ -d "$REPO/packaging/arch" ] || fail "Arch packaging not found under $REPO"
command -v podman >/dev/null 2>&1 || fail "podman is unavailable"

mkdir -p "$TMP/work" "$TMP/packages"

cat >"$TMP/build.sh" <<'BUILD'
#!/bin/sh
set -eu
pacman -Syu --noconfirm --needed \
	meson ninja gcc pkgconf sqlite jansson pam systemd audit doxygen python git \
	fakeroot >/tmp/pacman.log 2>&1
useradd -m builder
chown builder /work
git -c core.hooksPath=/dev/null -c core.fsmonitor=false \
	-c safe.directory=/repo --no-optional-locks status --porcelain >/dev/null
cd /repo
tools/dev/make-dist.sh /tmp/dist >/dev/null
cp /tmp/dist/sessd-0.1.0.tar.gz /work/
cp /repo/packaging/arch/PKGBUILD /repo/packaging/arch/sessd.install \
	/repo/packaging/arch/libpam-sessd.install /work/
chown builder /work/*
su - builder -c 'cd /work && makepkg -f --nodeps'
BUILD
chmod 0755 "$TMP/build.sh"

cat >"$TMP/Containerfile" <<'CONTAINERFILE'
ARG BASE_IMAGE
FROM ${BASE_IMAGE}
ENV container=podman
RUN pacman -Syu --noconfirm --needed systemd dbus sqlite jansson \
	&& pacman -Scc --noconfirm
CMD ["/sbin/init"]
CONTAINERFILE

build_name="sessd-arch-build-$$"
podman run -d --name "$build_name" \
	-v "$REPO:/repo:Z" -v "$TMP/work:/work:Z" -v "$TMP/build.sh:/script:ro" \
	archlinux:base-devel sleep infinity >/dev/null ||
	fail "cannot start the Arch build container"
CONTAINERS="$CONTAINERS $build_name"
podman exec "$build_name" sh /script >"$TMP/build.log" 2>&1 || {
	tail -100 "$TMP/build.log" >&2
	fail "makepkg failed"
}
ls "$TMP/work"/*.pkg.tar.zst >/dev/null 2>&1 || fail "makepkg produced no packages"
cp "$TMP/work"/*.pkg.tar.zst "$TMP/packages/"
podman rm -f "$build_name" >/dev/null 2>&1 || true
CONTAINERS=""

podman build -q --build-arg BASE_IMAGE=archlinux:base-devel \
	-t "localhost/sessd-arch-test:$$" -f "$TMP/Containerfile" "$TMP" ||
	fail "Arch systemd image build failed"

test_name="sessd-arch-test-$$"
podman run -d --name "$test_name" --privileged --systemd=always --cgroupns=host \
	-v "$TMP/packages:/packages:ro" "localhost/sessd-arch-test:$$" >/dev/null ||
	fail "cannot start the Arch systemd container"
CONTAINERS="$CONTAINERS $test_name"
state=""
i=0
while [ "$i" -lt 120 ]; do
	state=$(podman exec "$test_name" systemctl is-system-running 2>/dev/null || true)
	case "$state" in running|degraded) break;; esac
	sleep 1
	i=$((i + 1))
done
[ "$state" = running ] || [ "$state" = degraded ] || fail "systemd did not become ready"

pam_before=$(podman exec "$test_name" sh -c \
	'sha256sum /etc/pam.d/system-auth /etc/pam.d/system-login 2>/dev/null || true' |
	sha256sum | awk '{print $1}')

podman exec "$test_name" sh -c 'pacman -U --noconfirm \
	/packages/sessd-[0-9]*.pkg.tar.zst \
	/packages/libpam-sessd-[0-9]*.pkg.tar.zst \
	/packages/sessd-clients-[0-9]*.pkg.tar.zst \
	/packages/sessd-tools-[0-9]*.pkg.tar.zst' ||
	fail "pacman install failed"
podman exec "$test_name" pacman -Q sessd libpam-sessd sessd-clients sessd-tools >/dev/null ||
	fail "expected packages are not installed"
podman exec "$test_name" systemctl start sessd || fail "sessd failed to start"
[ "$(podman exec "$test_name" systemctl is-active sessd)" = active ] ||
	fail "sessd is not active"
podman exec "$test_name" /usr/bin/sessd --version | grep -q "sessd 0.1.0" ||
	fail "sessd --version failed"
podman exec "$test_name" /usr/bin/last2 --help >/dev/null ||
	fail "last2 --help failed"
podman exec "$test_name" /usr/bin/sessd-lastlog2 --help >/dev/null ||
	fail "sessd-lastlog2 --help failed"
podman exec "$test_name" test -e /usr/share/man/man1/sessd-lastlog2.1 ||
	fail "sessd-lastlog2.1 man page is missing"
# Shared files must belong to exactly one package: if two own the same config
# or profile, removing one leave the other's file behind and break the next
# install.
podman exec "$test_name" sh -c \
	'[ "$(pacman -Ql sessd libpam-sessd sessd-clients sessd-tools |
		 grep -c "/etc/sessd/sessd.conf.example")" -eq 1 ]' ||
	fail "sessd.conf.example is owned by more than one package"
podman exec "$test_name" sh -c \
	'[ "$(pacman -Ql sessd libpam-sessd sessd-clients sessd-tools |
		 grep -c "/etc/apparmor.d/usr.sbin.sessd")" -eq 1 ]' ||
	fail "AppArmor profile is owned by more than one package"
podman exec "$test_name" sh -c \
	'pacman -Ql libpam-sessd | grep -E "pam_sessd.so|README.pam|sessd-example"' ||
	fail "PAM files are missing"
podman exec "$test_name" test -d /var/lib/sessd/spool ||
	fail "state directory is missing"
podman exec "$test_name" test -e /etc/sessd/sessd.conf ||
	fail "config is missing"
podman exec "$test_name" test -e /etc/pam.d/sessd-example ||
	fail "PAM example is missing"
[ "$pam_before" = "$(podman exec "$test_name" sh -c \
	'sha256sum /etc/pam.d/system-auth /etc/pam.d/system-login 2>/dev/null || true' |
	sha256sum | awk '{print $1}')" ] ||
	fail "package installation changed a PAM file"

# Reinstall must keep state (post_upgrade): a marker file is enough to catch an
# upgrade script that wipe /var/lib/sessd by mistake.
podman exec "$test_name" touch /var/lib/sessd/upgrade-marker
podman exec "$test_name" sh -c 'pacman -U --noconfirm \
	/packages/sessd-[0-9]*.pkg.tar.zst \
	/packages/libpam-sessd-[0-9]*.pkg.tar.zst \
	/packages/sessd-clients-[0-9]*.pkg.tar.zst \
	/packages/sessd-tools-[0-9]*.pkg.tar.zst' ||
	fail "pacman reinstall failed"
podman exec "$test_name" test -e /var/lib/sessd/upgrade-marker ||
	fail "upgrade removed state"
podman exec "$test_name" rm -f /var/lib/sessd/upgrade-marker
[ "$(podman exec "$test_name" systemctl is-active sessd)" = active ] ||
	fail "sessd is not active after reinstall"

# pre_remove stops the service and post_remove deletes state; check both,
# because a package that disappear while sessd is still running leave a live
# daemon with no files on disk.
podman exec "$test_name" pacman -Rns --noconfirm \
	sessd libpam-sessd sessd-clients sessd-tools ||
	fail "pacman removal failed"
state=$(podman exec "$test_name" systemctl is-active sessd 2>/dev/null || true)
[ "$state" != active ] || fail "sessd is still active after removal"
podman exec "$test_name" sh -c \
	'! find /usr/lib -name pam_sessd.so 2>/dev/null | grep -q .' ||
	fail "PAM module remains after removal"
for path in /usr/bin/sessd /etc/sessd/sessd.conf /etc/pam.d/sessd-example \
			/var/lib/sessd /run/sessd; do
	if podman exec "$test_name" test -e "$path"; then
		fail "$path remains after removal"
	fi
done
[ "$pam_before" = "$(podman exec "$test_name" sh -c \
	'sha256sum /etc/pam.d/system-auth /etc/pam.d/system-login 2>/dev/null || true' |
	sha256sum | awk '{print $1}')" ] ||
	fail "package removal changed a PAM file"

echo "sessd-arch: all checks passed"
