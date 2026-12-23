#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Build.deb packages, run lintian, install them under systemd, check the
# service, clients and PAM layout, then purge and verify cleanup.
# Usage: sessd_package_test.sh REPO_DIR [BUILD_DIR]
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
REPO=${1:-"$ROOT"}
BUILD=${2:-}

# In the sandbox VM the git user may call only the sudoers wrapper, never apt
# or dpkg directly. Only the root-owned, staging-level marker (copied from
# /etc/sessd/sandbox-vm.marker by the sudoers wrapper after validation) may
# route --packages to sandbox_mac_vm.sh. A git-writable marker inside the
# checkout is ignored. BUILD_DIR is the prebuilt unprivileged build tree so
# that root does not invoke Meson/Ninja on git-controlled meson.build.
if [ -f "$REPO/../sandbox.marker" ] && [ ! -L "$REPO/../sandbox.marker" ]; then
	exec "$REPO/tests/integration/sandbox_mac_vm.sh" "$REPO" "$BUILD"
fi

TMP=$(mktemp -d /tmp/sessd-package.XXXXXX)
CONTAINERS=""

fail() {
	echo "sessd-package: $*" >&2
	for name in $CONTAINERS; do
		if podman container exists "$name" 2>/dev/null; then
			echo "--- podman logs $name" >&2
			podman logs "$name" 2>&1 | tail -80 >&2 || true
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
[ -d "$REPO/packaging/debian" ] || fail "debian packaging not found under $REPO"

if ! command -v podman >/dev/null 2>&1; then
	apt-get -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 -o Acquire::Retries=3 update -qq
	DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 -o Acquire::Retries=3 install -y -qq podman
fi
command -v podman >/dev/null 2>&1 || fail "podman is unavailable"

cat >"$TMP/build.sh" <<'BUILD'
#!/bin/sh
set -eu
apt-get -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 -o Acquire::Retries=3 update -qq
DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 -o Acquire::Retries=3 install -y -qq \
	build-essential debhelper meson ninja-build pkg-config \
	libaudit-dev libsqlite3-dev libjansson-dev libpam0g-dev \
	libsystemd-dev lintian
cd /work/source
dpkg-buildpackage -us -uc -b
lintian --fail-on error \
	/work/sessd_*.deb \
	/work/libpam-sessd_*.deb \
	/work/sessd-clients_*.deb \
	/work/sessd-tools_*.deb > /work/lintian.log 2>&1 || {
	cat /work/lintian.log
	exit 1
}
BUILD
chmod 0755 "$TMP/build.sh"

cat >"$TMP/Containerfile" <<'CONTAINERFILE'
ARG BASE_IMAGE
FROM ${BASE_IMAGE}
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 -o Acquire::Retries=3 update \
	&& apt-get -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 -o Acquire::Retries=3 install -y --no-install-recommends \
		systemd systemd-sysv dbus ca-certificates \
	&& rm -rf /var/lib/apt/lists/*
CMD ["/sbin/init"]
CONTAINERFILE

tag_for() {
	echo "$1" | tr ':/' '__'
}

wait_systemd() {
	name=$1
	i=0
	while [ "$i" -lt 120 ]; do
		state=$(podman exec "$name" systemctl is-system-running 2>/dev/null || true)
		case "$state" in
			running|degraded)
				return 0
				;;
		esac
		sleep 1
		i=$((i + 1))
	done
	return 1
}

check_installed() {
	name=$1
	file=$2
	podman exec "$name" test -e "$file" || fail "$file is missing after install"
}

check_purged() {
	name=$1
	file=$2
	if podman exec "$name" test -e "$file"; then
		fail "$file remains after purge"
	fi
}

run_target() {
	image=$1
	tag=$(tag_for "$image")
	work="$TMP/$tag"
	name="sessd-deb-$tag-$$"

	echo "sessd-package: $image: building"
	mkdir -p "$work/source"
	tar -C "$REPO" --exclude=.git --exclude='build*' --exclude='__pycache__' -cf - . |
		tar -C "$work/source" -xf -
	podman run --rm -v "$work:/work:Z" -v "$TMP/build.sh:/script:ro" "$image" sh /script ||
		fail "$image: dpkg-buildpackage failed"
	ls "$work"/sessd_*.deb "$work"/libpam-sessd_*.deb \
		"$work"/sessd-clients_*.deb "$work"/sessd-tools_*.deb >/dev/null 2>&1 ||
		fail "$image: expected .deb files were not produced"

	echo "sessd-package: $image: systemd image"
	podman build -q --build-arg BASE_IMAGE="$image" \
		-t "localhost/sessd-deb-test:$tag" -f "$TMP/Containerfile" "$TMP" ||
		fail "$image: systemd image build failed"

	podman run -d --name "$name" --privileged --systemd=always --cgroupns=host \
		-v "$work:/debs:ro" "localhost/sessd-deb-test:$tag" >/dev/null ||
		fail "$image: cannot start the systemd container"
	CONTAINERS="$CONTAINERS $name"
	wait_systemd "$name" || fail "$image: systemd did not become ready"

	podman exec "$name" apt-get -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 -o Acquire::Retries=3 update -qq || fail "$image: apt update failed"
	podman exec "$name" sh -c \
		'DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 -o Acquire::Retries=3 install -y /debs/sessd_*.deb /debs/libpam-sessd_*.deb /debs/sessd-clients_*.deb /debs/sessd-tools_*.deb' ||
		fail "$image: apt install failed"
	podman exec "$name" systemctl start sessd || fail "$image: sessd failed to start"
	[ "$(podman exec "$name" systemctl is-active sessd)" = "active" ] ||
		fail "$image: sessd is not active"
	podman exec "$name" /usr/sbin/sessd --version | grep -q "sessd 0.1.0" ||
		fail "$image: sessd --version failed"
	podman exec "$name" /usr/bin/last2 --help >/dev/null ||
		fail "$image: last2 --help failed"
	podman exec "$name" dpkg -L libpam-sessd | grep -qx /usr/share/pam-configs/sessd ||
		fail "$image: pam-configs/sessd is missing"
	podman exec "$name" dpkg -L libpam-sessd |
		grep -Eq '/usr/share/man/man8/pam_sessd\.8(\.gz)?$' ||
		fail "$image: pam_sessd.8 is missing from libpam-sessd"
	for f in /usr/share/doc/libpam-sessd/README.pam \
			 /etc/pam.d/sessd-example; do
		podman exec "$name" dpkg -L libpam-sessd | grep -qx "$f" ||
			fail "$image: $f is missing from libpam-sessd"
	done
	if podman exec "$name" dpkg -L sessd |
		grep -Eq '/usr/share/man/man8/pam_sessd\.8(\.gz)?$'; then
		fail "$image: pam_sessd.8 should belong to libpam-sessd"
	fi
	podman exec "$name" grep -q pam_sessd /etc/pam.d/common-session ||
		fail "$image: pam-auth-update did not install the session line"
	check_installed "$name" /usr/lib/systemd/system/sessd.service
	check_installed "$name" /usr/lib/tmpfiles.d/sessd.conf
	check_installed "$name" /usr/lib/sysusers.d/sessd.conf
	podman exec "$name" id sessd >/dev/null || fail "$image: sessd account was not created"
	check_installed "$name" /etc/sessd/sessd.conf

	# prerm stops the service and postrm removes state, but policy-rc.d in the
	# base image blocks every service action. Remove it first or purge would
	# "succeed" with the daemon still running.
	podman exec "$name" rm -f /usr/sbin/policy-rc.d
	podman exec "$name" sh -c \
		'DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 -o Acquire::Retries=3 purge -y sessd libpam-sessd sessd-clients sessd-tools' ||
		fail "$image: apt purge failed"
	state=$(podman exec "$name" systemctl is-active sessd 2>/dev/null || true)
	[ "$state" != "active" ] || fail "$image: sessd is still active after purge"
	if podman exec "$name" grep -q pam_sessd /etc/pam.d/common-session; then
		fail "$image: pam-auth-update left the session line after purge"
	fi
	check_purged "$name" /usr/sbin/sessd
	check_purged "$name" /usr/share/pam-configs/sessd
	check_purged "$name" /etc/sessd/sessd.conf
	check_purged "$name" /var/lib/sessd
	check_purged "$name" /run/sessd
	podman rm -f "$name" >/dev/null 2>&1 || true
	CONTAINERS=""
	echo "sessd-package: $image: install/purge ok"
}

for image in debian:13 debian:12 ubuntu:24.04 ubuntu:22.04; do
	run_target "$image"
done

echo "sessd-package: all targets passed"
