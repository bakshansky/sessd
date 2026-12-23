#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Build RPM packages on Fedora, Rocky Linux, and openSUSE, install them under
# systemd, check the service, clients and PAM layout, then remove and verify cleanup.
# Usage: sessd_rpm_package_test.sh REPO_DIR
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
REPO=${1:-"$ROOT"}
TMP=$(mktemp -d /tmp/sessd-rpm.XXXXXX)
CONTAINERS=""
TARGETS=${TARGETS:-"fedora:42 rockylinux:10 opensuse/tumbleweed"}

fail() {
	echo "sessd-rpm: $*" >&2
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
[ -d "$REPO/packaging/rpm" ] || fail "RPM packaging not found under $REPO"

if ! command -v podman >/dev/null 2>&1; then
	apt-get update -qq
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq podman
fi
command -v podman >/dev/null 2>&1 || fail "podman is unavailable"

cat >"$TMP/setup.sh" <<'SETUP'
#!/bin/sh
set -eu

if command -v dnf >/dev/null 2>&1; then
	. /etc/os-release
	extra=""
	if [ "${ID:-}" = "rocky" ]; then
		extra="--enablerepo=crb"
	fi
	if ! dnf install -y $extra \
		rpm-build gcc meson ninja-build pkgconf-pkg-config \
		sqlite-devel jansson-devel pam-devel systemd-devel audit-devel \
		systemd-rpm-macros git tar gzip >/tmp/packages.log 2>&1; then
		tail -80 /tmp/packages.log >&2
		exit 1
	fi
elif command -v zypper >/dev/null 2>&1; then
	zypper --non-interactive refresh >/tmp/packages.log 2>&1 || {
		tail -80 /tmp/packages.log >&2
		exit 1
	}
	if ! zypper --non-interactive install -y \
		rpm-build gcc meson ninja pkgconf-pkg-config \
		sqlite3-devel libjansson-devel pam-devel systemd-devel libaudit-devel \
		systemd-rpm-macros git tar gzip >>/tmp/packages.log 2>&1; then
		tail -80 /tmp/packages.log >&2
		exit 1
	fi
else
	echo "unsupported package manager" >&2
	exit 1
fi
SETUP
chmod 0755 "$TMP/setup.sh"

cat >"$TMP/build.sh" <<'BUILD'
#!/bin/sh
set -eu

cd /work/source
# Use the reproducible release tarball.
git -c core.hooksPath=/dev/null -c core.fsmonitor=false \
	-c safe.directory=/work/source --no-optional-locks status --porcelain >/dev/null
tools/dev/make-dist.sh /tmp/sessd-dist >/dev/null

top=/work/rpmbuild
mkdir -p "$top/BUILD" "$top/RPMS" "$top/SOURCES" "$top/SPECS" "$top/SRPMS"
cp packaging/rpm/sessd.spec "$top/SPECS/"
# The spec derives Source1-3 from Source0 in %prep; one archive suffices.
cp /tmp/sessd-dist/sessd-0.1.0.tar.gz "$top/SOURCES/"
rpmbuild --define "_topdir $top" -ba "$top/SPECS/sessd.spec"
BUILD
chmod 0755 "$TMP/build.sh"

cat >"$TMP/Containerfile" <<'CONTAINERFILE'
ARG BASE_IMAGE
FROM ${BASE_IMAGE}
ENV container=podman
RUN if command -v dnf >/dev/null 2>&1; then \
		dnf -y install systemd dbus ca-certificates && dnf clean all; \
	else \
		zypper --non-interactive refresh && \
		zypper --non-interactive install -y systemd dbus-1 ca-certificates && \
		zypper clean -a; \
	fi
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

pam_sum() {
	name=$1
	podman exec "$name" sh -c 'sha256sum /etc/pam.d/system-auth 2>/dev/null || true' |
		awk '{print $1}'
}

check_installed() {
	name=$1
	file=$2
	podman exec "$name" test -e "$file" || fail "expected $file after install"
}

check_purged() {
	name=$1
	file=$2
	if podman exec "$name" test -e "$file"; then
		fail "$file remains after removal"
	fi
}

run_target() {
	image=$1
	tag=$(tag_for "$image")
	work="$TMP/$tag"
	name="sessd-rpm-$tag-$$"
	arch=""

	echo "sessd-rpm: $image: building"
	mkdir -p "$work/source" "$work/rpmbuild"
	tar -C "$REPO" --exclude='build*' --exclude='__pycache__' -cf - . |
		tar -C "$work/source" -xf -
	build_name="sessd-rpm-build-$tag-$$"
	podman run -d --name "$build_name" \
		-v "$work/source:/work/source:Z" -v "$work/rpmbuild:/work/rpmbuild:Z" \
		-v "$TMP/setup.sh:/setup:ro" -v "$TMP/build.sh:/script:ro" \
		"$image" sleep infinity >/dev/null ||
		fail "$image: cannot start the build container"
	CONTAINERS="$CONTAINERS $build_name"
	if ! podman exec "$build_name" sh /setup >"$TMP/setup-$tag.log" 2>&1; then
		tail -80 "$TMP/setup-$tag.log" >&2
		fail "$image: build dependencies failed"
	fi
	if ! podman exec "$build_name" sh /script >"$TMP/build-$tag.log" 2>&1; then
		tail -80 "$TMP/build-$tag.log" >&2
		fail "$image: rpmbuild failed"
	fi
	podman rm -f "$build_name" >/dev/null 2>&1 || true
	CONTAINERS=""
	ls "$work"/rpmbuild/RPMS/*/sessd-[0-9]*.rpm \
		"$work"/rpmbuild/RPMS/*/libpam-sessd-[0-9]*.rpm \
		"$work"/rpmbuild/RPMS/*/sessd-clients-[0-9]*.rpm \
		"$work"/rpmbuild/RPMS/*/sessd-tools-[0-9]*.rpm >/dev/null 2>&1 ||
		fail "$image: expected RPM files were not produced"

	echo "sessd-rpm: $image: systemd image"
	podman build -q --build-arg BASE_IMAGE="$image" \
		-t "localhost/sessd-rpm-test:$tag" -f "$TMP/Containerfile" "$TMP" ||
		fail "$image: systemd image build failed"

	podman run -d --name "$name" --privileged --systemd=always --cgroupns=host \
		-v "$work/rpmbuild/RPMS:/rpms:ro" "localhost/sessd-rpm-test:$tag" >/dev/null ||
		fail "$image: cannot start the systemd container"
	CONTAINERS="$CONTAINERS $name"
	wait_systemd "$name" || fail "$image: systemd did not become ready"

	arch=$(podman exec "$name" rpm --eval '%{_arch}')
	pam_before=$(pam_sum "$name")

	if podman exec "$name" sh -c 'command -v dnf >/dev/null 2>&1'; then
		podman exec "$name" sh -c "dnf install -y \
			/rpms/$arch/sessd-[0-9]*.rpm \
			/rpms/$arch/libpam-sessd-[0-9]*.rpm \
			/rpms/$arch/sessd-clients-[0-9]*.rpm \
			/rpms/$arch/sessd-tools-[0-9]*.rpm" ||
			fail "$image: rpm install failed"
	else
		podman exec "$name" sh -c "zypper --non-interactive install --allow-unsigned-rpm \
			/rpms/$arch/sessd-[0-9]*.rpm \
			/rpms/$arch/libpam-sessd-[0-9]*.rpm \
			/rpms/$arch/sessd-clients-[0-9]*.rpm \
			/rpms/$arch/sessd-tools-[0-9]*.rpm" ||
			fail "$image: rpm install failed"
	fi

	podman exec "$name" rpm -q sessd libpam-sessd sessd-clients sessd-tools >/dev/null ||
		fail "$image: expected packages are not installed"
	podman exec "$name" systemctl start sessd || fail "$image: sessd failed to start"
	[ "$(podman exec "$name" systemctl is-active sessd)" = "active" ] ||
		fail "$image: sessd is not active"
	podman exec "$name" /usr/sbin/sessd --version | grep -q "sessd 0.1.0" ||
		fail "$image: sessd --version failed"
	podman exec "$name" /usr/bin/last2 --help >/dev/null ||
		fail "$image: last2 --help failed"
	podman exec "$name" sh -c \
		'rpm -ql libpam-sessd | grep -q "/security/pam_sessd.so$"' ||
		fail "$image: PAM module is missing from libpam-sessd"
	podman exec "$name" sh -c \
		'rpm -ql libpam-sessd | grep -q "/README.pam$"' ||
		fail "$image: README.pam is missing"
	check_installed "$name" /etc/sessd/sessd.conf
	check_installed "$name" /etc/sessd/sessd.conf.example
	check_installed "$name" /etc/apparmor.d/usr.sbin.sessd
	check_installed "$name" /var/lib/sessd/spool
	check_installed "$name" /etc/pam.d/sessd-example
	podman exec "$name" systemctl cat sessd | grep -q '^ExecStart=/usr/sbin/sessd' ||
		fail "$image: sessd.service has an unexpected ExecStart"
	[ "$pam_before" = "$(pam_sum "$name")" ] ||
		fail "$image: package installation changed /etc/pam.d/system-auth"

	# Reinstall must keep state and leave the service active (%postun).
	podman exec "$name" touch /var/lib/sessd/upgrade-marker
	if podman exec "$name" sh -c 'command -v dnf >/dev/null 2>&1'; then
		podman exec "$name" sh -c "dnf reinstall -y \
			/rpms/$arch/sessd-[0-9]*.rpm \
			/rpms/$arch/libpam-sessd-[0-9]*.rpm \
			/rpms/$arch/sessd-clients-[0-9]*.rpm \
			/rpms/$arch/sessd-tools-[0-9]*.rpm" ||
			fail "$image: rpm reinstall failed"
	else
		podman exec "$name" sh -c "zypper --non-interactive install --force --allow-unsigned-rpm \
			/rpms/$arch/sessd-[0-9]*.rpm \
			/rpms/$arch/libpam-sessd-[0-9]*.rpm \
			/rpms/$arch/sessd-clients-[0-9]*.rpm \
			/rpms/$arch/sessd-tools-[0-9]*.rpm" ||
			fail "$image: rpm reinstall failed"
	fi
	podman exec "$name" test -e /var/lib/sessd/upgrade-marker ||
		fail "$image: upgrade removed state"
	podman exec "$name" rm -f /var/lib/sessd/upgrade-marker
	[ "$(podman exec "$name" systemctl is-active sessd)" = "active" ] ||
		fail "$image: sessd is not active after reinstall"

	# %preun stops the service; %postun removes state.
	if podman exec "$name" sh -c 'command -v dnf >/dev/null 2>&1'; then
		podman exec "$name" dnf remove -y sessd libpam-sessd sessd-clients sessd-tools ||
			fail "$image: rpm removal failed"
	else
		podman exec "$name" zypper --non-interactive remove -y \
			sessd libpam-sessd sessd-clients sessd-tools ||
			fail "$image: rpm removal failed"
	fi

	if podman exec "$name" rpm -q sessd >/dev/null 2>&1; then
		fail "$image: sessd is still installed"
	fi
	state=$(podman exec "$name" systemctl is-active sessd 2>/dev/null || true)
	[ "$state" != "active" ] || fail "$image: sessd is still active after removal"
	podman exec "$name" sh -c '! find /usr/lib /usr/lib64 -name pam_sessd.so 2>/dev/null | grep -q .' ||
		fail "$image: PAM module remains after removal"
	check_purged "$name" /usr/sbin/sessd
	check_purged "$name" /etc/sessd/sessd.conf
	check_purged "$name" /etc/pam.d/sessd-example
	check_purged "$name" /var/lib/sessd
	check_purged "$name" /run/sessd
	[ "$pam_before" = "$(pam_sum "$name")" ] ||
		fail "$image: package removal changed /etc/pam.d/system-auth"

	podman rm -f "$name" >/dev/null 2>&1 || true
	CONTAINERS=""
	echo "sessd-rpm: $image: install/remove ok"
}

for image in $TARGETS; do
	run_target "$image"
done

echo "sessd-rpm: all targets passed"
