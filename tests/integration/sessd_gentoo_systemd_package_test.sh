#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Build the Gentoo package with USE=systemd, start the unit, check files and
# clients, then unmerge and verify cleanup.
# Usage: sessd_gentoo_systemd_package_test.sh REPO_DIR
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
REPO=${1:-"$ROOT"}
TMP=$(mktemp -d "${TMPDIR:-/var/tmp}/sessd-gentoo-systemd.XXXXXX")
CONTAINERS=""

fail() {
	echo "sessd-gentoo-systemd: $*" >&2
	for name in $CONTAINERS; do
		if podman container exists "$name" 2>/dev/null; then
			echo "--- podman logs $name" >&2
			podman logs "$name" 2>&1 | tail -80 >&2 || true
			echo "--- emerge log $name" >&2
			podman exec "$name" cat /tmp/emerge.log 2>&1 >&2 || true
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
[ -d "$REPO/packaging/gentoo" ] || fail "Gentoo packaging not found under $REPO"
command -v podman >/dev/null 2>&1 || fail "podman is unavailable"

# Use the reproducible release tarball so the committed Manifest matches.
"$REPO/tools/dev/make-dist.sh" "$TMP/work" >/dev/null

name="sessd-gentoo-systemd-test-$$"
podman run -d --name "$name" --privileged --systemd=always --cgroupns=host \
	-v "$REPO:/repo:ro" -v "$TMP/work:/work" \
	gentoo/stage3:systemd /sbin/init >/dev/null ||
	fail "cannot start the Gentoo systemd container"
CONTAINERS="$name"

state=""
i=0
while [ "$i" -lt 180 ]; do
	state=$(podman exec "$name" systemctl is-system-running 2>/dev/null || true)
	case "$state" in running|degraded) break;; esac
	sleep 1
	i=$((i + 1))
done
[ "$state" = running ] || [ "$state" = degraded ] ||
	fail "systemd did not become ready (state: $state)"

podman exec "$name" sh -c 'emerge-webrsync' >"$TMP/sync.log" 2>&1 ||
	fail "emerge-webrsync failed"

podman exec "$name" sh -c '
	set -eu
	cp -a /repo/packaging/gentoo /var/db/repos/local
	mkdir -p /etc/portage/repos.conf /etc/portage/package.accept_keywords
	cat >/etc/portage/repos.conf/local.conf <<CONF
[local]
location = /var/db/repos/local
masters = gentoo
auto-sync = no
CONF
	echo "sys-apps/sessd ~amd64" >/etc/portage/package.accept_keywords/sessd
	cp /work/sessd-0.1.0.tar.gz /var/cache/distfiles/
' || fail "overlay setup failed"

podman exec "$name" sh -c \
	'USE="pam systemd" emerge --ask=n sys-apps/sessd' >"$TMP/emerge.log" 2>&1 ||
	{ tail -80 "$TMP/emerge.log" >&2; fail "emerge failed"; }

pam_before_raw=$(podman exec "$name" sh -c \
	'sha256sum /etc/pam.d/system-login /etc/pam.d/system-auth 2>/dev/null || true')
pam_before=$(printf '%s\n' "$pam_before_raw" | sha256sum | awk '{print $1}')

podman exec "$name" test -f /etc/sessd/sessd.conf ||
	fail "config is missing"
podman exec "$name" test -f /etc/pam.d/sessd-example ||
	fail "PAM example is missing"
podman exec "$name" test -f /usr/share/doc/sessd-0.1.0/README.pam.bz2 ||
	fail "README.pam is missing"
podman exec "$name" test -x /usr/sbin/sessd || fail "sessd is missing"
podman exec "$name" test -x /usr/bin/last2 || fail "last2 is missing"
podman exec "$name" test -x /usr/lib64/security/pam_sessd.so ||
	fail "pam_sessd.so is missing"
podman exec "$name" test -f /usr/lib/systemd/system/sessd.service ||
	fail "systemd unit is missing"
podman exec "$name" test -f /usr/lib/tmpfiles.d/sessd.conf ||
	fail "tmpfiles entry is missing"
podman exec "$name" test ! -e /etc/init.d/sessd ||
	fail "OpenRC script installed with systemd USE"

podman exec "$name" /usr/sbin/sessd --version | grep -q "sessd 0.1.0" ||
	fail "sessd --version failed"
podman exec "$name" /usr/bin/last2 --help >/dev/null || fail "last2 failed"
podman exec "$name" /usr/bin/lastlog2 --help >/dev/null || fail "lastlog2 failed"

podman exec "$name" systemctl start sessd || fail "systemd start failed"
[ "$(podman exec "$name" systemctl is-active sessd)" = active ] ||
	fail "sessd is not active"
podman exec "$name" test -d /var/lib/sessd/spool ||
	fail "state directory is missing"

pam_after_raw=$(podman exec "$name" sh -c \
	'sha256sum /etc/pam.d/system-login /etc/pam.d/system-auth 2>/dev/null || true')
pam_after=$(printf '%s\n' "$pam_after_raw" | sha256sum | awk '{print $1}')
if [ "$pam_before" != "$pam_after" ]; then
	echo "before: $pam_before_raw" >&2
	echo "after:  $pam_after_raw" >&2
	fail "PAM configuration changed"
fi

podman exec "$name" sh -c 'emerge --ask=n --unmerge sys-apps/sessd' \
	>"$TMP/unmerge.log" 2>&1 || fail "emerge --unmerge failed"

state=$(podman exec "$name" systemctl is-active sessd 2>/dev/null || true)
[ "$state" != active ] || fail "sessd is still active after unmerge"
for path in /usr/sbin/sessd /etc/sessd/sessd.conf \
			/usr/lib/systemd/system/sessd.service \
			/usr/lib/tmpfiles.d/sessd.conf /etc/pam.d/sessd-example \
			/var/lib/sessd /run/sessd \
			/usr/lib64/security/pam_sessd.so \
			/usr/share/doc/sessd-0.1.0; do
	if podman exec "$name" test -e "$path"; then
		fail "$path remains after unmerge"
	fi
done

pam_final_raw=$(podman exec "$name" sh -c \
	'sha256sum /etc/pam.d/system-login /etc/pam.d/system-auth 2>/dev/null || true')
pam_final=$(printf '%s\n' "$pam_final_raw" | sha256sum | awk '{print $1}')
if [ "$pam_before" != "$pam_final" ]; then
	echo "before: $pam_before_raw" >&2
	echo "final:  $pam_final_raw" >&2
	fail "PAM configuration changed on unmerge"
fi

echo "sessd-gentoo-systemd: all checks passed"
