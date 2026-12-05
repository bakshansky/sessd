#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Boot a Debian 13 aarch64 cloud image under qemu-system-aarch64, mount the
# source tree through virtiofs, build natively, and run the full test suite.
#
# This job is intentionally slower than the cross-build: it covers the
# netlink process connector, PAM, and the integration scripts that qemu-user
# cannot run. A cross-build checks that the code compile, but it cannot catch
# a kernel interface that only work in a real aarch64 guest.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
REPO=${1:-"$ROOT"}
BASE_IMAGE=${BASE_IMAGE:-/var/lib/sessd-aarch64/debian-13-genericcloud-arm64.qcow2}
IMAGE_URL=${IMAGE_URL:-https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-arm64.qcow2}
PORT=${PORT:-2222}
TMP=$(mktemp -d "${TMPDIR:-/var/tmp}/sessd-aarch64.XXXXXX")
QEMU_PID=
VIRTIOFSD_PID=
SSH_CMD=

fail() {
		echo "aarch64-qemu-system: $*" >&2
		if [ -n "$SSH_CMD" ]; then
				$SSH_CMD 'tail -80 /tmp/setup.log /tmp/build.log /tmp/test.log 2>/dev/null' \
						>&2 || true
		fi
		if [ -f "$TMP/console.log" ]; then
				echo "--- guest console" >&2
				tail -100 "$TMP/console.log" >&2 || true
		fi
		exit 1
}

cleanup() {
		if [ -n "$QEMU_PID" ]; then
				kill "$QEMU_PID" >/dev/null 2>&1 || true
		fi
		if [ -n "$VIRTIOFSD_PID" ]; then
				kill "$VIRTIOFSD_PID" >/dev/null 2>&1 || true
		fi
		sleep 1
		pkill -f "qemu-system-aarch64.*$TMP" >/dev/null 2>&1 || true
		pkill -f "virtiofsd.*$TMP" >/dev/null 2>&1 || true
		rm -rf "$TMP" 2>/dev/null || true
}
trap cleanup 0 1 2 15

[ "$(id -u)" -eq 0 ] || fail "must run as root"
[ -f "$REPO/meson.build" ] || fail "source tree not found under $REPO"

export DEBIAN_FRONTEND=noninteractive
need_host_packages=0
command -v qemu-system-aarch64 >/dev/null 2>&1 || need_host_packages=1
[ -x /usr/libexec/virtiofsd ] || command -v virtiofsd >/dev/null 2>&1 ||
		need_host_packages=1
command -v cloud-localds >/dev/null 2>&1 || need_host_packages=1
command -v qemu-img >/dev/null 2>&1 || need_host_packages=1
if [ "$need_host_packages" -eq 1 ]; then
		apt-get update -qq
		apt-get install -y -qq qemu-system-arm qemu-efi-aarch64 virtiofsd \
				cloud-image-utils openssh-client qemu-utils curl
fi
VIRTIOFSD=$(command -v virtiofsd 2>/dev/null || echo /usr/libexec/virtiofsd)
[ -x "$VIRTIOFSD" ] || fail "virtiofsd is unavailable"
[ -f /usr/share/AAVMF/AAVMF_CODE.fd ] || fail "AAVMF firmware is unavailable"

mkdir -p "$(dirname "$BASE_IMAGE")"
if [ ! -f "$BASE_IMAGE" ]; then
		curl -fL --retry 3 -o "$BASE_IMAGE.part" "$IMAGE_URL" ||
				fail "cannot download the aarch64 cloud image"
		mv "$BASE_IMAGE.part" "$BASE_IMAGE"
fi

qemu-img create -f qcow2 -F qcow2 -b "$BASE_IMAGE" "$TMP/disk.qcow2" \
		>/dev/null
cp /usr/share/AAVMF/AAVMF_VARS.fd "$TMP/AAVMF_VARS.fd"
ssh-keygen -q -t ed25519 -N '' -f "$TMP/id_ed25519"
pubkey=$(cat "$TMP/id_ed25519.pub")
cat >"$TMP/user-data" <<EOF
#cloud-config
hostname: sessd-aarch64
users:
	- name: ci
		sudo: ALL=(ALL) NOPASSWD:ALL
		shell: /bin/bash
		ssh_authorized_keys:
			- $pubkey
ssh_pwauth: false
disable_root: true
EOF
cat >"$TMP/meta-data" <<EOF
instance-id: sessd-aarch64-qemu-system
local-hostname: sessd-aarch64
EOF
cloud-localds "$TMP/seed.iso" "$TMP/user-data" "$TMP/meta-data"

"$VIRTIOFSD" --socket-path="$TMP/vhost-user-fs.sock" \
		--shared-dir="$REPO" --sandbox=none --cache=auto \
		>"$TMP/virtiofsd.log" 2>&1 &
VIRTIOFSD_PID=$!
i=0
while [ ! -S "$TMP/vhost-user-fs.sock" ] && [ "$i" -lt 60 ]; do
		sleep 0.5
		i=$((i + 1))
done
[ -S "$TMP/vhost-user-fs.sock" ] || {
		cat "$TMP/virtiofsd.log" >&2
		fail "virtiofsd did not create its socket"
}

qemu-system-aarch64 -M virt -cpu cortex-a72 -smp 2 -m 1024 \
		-object memory-backend-memfd,id=mem,size=1024M,share=on \
		-numa node,memdev=mem \
		-drive if=pflash,format=raw,readonly=on,file=/usr/share/AAVMF/AAVMF_CODE.fd \
		-drive if=pflash,format=raw,file="$TMP/AAVMF_VARS.fd" \
		-drive file="$TMP/disk.qcow2",if=virtio,format=qcow2 \
		-drive file="$TMP/seed.iso",if=virtio,format=raw,readonly=on \
		-netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$PORT-:22" \
		-device virtio-net-pci,netdev=net0 \
		-chardev "socket,id=char0,path=$TMP/vhost-user-fs.sock" \
		-device vhost-user-fs-pci,chardev=char0,tag=repo \
		-display none -serial "file:$TMP/console.log" \
		-pidfile "$TMP/qemu.pid" -daemonize
QEMU_PID=$(cat "$TMP/qemu.pid")
SSH_CMD="ssh -p $PORT -i $TMP/id_ed25519 -o StrictHostKeyChecking=no \
		-o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 \
		-o ServerAliveInterval=30 ci@127.0.0.1"
# shellcheck disable=SC2086
i=0
while [ "$i" -lt 180 ]; do
		if $SSH_CMD true 2>/dev/null; then
				break
		fi
		sleep 5
		i=$((i + 1))
done
# shellcheck disable=SC2086
$SSH_CMD true 2>/dev/null || fail "guest SSH did not become ready"
# shellcheck disable=SC2086
$SSH_CMD 'sudo cloud-init status --wait' || fail "cloud-init did not finish"
# shellcheck disable=SC2086
$SSH_CMD 'sudo mkdir -p /mnt/repo && sudo mount -t virtiofs -o ro repo /mnt/repo' ||
		fail "cannot mount the source tree through virtiofs"
# shellcheck disable=SC2086
$SSH_CMD 'test -f /mnt/repo/meson.build' || fail "virtiofs source tree is empty"

# Bound apt so a stuck mirror cannot consume the whole job.
# shellcheck disable=SC2086
$SSH_CMD 'sudo apt-get -o Acquire::http::Timeout=60 \
		-o Acquire::https::Timeout=60 -o Acquire::Retries=3 update -qq' ||
		fail "guest apt update failed"
# shellcheck disable=SC2086
$SSH_CMD 'sudo DEBIAN_FRONTEND=noninteractive apt-get \
		-o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 \
		-o Acquire::Retries=3 install -y -qq build-essential meson ninja-build \
		pkg-config libsqlite3-dev libjansson-dev libpam0g-dev libsystemd-dev \
		python3' || fail "guest dependency install failed"

# shellcheck disable=SC2086
$SSH_CMD 'rm -rf /home/ci/build-aarch64 &&
		meson setup /home/ci/build-aarch64 /mnt/repo -Dtests=true \
				>/tmp/setup.log 2>&1 &&
		meson compile -C /home/ci/build-aarch64 >/tmp/build.log 2>&1' ||
		fail "aarch64 build failed"

# Run the netlink test explicitly first: meson marks a TAP SKIP as a passing
# test, but this job exists to prove the process connector works in the VM.
# shellcheck disable=SC2086
$SSH_CMD 'sudo /home/ci/build-aarch64/tests/integration/test-pid-monitor-netlink \
		>/tmp/netlink.log 2>&1; cat /tmp/netlink.log; ! grep -q "# SKIP" /tmp/netlink.log' ||
		fail "pid-monitor netlink test skipped or failed"

# shellcheck disable=SC2086
$SSH_CMD '/home/ci/build-aarch64/sessd --version | grep -q "sessd 0.1.0" &&
		/home/ci/build-aarch64/clients/last2 --help >/dev/null' ||
		fail "sessd --version or last2 --help failed"

# shellcheck disable=SC2086
total=$($SSH_CMD 'meson test -C /home/ci/build-aarch64 --list | wc -l') ||
		fail "cannot list the guest tests"
# shellcheck disable=SC2016,SC2086
$SSH_CMD 'sudo meson test -C /home/ci/build-aarch64 --print-errorlogs \
		--timeout-multiplier 10 >/tmp/test.log 2>&1; rc=$?; cat /tmp/test.log; exit $rc' \
		>"$TMP/test.log" 2>&1 || {
		cat "$TMP/test.log" >&2
		fail "guest test suite failed"
}
ok=$(grep -E '^Ok:' "$TMP/test.log" | awk '{print $2}')
fail_count=$(grep -E '^Fail:' "$TMP/test.log" | awk '{print $2}')
timeout_count=$(grep -E '^Timeout:' "$TMP/test.log" | awk '{print $2}')
[ "$ok" = "$total" ] || fail "expected $total passing tests, got ${ok:-0}"
[ "$fail_count" = "0" ] || fail "$fail_count guest tests failed"
[ "$timeout_count" = "0" ] || fail "$timeout_count guest tests timed out"

echo "aarch64-qemu-system: $ok/$total tests passed on aarch64"
echo "aarch64-qemu-system: pid-monitor-netlink passed (no SKIP)"
