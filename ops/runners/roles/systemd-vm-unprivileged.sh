#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Opt-in unprivileged dispatcher for the systemd-vm role. Installed root-owned
# by ops/runners/roles/systemd-vm.sh at /usr/local/bin/sessd-vm-unprivileged.sh,
# but NEVER activated unless infra sets BOTH:
#   - SESSD_UNPRIVILEGED_MODES=1 in the workflow/job environment, and
#   - root-owned 0644 /etc/sessd/unprivileged-modes.enabled after provisioning
#     /etc/subuid + /etc/subgid, rootless Podman (vfs/fuse-overlayfs +
#     slirp4netns) and `unshare -Ur true` for the runner user.
#
# With the opt-in off, workflows keep using the existing 16-mode sudoers
# wrapper with --stage/--staging, so no currently provisioned host changes
# behaviour. With the opt-in on, the modes listed here run as the unprivileged
# runner user (git) with rootless Podman and user namespaces: Meson, Ninja,
# REGENERATE_BUILD and packaging recipes never execute as host UID 0.
#
# The three host-root modes (--chaos, --systemd-privileges, and --packages with
# /etc/sessd/sandbox-vm.marker) must continue through the sudoers wrapper.
set -euo pipefail

readonly HELPER="/usr/local/bin/sessd-vm-unprivileged.sh"
readonly FLAG_FILE="/etc/sessd/unprivileged-modes.enabled"
readonly RUNNER_USER="${RUNNER_USER:-git}"
readonly ROOT_ONLY_MODES='--chaos|--systemd-privileges'
readonly UNPRIVILEGED_MODES='--coverage|--containerized|--packages|--rpm|--arch|--alpine|--void|--gentoo|--slackware-build|--slackware-install|--aarch64-cross|--aarch64-abi|--aarch64-system|--musl-build-test'
readonly MUSL_HELPER="${SESSD_MUSL_UNPRIVILEGED_HELPER:-/opt/sessd/musl-build-test-unprivileged.sh}"

err() { printf '[sessd-vm-unprivileged] %s\n' "$*" >&2; }

usage() {
	cat <<'EOF'
usage: sessd-vm-unprivileged.sh MODE [BUILD_DIR] [REPO_DIR]
opt-in unprivileged modes:
	--coverage --containerized --packages --rpm --arch --alpine --void --gentoo
	--slackware-build --slackware-install --aarch64-cross --aarch64-abi
	--aarch64-system --musl-build-test
host-root modes (use the sudoers wrapper instead):
	--chaos --systemd-privileges --packages with /etc/sessd/sandbox-vm.marker
EOF
}

if [ "${SESSD_UNPRIVILEGED_MODES:-0}" != "1" ]; then
	err "ERROR: opt-in disabled (set SESSD_UNPRIVILEGED_MODES=1 after infra provisioning)"
	exit 2
fi
if [ ! -f "$FLAG_FILE" ] || [ -L "$FLAG_FILE" ] ||
	[ "$(stat -c %u:%g:%a -- "$FLAG_FILE" 2>/dev/null || printf '')" != "0:0:644" ]; then
	err "ERROR: root-owned $FLAG_FILE is missing or has the wrong mode (0644)"
	exit 2
fi
if [ "$(id -u)" -eq 0 ]; then
	err "ERROR: this helper must never run as root; invoke it as $RUNNER_USER"
	exit 2
fi
if [ "$(id -un)" != "$RUNNER_USER" ]; then
	err "ERROR: expected runner user $RUNNER_USER, got $(id -un)"
	exit 2
fi
if ! unshare -Ur true >/dev/null 2>&1; then
	err "ERROR: user namespaces unavailable (unshare -Ur true failed)"
	exit 2
fi
if ! command -v podman >/dev/null 2>&1; then
	err "ERROR: rootless podman is not installed"
	exit 2
fi

# Rootless Podman store: never /var/lib/containers (root's store).
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
export CONTAINER_ROOT="${CONTAINER_ROOT:-$HOME/.local/share/containers}"
export CONTAINER_STORAGE_DRIVER="${CONTAINER_STORAGE_DRIVER:-vfs}"
export PODMAN_ROOT="$CONTAINER_ROOT"
export PODMAN_STORAGE_DRIVER="$CONTAINER_STORAGE_DRIVER"
# Callers of podman in the integration scripts honour these overrides; for
# scripts that call `podman` directly, a rootless podman wrapper is used below.
export SESSD_PODMAN_ROOTLESS=1

mode=${1:-}
if [ -z "$mode" ] || [ "$mode" = -h ] || [ "$mode" = --help ]; then
	usage
	exit 0
fi
shift

case "$mode" in
	$ROOT_ONLY_MODES)
		err "ERROR: $mode requires host root; use the sudoers wrapper"
		exit 2
		;;
	$UNPRIVILEGED_MODES) ;;
	*)
		err "ERROR: unsupported mode: $mode"
		usage >&2
		exit 2
		;;
esac

# The sandbox-mac marker is host-root-only: --packages with the marker must go
# through the sudoers wrapper. A git-writable marker is never trusted.
if [ "$mode" = --packages ] && [ -f /etc/sessd/sandbox-vm.marker ]; then
	err "ERROR: sandbox-vm.marker present; --packages must use the sudoers wrapper"
	exit 2
fi

case "$mode" in
	--musl-build-test)
		# Rootless Alpine container with --cap-drop=ALL; no staging bridge and
		# no host checkout bind mount from root. The helper must be provisioned
		# root-owned alongside the opt-in flag.
		[ -x "$MUSL_HELPER" ] || { err "ERROR: $MUSL_HELPER missing or not executable"; exit 2; }
		exec "$MUSL_HELPER" "$@"
		;;
	--coverage)
		# Unprivileged Meson build + gcovr; the root-only live-state checks
		# remain a separate sudoers-wrapper step.
		build=${1:-build-vm}
		repo=${2:-$PWD}
		meson setup "$build" "$repo" -Dtests=true -Dsystemd=enabled
		ninja -C "$build"
		meson test -C "$build" live-state --no-rebuild --print-errorlogs
		;;
	--containerized)
		# Rootless Podman in a user namespace; --pid=host/--network=host and
		# --cap-add=NET_ADMIN are evaluated in the userns, not on the host.
		build=${1:-build-vm}
		repo=${2:-$PWD}
		exec "$repo/tests/integration/sessd_containerized.sh" "$build" "$repo"
		;;
	--packages)
		repo=${1:-$PWD}
		exec "$repo/tests/integration/sessd_package_test.sh" "$repo"
		;;
	--rpm)
		repo=${1:-$PWD}
		exec "$repo/tests/integration/sessd_rpm_package_test.sh" "$repo"
		;;
	--arch)
		repo=${1:-$PWD}
		exec "$repo/tests/integration/sessd_arch_package_test.sh" "$repo"
		;;
	--alpine)
		repo=${1:-$PWD}
		exec "$repo/tests/integration/sessd_alpine_package_test.sh" "$repo"
		;;
	--void)
		repo=${1:-$PWD}
		exec "$repo/tests/integration/sessd_void_package_test.sh" "$repo"
		;;
	--gentoo)
		repo=${1:-$PWD}
		"$repo/tests/integration/sessd_gentoo_package_test.sh" "$repo"
		exec "$repo/tests/integration/sessd_gentoo_systemd_package_test.sh" "$repo"
		;;
	--slackware-build)
		repo=${1:-$PWD}
		exec "$repo/tests/integration/sessd_slackware_package_test.sh" "$repo" build
		;;
	--slackware-install)
		repo=${1:-$PWD}
		exec "$repo/tests/integration/sessd_slackware_package_test.sh" "$repo" install
		;;
	--aarch64-cross)
		repo=${1:-$PWD}
		exec "$repo/tests/integration/aarch64_cross_test.sh" "$repo"
		;;
	--aarch64-abi)
		repo=${1:-$PWD}
		exec "$repo/tests/integration/aarch64_abi_test.sh" "$repo"
		;;
	--aarch64-system)
		# QEMU/virtiofsd run as the unprivileged user with the guest image and
		# scratch files under $HOME/.cache/sessd-aarch64.
		repo=${1:-$PWD}
		exec "$repo/tests/integration/aarch64_qemu_system_test.sh" "$repo"
		;;
esac
