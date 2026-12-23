#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Opt-in rootless counterpart of musl-build-test.sh. Installed root-owned by
# ops/runners/roles/systemd-vm.sh when SESSD_UNPRIVILEGED_MODES=1 is enabled;
# invoked only by systemd-vm-unprivileged.sh as the unprivileged runner user.
#
# Meson and Ninja run inside an Alpine container with --cap-drop=ALL in a user
# namespace; no staging bridge, no host-root Podman, no checkout path in root
# argv. The fixed root-owned entrypoint uses `meson test --no-rebuild`.
set -euo pipefail

readonly ENTRYPOINT="/opt/sessd/musl-build-test-entrypoint.sh"
readonly STORAGE_DRIVER="${CONTAINER_STORAGE_DRIVER:-vfs}"
readonly ROOTLESS_ROOT="$HOME/.local/share/containers"

err() { printf '[musl-build-test-unprivileged] %s\n' "$*" >&2; }

if [ "$(id -u)" -eq 0 ]; then
	err "ERROR: must run as the unprivileged runner user"
	exit 2
fi
[ -x "$ENTRYPOINT" ] || { err "ERROR: $ENTRYPOINT missing or not executable"; exit 2; }
[ -f "${1:-}/meson.build" ] || { err "ERROR: usage: $0 REPO_DIR"; exit 2; }
repo=$(cd -- "${1}" && pwd)

umask 077
out=$(mktemp -d "${TMPDIR:-/tmp}/sessd-musl-unpriv.XXXXXX")
trap 'rm -rf "$out"' EXIT

podman --root "$ROOTLESS_ROOT" --storage-driver "$STORAGE_DRIVER" \
	run --rm --cap-drop=ALL --security-opt=no-new-privileges \
	-v "$repo:/src:ro" -v "$ENTRYPOINT:/entrypoint.sh:ro" -v "$out:/out" \
	alpine:3.22 sh /entrypoint.sh
cat "$out/testlog.txt" 2>/dev/null || true
# Persist the Meson logs for the workflow's anti-SKIP gate before cleanup.
mkdir -p "$repo/musl-out"
for name in testlog.json testlog.txt; do
	if [ -f "$out/$name" ]; then
		cp -f "$out/$name" "$repo/musl-out/$name"
	fi
done
