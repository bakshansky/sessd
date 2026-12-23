#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Root-owned staging helper invoked only by the argv-validated sudoers wrapper
# (/usr/local/bin/live-state-systemd.sh --musl-build-test --staging <stage>).
# It runs the fixed musl build+test entrypoint in alpine:3.22 with
# --cap-drop=ALL against the fd-verified <stage>/src snapshot and copies the
# Meson logs into <stage>/out for the anti-SKIP gate and artifact upload. The
# workflow never passes shell code or the git-controlled checkout path to
# root/podman.

set -euo pipefail

readonly SESSD_ROOT_DIR="${SESSD_ROOT_DIR:-/opt/sessd}"
readonly STAGING_ROOT="$SESSD_ROOT_DIR/staging"
readonly STAGE_VALIDATE="$SESSD_ROOT_DIR/staging/stage_validate.py"
readonly ENTRYPOINT="$SESSD_ROOT_DIR/musl-build-test-entrypoint.sh"

if [ "$(id -u)" -ne 0 ]; then
	printf '[musl-build-test] ERROR: must run as root\n' >&2
	exit 2
fi

if [ "$#" -ne 1 ]; then
	printf 'usage: %s STAGE_DIR\n' "$0" >&2
	exit 2
fi

stage="$1"

# The generated wrapper has already verified every staged file by fd, rejected
# symlinks, hardlinks, .git and g+w, and checked the SHA-256 receipt. Re-verify
# the path shape here in depth so this root-owned helper cannot be redirected
# if invoked outside the wrapper.
case "$stage" in
	"$STAGING_ROOT/"*)
		stage_id="${stage#"$STAGING_ROOT"/}"
		if [ -z "$stage_id" ] || [ "$stage_id" = . ] || [ "$stage_id" = .. ] \
			|| ! [[ "$stage_id" =~ ^[A-Za-z0-9._-]+$ ]]; then
			printf '[musl-build-test] ERROR: invalid staging id: %s\n' "$stage" >&2
			exit 2
		fi
		;;
	*)
		printf '[musl-build-test] ERROR: stage escapes %s: %s\n' "$STAGING_ROOT" "$stage" >&2
		exit 2
		;;
esac
for component in "$STAGING_ROOT" "$stage"; do
	if [ -L "$component" ]; then
		printf '[musl-build-test] ERROR: symlinked stage path: %s\n' "$component" >&2
		exit 2
	fi
	ps="$(stat -c '%u:%g:%a' -- "$component" 2>/dev/null || printf '')"
	if [ "$ps" != "0:0:700" ]; then
		printf '[musl-build-test] ERROR: stage path must be 0700 root:root: %s (%s)\n' "$component" "$ps" >&2
		exit 2
	fi
done
stage="$(realpath -e -- "$stage")"
python3 -I "$STAGE_VALIDATE" "$stage" >/dev/null || {
	printf '[musl-build-test] ERROR: staged snapshot failed receipt validation\n' >&2
	exit 2
}

src="$stage/src"
out_dir="$stage/out"

# The entrypoint is root-owned, fixed at provisioning time, never from git.
[ -f "$ENTRYPOINT" ] && [ ! -L "$ENTRYPOINT" ] && [ -x "$ENTRYPOINT" ] \
	|| { printf '[musl-build-test] ERROR: entrypoint missing: %s\n' "$ENTRYPOINT" >&2; exit 2; }

rc=0
podman run --rm \
	--cap-drop=ALL \
	--security-opt=no-new-privileges \
	--tmpfs /tmp:rw,nosuid,size=2g \
	-v "$src:/src:ro" \
	-v "$out_dir:/out:rw" \
	-v "$ENTRYPOINT:/usr/local/bin/sessd-musl-build.sh:ro" \
	--entrypoint /usr/local/bin/sessd-musl-build.sh \
	alpine:3.22 \
	|| rc=$?

exit "$rc"
