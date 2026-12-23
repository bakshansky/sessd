#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Root-owned staging helper invoked only by the argv-validated sudoers wrapper
# (/usr/local/bin/live-state-systemd.sh --musl-build-test). It materializes a
# root-owned, link-free snapshot of the checkout, runs the fixed musl build+test
# entrypoint in alpine:3.22 with --cap-drop=ALL, and copies the Meson logs into
# the caller-owned output directory. The workflow never passes shell code or
# the git-controlled checkout path to root/podman.

set -euo pipefail

readonly SESSD_ROOT_DIR="${SESSD_ROOT_DIR:-/opt/sessd}"
readonly STAGING_ROOT="$SESSD_ROOT_DIR/staging"
readonly ENTRYPOINT="$SESSD_ROOT_DIR/musl-build-test-entrypoint.sh"
readonly REPO_ROOT="${REPO_ROOT:-/opt/actions-runner/_work}"

if [ "$(id -u)" -ne 0 ]; then
  printf '[musl-build-test] ERROR: must run as root\n' >&2
  exit 2
fi

if [ "$#" -ne 2 ]; then
  printf 'usage: %s CHECKOUT_DIR OUT_DIR\n' "$0" >&2
  exit 2
fi

checkout="$1"
out_dir="$2"

# The wrapper validates these paths; re-verify here in depth so no symlink,
# hardlink or group/world-writable component can redirect the root copy.
checkout="$(realpath -e -- "$checkout")"
if [ "${checkout#"$REPO_ROOT"/}" = "$checkout" ]; then
  printf '[musl-build-test] ERROR: checkout escapes %s: %s\n' "$REPO_ROOT" "$checkout" >&2
  exit 2
fi
if [ -L "$checkout" ]; then
  printf '[musl-build-test] ERROR: symlinked checkout: %s\n' "$checkout" >&2
  exit 2
fi
for component in "$STAGING_ROOT" "$out_dir"; do
  if [ -L "$component" ]; then
    printf '[musl-build-test] ERROR: symlinked path: %s\n' "$component" >&2
    exit 2
  fi
done
out_dir="$(realpath -e -- "$out_dir")"

# Copy file *contents* into fresh inodes under a 0700 root:root staging root.
# --no-dereference + -P rejects symlinks outright; .git, gitdir pointers and
# generated build dirs are excluded so container root never sees git metadata.
umask 077
mkdir -p "$STAGING_ROOT"
chown root:root "$STAGING_ROOT"
chmod 0700 "$STAGING_ROOT"
stage="$(mktemp -d "$STAGING_ROOT/musl.XXXXXXXX")"
trap 'find "$stage" -depth -print0 | xargs -0 -r rm -rf --' EXIT

mkdir -p "$stage/src" "$stage/out"
chown root:root "$stage" "$stage/src" "$stage/out"
chmod 0700 "$stage" "$stage/out"
chmod 0755 "$stage/src"

tar -C "$checkout" \
  --exclude=.git --exclude='build*' --exclude='__pycache__' \
  -cf - . \
  | tar -C "$stage/src" --no-dereference --no-same-owner --no-same-permissions -xf -

# Verify the snapshot is root-owned, link-free and mode-clean before mounting.
if [ -n "$(find "$stage" -type l -print -quit)" ] \
   || [ -n "$(find "$stage" ! -uid 0 -o ! -gid 0 -print -quit)" ] \
   || [ -n "$(find "$stage" -perm /022 -print -quit)" ] \
   || [ -n "$(find "$stage" -type f -links +1 -print -quit)" ] \
   || [ -e "$stage/src/.git" ]; then
  printf '[musl-build-test] ERROR: unsafe staged snapshot\n' >&2
  exit 2
fi
find "$stage/src" -type d -exec chmod 0755 {} +
find "$stage/src" -type f -exec chmod 0644 {} +

# The entrypoint is root-owned, fixed at provisioning time, never from git.
[ -f "$ENTRYPOINT" ] && [ ! -L "$ENTRYPOINT" ] && [ -x "$ENTRYPOINT" ] \
  || { printf '[musl-build-test] ERROR: entrypoint missing: %s\n' "$ENTRYPOINT" >&2; exit 2; }

rc=0
podman run --rm \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  --tmpfs /tmp:rw,nosuid,size=2g \
  -v "$stage/src:/src:ro" \
  -v "$stage/out:/out:rw" \
  -v "$ENTRYPOINT:/usr/local/bin/sessd-musl-build.sh:ro" \
  --entrypoint /usr/local/bin/sessd-musl-build.sh \
  alpine:3.22 \
  || rc=$?

# Copy the Meson logs out for the anti-SKIP gate and artifact upload.
for log in testlog.json testlog.txt; do
  if [ -f "$stage/out/$log" ]; then
    cat "$stage/out/$log" > "$out_dir/$log"
  fi
done

exit "$rc"
