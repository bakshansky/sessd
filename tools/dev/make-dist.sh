#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Create the release source tarball from the committed tree.
#
# meson dist is useful for local smoke checks, but its tar headers carry the
# current directory mtime and the result is not byte-reproducible. `git archive`
# is reproducible for a single commit, but it embeds the commit ID in a PAX
# global header, so pinning checksums in the tree would change the tarball.
# Repack the exported tree with normalized metadata instead. packaging/** and
# the root debian symlink are export-ignored; the aarch64 cross file is kept in
# contrib/cross/.
set -eu

LC_ALL=C
export LC_ALL
umask 022

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
OUTPUT=${1:-"$ROOT/build-dist"}
# Version parsing lives in one place, otherwise this script and version.sh
# grow two copies of the meson.build grammar and one of them always drift.
. "$ROOT/tools/dev/version.sh"
VERSION=$SESSD_VERSION

# The checkout may be untrusted (e.g. git-owned on a self-hosted runner).
# Never let repo/system git config hook root into core.fsmonitor or
# core.hooksPath, and do not touch the index for read-only queries.
export GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_SYSTEM=/dev/null
export GIT_CONFIG_GLOBAL=/dev/null
git_s() {
	git -c core.hooksPath=/dev/null -c core.fsmonitor=false \
		-c core.pager=cat --no-optional-locks "$@"
}

if [ -z "$VERSION" ]; then
	echo "make-dist: cannot read the project version from meson.build" >&2
	exit 1
fi
if ! git_s -C "$ROOT" diff --quiet || ! git_s -C "$ROOT" diff --cached --quiet; then
	echo "make-dist: tracked files have uncommitted changes; commit them first" >&2
	exit 1
fi

mkdir -p "$OUTPUT"
TARBALL="$OUTPUT/sessd-$VERSION.tar.gz"
# Use the root commit for mtimes: a HEAD timestamp would move every time a
# packaging pin lands, so the same tree would produce a different tarball.
# SOURCE_DATE_EPOCH still wins when a caller needs a fixed date.
ROOT_COMMIT=$(git_s -C "$ROOT" rev-list --max-parents=0 HEAD | tail -n 1)
EPOCH=${SOURCE_DATE_EPOCH:-$(git_s -C "$ROOT" log -1 --format=%ct "$ROOT_COMMIT")}
STAGE=$(mktemp -d "${TMPDIR:-/tmp}/sessd-dist.XXXXXX")
trap 'rm -rf "$STAGE"' EXIT HUP INT TERM

git_s -C "$ROOT" archive --format=tar --prefix="sessd-$VERSION/" HEAD | tar -x -C "$STAGE"
tar --sort=name --format=gnu --mtime="@$EPOCH" --owner=0 --group=0 \
	--numeric-owner -C "$STAGE" -cf - "sessd-$VERSION" | gzip -n >"$TARBALL"
(
	cd "$OUTPUT"
	sha256sum "sessd-$VERSION.tar.gz" >"sessd-$VERSION.tar.gz.sha256sum"
)
echo "Created $TARBALL"
