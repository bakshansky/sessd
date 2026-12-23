#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Root-owned, argv-pinned entrypoint for the four rootful trusted-only jobs
# (ci-slow.yml: rootful, pam-rootful, performance, pam-latency).
#
# This file is NOT wired into the current trusted-only working path: it is a
# future contract for infra to install as 0755 root:root at
# /usr/local/bin/trusted-only-root.sh (or /opt/sessd/trusted-only-root.sh) and
# allow via a single sudoers rule for the unprivileged runner user, e.g.:
#
#   git ALL=(root) NOPASSWD: /usr/local/bin/trusted-only-root.sh \
#       ^(--rootful|--pam-rootful|--performance|--pam-latency) --staging /opt/sessd/staging/[A-Za-z0-9._-]+$
#
# Combined with Defaults env_reset, secure_path and use_pty. The runner service
# itself must be switched to RUNNER_USER with SESSD_TRUSTED_ONLY_UNPRIV=1 only
# after this entrypoint and the staging bridge are deployed; until then the
# current root-owned runner service stays in place.
#
# Fixed root-owned recipes are dispatched by mode only: no `sh -c`, no shell
# interpolation of argv, no checkout path in root argv. The caller stages an
# unprivileged checkout into a fresh 0700 root:root tree via the root-only
# --stage constructor using the same staging bridge as systemd-vm
# (ops/runners/staging/stage_checkout.py and stage_validate.py), and passes
# only --staging <stage>. The stage is validated by fd with a SHA-256 receipt
# before any root code runs. Meson logs are written into <stage>/out so the
# workflow's anti-SKIP gates and artifacts can read them without a git-writable
# path in root argv. The root-owned recipes under /opt/sessd are pinned to a
# release tag by infra, not copied from the mutable git checkout at run time.
#
# Usage (root only; normally invoked via sudoers):
#   trusted-only-root.sh --stage BUILD_DIR REPO_DIR [MARKER]
#   trusted-only-root.sh (--rootful|--pam-rootful|--performance|--pam-latency) --staging STAGE_DIR

set -euo pipefail

readonly STAGING_PARENT="${STAGING_PARENT:-/opt/sessd/staging}"
readonly STAGE_CHECKOUT="${STAGE_CHECKOUT:-/opt/sessd/staging/stage_checkout.py}"
readonly STAGE_VALIDATE="${STAGE_VALIDATE:-/opt/sessd/staging/stage_validate.py}"
readonly ID_CHARS='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-'

die() { printf 'trusted-only-root: ERROR: %s\n' "$*" >&2; exit 2; }

[ "$(id -u)" -eq 0 ] || die "must run as root (uid 0)"

[ "$#" -ge 1 ] || die "missing mode"
mode="$1"
shift

case "$mode" in
	--stage)
		# Root-only constructor. Copies the unprivileged checkout and build
		# tree into a fresh 0700 root:root stage and prints the stage path.
		[ "$#" -ge 2 ] && [ "$#" -le 3 ] || die "usage: --stage BUILD_DIR REPO_DIR [MARKER]"
		build_dir="$1"
		repo_dir="$2"
		stage_id="$(python3 -c 'import secrets; print(secrets.token_hex(8))')"
		args=(--source "$repo_dir" --build "$build_dir" --out "$STAGING_PARENT" --id "$stage_id")
		if [ "$#" -eq 3 ]; then
			args+=(--marker "$3")
		fi
		exec python3 "$STAGE_CHECKOUT" "${args[@]}"
		;;
	--rootful|--pam-rootful|--performance|--pam-latency)
		# Whitelisted rootful recipes. Exactly two arguments: mode and stage.
		[ "$#" -eq 2 ] || die "usage: $mode --staging STAGE_DIR"
		[ "$1" = "--staging" ] || die "expected --staging as the second argument"
		stage="$2"
		# Single-component stage id under the root-owned staging parent.
		parent="${stage%/*}"
		stage_id="${stage##*/}"
		[ "$parent" = "$STAGING_PARENT" ] || die "stage must be under $STAGING_PARENT"
		[ -n "$stage_id" ] && [ "$stage_id" != "." ] && [ "$stage_id" != ".." ] \
			|| die "invalid stage id"
		case "$stage_id" in
			*[!"$ID_CHARS"]*) die "invalid stage id" ;;
		esac
		stage="$(python3 "$STAGE_VALIDATE" "$stage")" || die "stage validation failed"
		# Root-owned recipe scripts, provisioned out of band from a pinned
		# release (never from the git-controlled checkout). Fixed argv only.
		case "$mode" in
			--rootful)
				exec /opt/sessd/trusted-only/rootful.sh "$stage"
				;;
			--pam-rootful)
				exec /opt/sessd/trusted-only/pam-rootful.sh "$stage"
				;;
			--performance)
				exec /opt/sessd/trusted-only/performance.sh "$stage"
				;;
			--pam-latency)
				exec /opt/sessd/trusted-only/pam-latency.sh "$stage"
				;;
		esac
		;;
	*)
		die "unsupported mode: $mode"
		;;
esac
