#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
# Launch a daemon with NoNewPrivileges=yes and zero-capability semantics on
# developer runners where the host does not already enforce that contract.
#
# When invoked as root, re-exec as the unprivileged 'sessd' account with an
# empty bounding set and NoNewPrivs=1 so require_unprivileged() accepts it.
if [ "$(id -u)" -eq 0 ]; then
	if ! id sessd >/dev/null 2>&1; then
		echo "daemon_launcher: root requires the unprivileged 'sessd' user" >&2
		exit 1
	fi
	if ! command -v setpriv >/dev/null 2>&1; then
		echo "daemon_launcher: setpriv is required when running as root" >&2
		exit 1
	fi
	exec setpriv --reuid=sessd --regid=sessd --clear-groups \
		--bounding-set=-all --no-new-privs -- "$@"
fi
if [ "$(awk '/^NoNewPrivs:/{print $2}' /proc/self/status)" != "1" ] &&
   command -v capsh >/dev/null 2>&1; then
	exec capsh --caps= --no-new-privs -- -c 'exec "$@"' sh "$@"
fi
exec "$@"
