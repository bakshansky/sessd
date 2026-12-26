#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
# Launch a daemon with NoNewPrivileges=yes semantics on developer runners
# where the host does not already enforce NoNewPrivs=1.
if [ "$(awk '/^NoNewPrivs:/{print $2}' /proc/self/status)" != "1" ] &&
   command -v capsh >/dev/null 2>&1; then
	exec capsh --caps= --no-new-privs -- -c 'exec "$@"' sh "$@"
fi
exec "$@"
