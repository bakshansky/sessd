#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
# Launch a daemon with NoNewPrivileges=yes and zero-capability semantics on
# developer runners where the host does not already enforce that contract.
#
# When invoked as root, re-exec as the unprivileged 'sessd' account with an
# empty bounding set and NoNewPrivs=1 so require_unprivileged() accepts it.
# GitHub-hosted runners do not create the sessd account by default, so create
# it here (the caller is already root; never invoke sudo from this helper).
if [ "$(id -u)" -eq 0 ]; then
	if ! id sessd >/dev/null 2>&1; then
		if ! command -v useradd >/dev/null 2>&1 && ! command -v adduser >/dev/null 2>&1; then
			echo "daemon_launcher: useradd or adduser is required when running as root" >&2
			exit 1
		fi
		# Multiple integration tests may race to create the account; retry
		# briefly on /etc/passwd lock contention and re-check id after each
		# attempt so a concurrent winner is not treated as an error.
		i=0
		while [ "$i" -lt 20 ]; do
			if command -v useradd >/dev/null 2>&1; then
				useradd --system --no-create-home --shell /usr/sbin/nologin sessd 2>/dev/null || true
			else
				adduser -S -D -H -G sessd sessd 2>/dev/null ||
					(addgroup -S sessd 2>/dev/null || true; adduser -S -D -H sessd 2>/dev/null || true)
			fi
			if id sessd >/dev/null 2>&1; then
				break
			fi
			i=$((i + 1))
			sleep 0.1
		done
		if ! id sessd >/dev/null 2>&1; then
			# Inside a user namespace /etc is read-only so useradd cannot
			# lock /etc/passwd; callers create the account on the host before
			# entering the namespace. Skip instead of failing on that env.
			echo "daemon_launcher: SKIP cannot create 'sessd' user in this namespace" >&2
			exit 77
		fi
	fi
	if ! command -v setpriv >/dev/null 2>&1; then
		echo "daemon_launcher: setpriv is required when running as root" >&2
		exit 1
	fi
	# Test harnesses create mktemp directories 0700 owned by root. Hand the
	# directory holding --config to sessd so it can create its DB, socket and
	# WTMP files there without weakening the daemon's non-root privilege drop.
	# In a userns without privilege over /etc, useradd cannot lock /etc/passwd;
	# fail closed with a clear diagnostic rather than weakening the drop.
	config_dir=""
	prev=""
	for arg in "$@"; do
		if [ "$prev" = "--config" ]; then
			config_dir=$(dirname -- "$arg")
			break
		fi
		prev=$arg
	done
	if [ -n "$config_dir" ] && [ -d "$config_dir" ] &&
		[ "$(stat -c '%U' "$config_dir")" != "sessd" ]; then
		# chmod before chown: restricted root (without CAP_DAC_OVERRIDE)
		# cannot chmod a directory after handing ownership to sessd.
		chmod -R u+rwX "$config_dir" || {
			echo "daemon_launcher: cannot chmod $config_dir for sessd" >&2
			exit 1
		}
		chown -R sessd:sessd "$config_dir" || {
			echo "daemon_launcher: cannot chown $config_dir to sessd" >&2
			exit 1
		}
	fi
	# Fixed daemon spool dir is root:root 0700 in rootful CI; hand it to
	# sessd so PAM spool replay can read it (zero-cap daemon, no root).
	if [ -d /var/lib/sessd/spool ]; then
		chmod u+rwx /var/lib/sessd/spool || {
			echo "daemon_launcher: cannot chmod /var/lib/sessd/spool for sessd" >&2
			exit 1
		}
		chown sessd:sessd /var/lib/sessd/spool || {
			echo "daemon_launcher: cannot chown /var/lib/sessd/spool to sessd" >&2
			exit 1
		}
	fi
	exec setpriv --reuid=sessd --regid=sessd --clear-groups \
		--bounding-set=-all --no-new-privs -- "$@"
fi
if [ "$(awk '/^NoNewPrivs:/{print $2}' /proc/self/status)" != "1" ]; then
	# Prefer setpriv --no-new-privs: capsh on older libcap (Ubuntu 22.04)
	# does not accept --no-new-privs and prints its usage instead of exec.
	if command -v setpriv >/dev/null 2>&1; then
		exec setpriv --inh-caps=-all --no-new-privs -- "$@"
	fi
	if command -v capsh >/dev/null 2>&1; then
		exec capsh --caps= --no-new-privs -- -c 'exec "$@"' sh "$@"
	fi
fi
exec "$@"
