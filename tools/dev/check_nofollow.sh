#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Gate: flag symlink-following / TOCTOU patterns in privileged path handling.
#
#   bash tools/dev/check_nofollow.sh
#
# Findings (FILE:LINE: message):
#   * src/db.c: open(<lock path>, O_CREAT) without O_NOFOLLOW
#   * src/varlink/varlink_server.c: chmod(path) after bind(path) without an
#     unlink(path) guard (fchmod is ineffective on AF_UNIX sockets on Linux)
#   * src/pam/spool.c / src/shadow.c: lstat(path) followed by chmod(path) on the
#     same path (lstat->chmod race)
#
# Note: chmod() on a path after bind() is safe when the path was unlink()-ed
# first inside a 0755 owner-controlled directory; the unsafe pattern is
# lstat()->chmod() on a path an attacker can swap.

set -euo pipefail

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$repo_root"

case ${1:-} in
	'') ;;
	-h|--help)
		cat <<EOF
usage: $0

Report symlink/TOCTOU hazards in db.c lock creation, varlink socket chmod,
and spool/shadow lstat->chmod sequences. Exit 1 when a finding is present.
EOF
		exit 0
		;;
	*)
		printf 'usage: %s [-h|--help]\n' "$0" >&2
		exit 2
		;;
esac

findings=0
report() {
	local file=$1 line=$2 message=$3
	printf '%s:%s: %s\n' "$file" "$line" "$message"
	findings=$((findings + 1))
}

# 1. db.c lock path: open(<lock_path>, O_CREAT ...) must include O_NOFOLLOW.
db_file=src/db.c
if [ -f "$db_file" ]; then
	mapfile -t db_lines < "$db_file"
	for i in "${!db_lines[@]}"; do
		line=${db_lines[$i]}
		[[ $line == *O_CREAT* ]] || continue
		[[ $line == *open\(* ]] || continue
		# Only the lock path, not other O_CREAT opens in the file.
		[[ $line == *lock* ]] || continue
		if [[ $line != *O_NOFOLLOW* ]]; then
			report "$db_file" "$((i + 1))" \
				"open(O_CREAT) on lock path without O_NOFOLLOW (symlink attack)"
		fi
	done
fi

# 2. varlink_server.c listener_open() calls chmod(path, 0666) after bind().
# fchmod(fd, 0666) does not change the mode of an AF_UNIX socket on Linux,
# so a path-based chmod is required. The call is safe because listener_open()
# lstat()-s and unlink()-s the path first and binds inside a 0755 sessd-owned
# directory: a non-owner cannot swap the path between bind() and chmod().
# Verify that the unlink() guard is still present instead of flagging chmod().
vl_file=src/varlink/varlink_server.c
if [ -f "$vl_file" ]; then
	vl_text=$(cat "$vl_file")
	if [[ $vl_text != *'if (unlink(path) != 0)'* ]]; then
		report "$vl_file" 0 \
			"chmod(path) after bind() without a preceding unlink(path) guard"
	fi
fi

# 3. spool/shadow: lstat(path) then chmod(path) on the same path (TOCTOU).
for file in src/pam/spool.c src/shadow.c src/main.c; do
	[ -f "$file" ] || continue
	mapfile -t lines < "$file"
	lstat_re='lstat\(([A-Za-z_][A-Za-z0-9_]*),'
	chmod_re='(^|[^A-Za-z_])chmod\(([A-Za-z_][A-Za-z0-9_]*),'
	declare -a linted_paths=()
	for i in "${!lines[@]}"; do
		line=${lines[$i]}
		if [[ $line =~ $lstat_re ]]; then
			linted_paths+=("${BASH_REMATCH[1]}")
		fi
		if [[ $line =~ $chmod_re ]]; then
			chmod_path=${BASH_REMATCH[2]}
			for lp in "${linted_paths[@]}"; do
				[[ $lp == "$chmod_path" ]] &&
					report "$file" "$((i + 1))" \
						"lstat($lp) followed by chmod($chmod_path) (TOCTOU race; use fchmodat2/fd)"
			done
		fi
	done
	unset linted_paths
done

printf 'nofollow: %d finding(s)\n' "$findings"
if [ "$findings" -gt 0 ]; then
	exit 1
fi
exit 0
