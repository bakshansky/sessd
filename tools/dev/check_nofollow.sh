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
#   * src/varlink/varlink_server.c: chmod(path) after bind(path) on a socket
#   * src/pam/spool.c / src/shadow.c: lstat(path) followed by chmod(path) on the
#     same path (lstat->chmod race)
#
# Note: chmod() on a path after bind() is vulnerable to a symlink swap even
# without a preceding lstat in the same function; the safe form is fchmod(fd).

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

# 2. varlink_server.c: chmod(path) after bind(path) on the same socket path.
vl_file=src/varlink/varlink_server.c
if [ -f "$vl_file" ]; then
	mapfile -t vl_lines < "$vl_file"
	bind_re='bind[[:space:]]*\('
	chmod_re='(^|[^A-Za-z_])chmod[[:space:]]*\(([A-Za-z_][A-Za-z0-9_]*)'
	bind_line=
	for i in "${!vl_lines[@]}"; do
		line=${vl_lines[$i]}
		if [[ $line == *bind'('* && $line == *sockaddr* ]]; then
			bind_line=$((i + 1))
		fi
		if [[ $line =~ $chmod_re ]]; then
			chmod_path=${BASH_REMATCH[2]}
			# The socket path filled into address.sun_path and later chmod-ed
			# is the path variable; any chmod(path) following a bind() in the
			# listener is the vulnerable pattern (use fchmod(fd) instead).
			if [[ -n $bind_line ]] && (( (i + 1) > bind_line )); then
				report "$vl_file" "$((i + 1))" \
					"chmod($chmod_path) on path after bind() (use fchmod(fd); path can be swapped)"
				bind_line=  # report once per bind()
			fi
		fi
	done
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
