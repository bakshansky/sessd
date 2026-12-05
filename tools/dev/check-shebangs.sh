#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Verify (or normalize) the shebang of every tracked script in the project.
#
#   bash tools/dev/check-shebangs.sh          # check mode (default)
#   bash tools/dev/check-shebangs.sh check    # same as default
#   bash tools/dev/check-shebangs.sh --fix    # fix mode
#   bash tools/dev/check-shebangs.sh fix      # same as --fix
#
# Rules:
#   *.sh  -> #!/usr/bin/env bash
#   *.py  -> #!/usr/bin/env python3
#   any other tracked text file whose FIRST line is a shell shebang
#         -> #!/usr/bin/env bash
#
# Only line 1 is inspected: embedded shebangs inside heredocs are file content,
# not script interpreters, and are deliberately left alone. Non-shell shebangs
# (e.g. #!/usr/bin/make -f in packaging/debian/rules, #!/sbin/openrc-run in
# contrib/openrc/sessd) are likewise not ours to change. Files without a
# shebang that are not *.sh or *.py (PKGBUILD, APKBUILD, PAM examples, ...) are
# not script entry points and are skipped. .forgejo/ is never scanned.
#
# Fix mode rewrites only the first line; every other byte (including SPDX
# comments) is preserved, as are file permissions.

set -u

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$repo_root"

want_bash='#!/usr/bin/env bash'
want_python='#!/usr/bin/env python3'
mode=${1:-check}
case $mode in
	check|--check) fix=0 ;;
	fix|--fix)     fix=1 ;;
	*)
		echo "usage: $0 [check|--check|fix|--fix]" >&2
		exit 2
		;;
esac

# Recognize the interpreters that denote a shell script, with optional
# arguments (e.g. '#!/bin/sh -eu', '#!/usr/bin/env -S bash -e').
is_shell_shebang() {
	local line=$1
	[[ $line =~ ^#![^[:space:]]+/(sh|bash|dash|ash|ksh)([[:space:]].*)?$ ]] && return 0
	[[ $line =~ ^#![^[:space:]]+/(env|env[[:space:]]+-S)[[:space:]]+(sh|bash|dash|ash|ksh)([[:space:]].*)?$ ]] && return 0
	return 1
}

# Replace (or insert) line 1 without touching the remaining bytes.
rewrite_shebang() {
	local path=$1 expected=$2 action=$3
	local dir tmp first_len
	dir=$(dirname -- "$path")
	tmp=$(mktemp "$dir/.check-shebangs.XXXXXX") || return 1
	if [ "$action" = insert ]; then
		{
			printf '%s\n' "$expected"
			cat -- "$path"
		} >"$tmp" || { rm -f -- "$tmp"; return 1; }
	else
		# head -n 1 emits the newline when present; wc -c therefore counts
		# exactly the bytes to drop, and tail -c copies everything after them.
		first_len=$(head -n 1 -- "$path" | wc -c)
		{
			printf '%s\n' "$expected"
			tail -c "+$((first_len + 1))" -- "$path"
		} >"$tmp" || { rm -f -- "$tmp"; return 1; }
	fi
	chmod --reference="$path" "$tmp" || { rm -f -- "$tmp"; return 1; }
	mv -f -- "$tmp" "$path" || { rm -f -- "$tmp"; return 1; }
}

checked=0
problems=0
fixed=0

while IFS= read -r -d '' path; do
	# Symlinks (e.g. the root `debian` link) and CI YAML are out of scope.
	case $path in
		.forgejo/*) continue ;;
	esac
	[ -f "$path" ] && [ ! -L "$path" ] || continue

	# `read` (unlike `$(head -n 1)`) silently discards NUL bytes, so binary
	# files in the tree cannot produce command-substitution warnings.
	first=
	IFS= read -r first < "$path" || :

	expected=
	case $path in
		*.sh) expected=$want_bash ;;
		*.py) expected=$want_python ;;
		*)
			case $first in
				'#!'*) is_shell_shebang "$first" && expected=$want_bash ;;
			esac
			;;
	esac
	[ -n "$expected" ] || continue

	checked=$((checked + 1))
	action=
	if [ "$first" = "$expected" ]; then
		printf 'OK      %s\n' "$path"
		continue
	elif [ -z "$first" ] || [[ $first != '#!'* ]]; then
		printf 'MISSING %s: -> %s\n' "$path" "$expected"
		action=insert
	else
		printf 'WRONG   %s: %s -> %s\n' "$path" "$first" "$expected"
		action=replace
	fi

	problems=$((problems + 1))
	if [ "$fix" -eq 1 ]; then
		if rewrite_shebang "$path" "$expected" "$action"; then
			fixed=$((fixed + 1))
			printf 'FIXED   %s\n' "$path"
		else
			printf 'ERROR   %s: could not rewrite\n' "$path" >&2
			exit 1
		fi
	fi
done < <(git ls-files -z)

if [ "$fix" -eq 1 ]; then
	printf '\nchecked %d files; fixed %d\n' "$checked" "$fixed"
	exit 0
fi

printf '\nchecked %d files; %d problem(s)\n' "$checked" "$problems"
[ "$problems" -eq 0 ]
