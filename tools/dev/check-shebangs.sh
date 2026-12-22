#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Verify (or normalize) the shebang of every tracked script in the project.
#
#   bash tools/dev/check-shebangs.sh            # check mode (default)
#   bash tools/dev/check-shebangs.sh --check    # same as default
#   bash tools/dev/check-shebangs.sh --fix      # rewrite line 1 in place
#   bash tools/dev/check-shebangs.sh --json     # JSON report
#   bash tools/dev/check-shebangs.sh --json --fix
#
# Rules (only line 1 is ever inspected: embedded shebangs in heredocs are
# file content, not script interpreters):
#   *.sh                                    -> #!/usr/bin/env bash
#   *.py                                    -> #!/usr/bin/env python3
#   any other tracked file with a shell shebang on line 1
#                                           -> #!/usr/bin/env bash
#
# Discovery is limited to `git ls-files`: *.sh / *.py plus tracked files
# without a script extension whose first line is a shell shebang (Alpine
# pre-/post-install hooks, Debian maintainer scripts, SlackBuild, run/finish,
# etc.). Skipped: packaging/debian/rules (make), CLAUDE/AGENTS instruction files, symlinks and
# binary fixtures (SQLite/utmp/db files are detected by a NUL byte).
#
# Non-shell shebangs are left alone (e.g. #!/sbin/openrc-run in
# contrib/openrc/sessd). Fix mode replaces line 1 only; the byte range after
# it is copied verbatim and the file mode is preserved.

set -euo pipefail

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$repo_root"

want_bash='#!/usr/bin/env bash'
want_python='#!/usr/bin/env python3'

usage() {
	cat <<EOF
usage: $0 [check|--check|fix|--fix] [--json]

  check (default)  report violations, exit 1 if any
  fix              replace line 1 of each violating file, exit 0
  --json           emit one JSON report instead of human-readable output
EOF
}

mode=check
json=0
for arg in "$@"; do
	case $arg in
		check|--check) mode=check ;;
		fix|--fix)     mode=fix ;;
		--json)        json=1 ;;
		-h|--help)     usage; exit 0 ;;
		*)
			printf 'check-shebangs: unknown argument: %s\n' "$arg" >&2
			usage >&2
			exit 2
			;;
	esac
done

# NUL-free JSON string escaping for paths and shebang text.
json_escape() {
	local s=$1
	s=${s//\\/\\\\}
	s=${s//\"/\\\"}
	s=${s//$'\t'/\\t}
	s=${s//$'\r'/\\r}
	s=${s//$'\n'/\\n}
	printf '%s' "$s"
}

is_excluded() {
	local path=$1 base=${1##*/}
	case $path in
		packaging/debian/rules) return 0 ;;
	esac
	case $base in
		CLAUDE|CLAUDE.md|AGENTS|AGENTS.md) return 0 ;;
	esac
	return 1
}

# `grep -I` treats a file containing NUL as binary, which is how binary
# fixtures are told apart from text scripts.
is_binary() {
	local path=$1
	[ -s "$path" ] || return 1
	! LC_ALL=C grep -Iq . -- "$path"
}

# Recognize shell interpreters with optional arguments, including env -S with
# a quoted interpreter/flags argument. Quotes are stripped for matching only;
# the original line is still what gets reported and rewritten.
is_shell_shebang() {
	local line=$1 spec norm
	[[ $line == '#!'* ]] || return 1
	spec=${line#\#!}
	norm=${spec//\'/}
	norm=${norm//\"/}
	[[ $norm =~ ^[^[:space:]]+/(sh|bash|dash|ash|ksh|zsh)([[:space:]].*)?$ ]] && return 0
	[[ $norm =~ ^[^[:space:]]+/env[[:space:]]+(-S[[:space:]]+)?(sh|bash|dash|ash|ksh|zsh)([[:space:]].*)?$ ]] && return 0
	return 1
}

# `read` returns 1 at EOF without a trailing newline, but still populates the
# variable. That is expected for a one-line file; the result is in FIRST_LINE.
FIRST_LINE=
read_first_line() {
	FIRST_LINE=
	IFS= read -r FIRST_LINE < "$1" || :
}

findings=()

emit_finding() {
	local file=$1 line=$2 kind=$3 old=$4 expected=$5
	if [ "$json" -eq 1 ]; then
		findings+=("{\"file\":\"$(json_escape "$file")\",\"line\":$line,\"kind\":\"$kind\",\"old\":\"$(json_escape "$old")\",\"expected\":\"$(json_escape "$expected")\"}")
	elif [ "$kind" = MISSING ]; then
		printf '%s:%s: MISSING -> %s\n' "$file" "$line" "$expected"
	else
		printf '%s:%s: %s %s -> %s\n' "$file" "$line" "$kind" "$old" "$expected"
	fi
}

# Replace (or insert) line 1 without touching the remaining bytes. For the
# replace case `head -n 1 | wc -c` counts the bytes to drop, including the
# newline when present; `tail -c +N+1` then copies everything after them.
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
		first_len=$(head -n 1 -- "$path" | wc -c) || { rm -f -- "$tmp"; return 1; }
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

# Materialize the index instead of using process substitution so a failing
# `git ls-files` cannot silently turn into "0 files checked, all green".
tmp_list=$(mktemp "${TMPDIR:-/tmp}/check-shebangs.XXXXXX") || {
	printf 'check-shebangs: cannot create temporary file\n' >&2
	exit 2
}
trap 'rm -f -- "$tmp_list"' EXIT
if ! git ls-files -z >"$tmp_list"; then
	printf 'check-shebangs: git ls-files failed (not a git work tree?)\n' >&2
	exit 2
fi

while IFS= read -r -d '' path; do
	is_excluded "$path" && continue
	[ -f "$path" ] && [ ! -L "$path" ] || continue
	is_binary "$path" && continue

	if [ ! -r "$path" ]; then
		printf 'check-shebangs: %s: cannot read file\n' "$path" >&2
		problems=$((problems + 1))
		continue
	fi
	read_first_line "$path"
	first=$FIRST_LINE

	expected=
	case $path in
		*.sh) expected=$want_bash ;;
		*.py) expected=$want_python ;;
		*)
			if is_shell_shebang "$first"; then
				expected=$want_bash
			fi
			;;
	esac
	[ -n "$expected" ] || continue

	checked=$((checked + 1))
	[ "$first" = "$expected" ] && continue

	if [ -z "$first" ] || [[ $first != '#!'* ]]; then
		kind=MISSING
		action=insert
	else
		kind=WRONG
		action=replace
	fi

	problems=$((problems + 1))
	emit_finding "$path" 1 "$kind" "$first" "$expected"

	if [ "$mode" = fix ]; then
		if rewrite_shebang "$path" "$expected" "$action"; then
			fixed=$((fixed + 1))
			[ "$json" -eq 1 ] || printf 'FIXED   %s\n' "$path"
		else
			printf 'check-shebangs: could not rewrite %s\n' "$path" >&2
			exit 1
		fi
	fi
done <"$tmp_list"

if [ "$json" -eq 1 ]; then
	joined=
	if [ ${#findings[@]} -gt 0 ]; then
		joined=$(IFS=,; printf '%s' "${findings[*]}")
	fi
	printf '{\n  "mode": "%s",\n  "checked": %d,\n  "violations": %d,\n  "fixed": %d,\n  "findings": [%s]\n}\n' \
		"$mode" "$checked" "$problems" "$fixed" "$joined"
else
	if [ "$mode" = fix ]; then
		printf 'check-shebangs: checked %d file(s); fixed %d\n' "$checked" "$fixed"
	else
		printf 'check-shebangs: checked %d file(s); %d violation(s)\n' "$checked" "$problems"
	fi
fi

if [ "$mode" = check ] && [ "$problems" -gt 0 ]; then
	exit 1
fi
exit 0
