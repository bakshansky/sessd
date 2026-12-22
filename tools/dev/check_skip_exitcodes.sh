#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Gate: an integration test that prints SKIP must terminate with exit 77
# (Meson's SKIP status), not 0 (a false PASS). Covers tests/integration/*.sh
# and *.py. The scan is static: file:line is reported for every violation.
#
#   bash tools/dev/check_skip_exitcodes.sh
#
# Rules:
#   echo/printf "... SKIP ..." followed by exit 0  -> FAIL
#   print("... SKIP ...") followed by return 0     -> FAIL
#   SKIP followed by exit 77 / sys.exit(77)        -> OK
#   SKIP followed by a non-zero non-77 subtest exit (e.g. return 1) -> OK
#   SKIP with no terminating statement (informational) -> OK

set -euo pipefail

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$repo_root"

case ${1:-} in
	'') ;;
	-h|--help)
		cat <<EOF
usage: $0

Statically verify that SKIP output in tests/integration/*.sh and *.py is
always paired with exit 77 (shell) or sys.exit(77) (Python).
EOF
		exit 0
		;;
	*)
		printf 'usage: %s [-h|--help]\n' "$0" >&2
		exit 2
		;;
esac

findings=0
checked=0

# Print the numeric status of a terminating statement, or fail if the line is
# not a terminator. Supports shell `exit N` / `return N`, Python `sys.exit(N)`
# and `raise SystemExit(N)`.
terminator_code() {
	local line=$1
	if [[ $line =~ sys\.exit\(([0-9]+)\) || $line =~ SystemExit\(([0-9]+)\) ]]; then
		printf '%s' "${BASH_REMATCH[1]}"
		return 0
	fi
	if [[ $line =~ (exit|return)[[:space:]]+([0-9]+) ]]; then
		printf '%s' "${BASH_REMATCH[2]}"
		return 0
	fi
	return 1
}

scan_file() {
	local file=$1
	local -a lines=()
	local i j line trimmed next next_trimmed code

	mapfile -t lines < "$file"
	for i in "${!lines[@]}"; do
		line=${lines[$i]}
		# Strip leading whitespace without an external command.
		trimmed=${line#"${line%%[![:space:]]*}"}

		# Only emitted SKIP strings count: not comments, not code that merely
		# mentions SKIP (e.g. `grep -q "# SKIP"` or "passed (no SKIP)").
		# Python uses print(...), shell uses echo/printf followed by space.
		[[ $trimmed == \#* ]] && continue
		[[ $trimmed =~ (echo|printf)[[:space:]] || $trimmed == print\(* ]] || continue
		[[ $trimmed == *SKIP* ]] || continue
		[[ $trimmed == *'no SKIP'* ]] && continue
		# Exclude code that merely mentions SKIP as a grep pattern (e.g.
		# `grep -q "# SKIP"`). Match grep/egrep/fgrep as whole words only:
		# pgrep/zgrep are real commands and must NOT be excluded here.
		[[ $trimmed =~ (^|[[:space:]])(grep|egrep|fgrep)([[:space:]]|$) ]] && continue

		checked=$((checked + 1))

		# The terminating statement normally follows within a few lines, even
		# inside `|| { ...; }` blocks. Stop at the first real statement.
		code=
		for ((j = i + 1; j < ${#lines[@]} && j <= i + 5; j++)); do
			next=${lines[$j]}
			next_trimmed=${next#"${next%%[![:space:]]*}"}
			[[ -z $next_trimmed || $next_trimmed == \#* ]] && continue
			if code=$(terminator_code "$next_trimmed"); then
				break
			fi
			break
		done

		# Informational SKIP (subtest that continues, or last print in a
		# script) has no gate exit; it is not a false PASS.
		[[ -n $code ]] || continue
		# exit 77 / sys.exit(77) is the required form.
		[[ $code == 77 ]] && continue
		# A non-zero non-77 status (e.g. `return 1` from a skipped subtest)
		# does not report a PASS, so it is out of scope for this gate.
		[[ $code -ne 0 ]] && continue

		printf '%s:%d: SKIP is followed by status %s (must be 77)\n' \
			"$file" "$((i + 1))" "$code"
		findings=$((findings + 1))
	done
}

while IFS= read -r -d '' file; do
	scan_file "$file"
done < <(find tests/integration -maxdepth 1 -type f \( -name '*.sh' -o -name '*.py' \) -print0 | sort -z)

printf 'skip-exitcodes: checked %d SKIP emission(s), %d violation(s)\n' \
	"$checked" "$findings"
if [ "$findings" -gt 0 ]; then
	exit 1
fi
exit 0
