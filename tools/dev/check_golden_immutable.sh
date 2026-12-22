#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Gate: checked-in golden fixtures must stay immutable.
#
#   bash tools/dev/check_golden_immutable.sh
#
# Checks:
#   (a) git status --porcelain tests/fixtures/ is empty (no drift after a run)
#   (b) *_UPDATE=1 is never combined with a CI marker
#   (c) cli_golden_case/tool_golden_case is actually exercised (>0 cases)
#   (d) an empty .out and .err paired with rc=0 is a suspicious all-empty case
#
# Findings are printed as FILE:LINE: message lines. Empty
# stdout/stderr with rc=0 is legitimate for quiet success cases, so (d) is a
# warning, not a hard failure; (a)-(c) are hard failures.

set -euo pipefail

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$repo_root"

case ${1:-} in
	'') ;;
	-h|--help)
		cat <<EOF
usage: $0

Verify that golden fixtures are immutable and the harness guards are intact.
EOF
		exit 0
		;;
	*)
		printf 'usage: %s [-h|--help]\n' "$0" >&2
		exit 2
		;;
esac

failures=0
warnings=0
machine_report() {
	local kind=$1 file=$2 line=$3 message=$4
	if [ "$kind" = warn ]; then
		printf 'WARN %s:%s: %s\n' "$file" "$line" "$message"
		warnings=$((warnings + 1))
	else
		printf 'FAIL %s:%s: %s\n' "$file" "$line" "$message"
		failures=$((failures + 1))
	fi
}

# (a) No fixture may be modified/untracked after a test run.
if [ -n "$(git status --porcelain -- tests/fixtures/)" ]; then
	while IFS= read -r entry; do
		[ -n "$entry" ] || continue
		status=${entry:0:2}
		path=${entry:3}
		machine_report fail "$path" 1 "fixture dirty after test run (git status $status)"
	done < <(git status --porcelain -- tests/fixtures/)
fi

# (b) *_UPDATE=1 must not be combined with any CI marker. The harnesses guard
# this at runtime; this gate catches the dangerous combination statically in
# any file before the harness gets a chance to run.
ci_vars='CI GITHUB_ACTIONS FORGEJO_ACTIONS GITEA_ACTIONS
BUILD_NUMBER BUILD_ID RUN_ID PIPELINE TF_BUILD JENKINS_URL'
while IFS= read -r -d '' file; do
	# Only flag a file when it actually sets an UPDATE variable to 1.
	if ! grep -qE '(CLI_GOLDEN_UPDATE|TOOL_GOLDEN_UPDATE)=1' "$file"; then
		continue
	fi
	for ci_var in $ci_vars; do
		if grep -qE "^[[:space:]]*(export[[:space:]]+)?${ci_var}=['\"]?(1|true)" "$file"; then
			line=$(grep -nE "^[[:space:]]*(export[[:space:]]+)?${ci_var}=['\"]?(1|true)" "$file" | head -1 | cut -d: -f1)
			machine_report fail "$file" "${line:-1}" \
				"UPDATE=1 combined with CI marker ${ci_var} (harness update would be silent)"
		fi
	done
done < <(find tests/integration tests/helpers -type f \( -name '*.sh' -o -name '*.py' \) -print0 | sort -z)

# (c) Every golden harness script must register at least one case. A *_golden
# test that records zero cases is a false PASS.
while IFS= read -r -d '' file; do
	case $file in
		*/*_golden.sh) ;;
		*) continue ;;
	esac
	if grep -q 'cli_golden\.sh' "$file"; then
		if ! grep -qE 'cli_golden_case(_fake)?([[:space:]]|$)' "$file"; then
			machine_report fail "$file" 1 "CLI_GOLDEN_CASES would be 0 (no cli_golden_case call)"
		fi
	fi
	if grep -q 'tool_golden\.sh' "$file"; then
		if ! grep -qE 'tool_golden_case([[:space:]]|$)' "$file"; then
			machine_report fail "$file" 1 "TOOL_GOLDEN_CASES would be 0 (no tool_golden_case call)"
		fi
	fi
done < <(find tests/integration -maxdepth 1 -type f -name '*_golden.sh' -print0 | sort -z)

# (d) An empty .out and .err paired with rc=0 is suspicious: a client/tool
# that silently does nothing still passes an all-empty golden. Warn, do not
# fail, because quiet success (e.g. `--json` on an empty set) is legitimate.
while IFS= read -r -d '' rcfile; do
	[ "$(cat "$rcfile" 2>/dev/null)" = "0" ] || continue
	base=${rcfile%.rc}
	[ -f "$base.out" ] && [ -f "$base.err" ] || continue
	if [ ! -s "$base.out" ] && [ ! -s "$base.err" ]; then
		machine_report warn "$base.out" 1 \
			"empty .out/.err with rc=0 (case produces no observable output)"
	fi
done < <(find tests/fixtures/cli tests/fixtures/tools -name '*.rc' -print0 | sort -z)

printf 'golden-immutable: %d failure(s), %d warning(s)\n' "$failures" "$warnings"
if [ "$failures" -gt 0 ]; then
	exit 1
fi
exit 0
