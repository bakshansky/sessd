#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Single local entry point for every quality gate in sessd.
#
#   bash tools/dev/check.sh                       # same as --full
#   bash tools/dev/check.sh --quick               # fast, build-free gates
#   bash tools/dev/check.sh --full                # every available gate
#   bash tools/dev/check.sh --ci                  # what GitHub CI should run
#   bash tools/dev/check.sh --quick --fix         # apply safe autofixes too
#   bash tools/dev/check.sh --full --mutation     # include mutation gate (slow)
#
# Modes:
#   --quick  version, shebangs, ADR refs, clang-format, SPDX headers, CI policy
#            plus the "optional" gates (NOLINT links) when their tool exists.
#            These are the default gates; every other mode runs them first.
#   --full   --quick + meson setup/ninja/meson test + clang-tidy + doxygen +
#            audit_public_headers + docs-contract + harness-meta +
#            coverage ratchet + (with --mutation) mutation-gate --score.
#   --ci     --quick + build/test + clang-tidy + doxygen + audit_public_headers
#            + docs-contract. No mutation gate and no (multi-hour) fuzzing:
#            those belong to the slow/nightly workflows, not PR CI.
#
# --fix is a modifier, never implicit: it switches the two safe fixable gates
# (shebangs, clang-format) into autofix mode. No other file is rewritten.
#
# Every selected gate runs even if an earlier one failed. Results are collected
# and printed as a table at the end; any FAIL makes the script exit 1. Missing
# optional tools and unavailable inputs are reported as SKIP, not silently
# dropped, so the table is an honest account of what actually ran.
#
# pre-commit is deliberately NOT invoked here: its hooks are represented by
# the gates below, so this script can be used as a hook without recursion.

set -euo pipefail

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$repo_root"

# --- CLI ------------------------------------------------------------------

mode=full
fix=0
with_mutation=0

usage() {
	cat <<EOF
usage: $0 [--quick|--full|--ci] [--fix] [--mutation] [-h|--help]

  --quick       fast build-free gates (default gates; run by every mode)
  --full        every available gate (default)
  --ci          GitHub CI gate set (no mutation, no fuzzing)
  --fix         apply safe autofixes (shebangs, clang-format) as well;
                fixes only happen with this explicit flag
  --mutation    include the mutation gate (--full only; slow)
  -h, --help    show this help

Exactly one mode may be given; --fix and --mutation are modifiers.
EOF
}

while [ "$#" -gt 0 ]; do
	case $1 in
	--quick) mode=quick ;;
	--full) mode=full ;;
	--ci) mode=ci ;;
	--fix) fix=1 ;;
	--mutation | --with-mutation) with_mutation=1 ;;
	-h | --help)
		usage
		exit 0
		;;
	*)
		usage >&2
		exit 2
		;;
	esac
	shift
done

# --- result aggregation ---------------------------------------------------

declare -a R_STATUS=()
declare -a R_NAME=()
declare -a R_DETAIL=()

passed=0
failed=0
skipped=0

add_result() {
	R_STATUS+=("$1")
	R_NAME+=("$2")
	R_DETAIL+=("$3")
}

# Run one gate, capturing all of its output. A failure is recorded, never
# propagated early: the reason is printed indented right after [FAIL] and
# repeated in the final table.
gate() {
	local name=$1
	shift
	local output rc=0
	printf '\n==> %s\n' "$name"
	# The `if` form keeps errexit from aborting the whole run on a failed gate.
	if output=$("$@" 2>&1); then
		printf '[OK] %s\n' "$name"
		add_result OK "$name" ''
		passed=$((passed + 1))
	else
		rc=$?
		printf '[FAIL] %s (exit %d)\n' "$name" "$rc"
		if [ -n "$output" ]; then
			printf '%s\n' "$output" | sed 's/^/    /'
		fi
		add_result FAIL "$name" "exit $rc"
		failed=$((failed + 1))
	fi
}

# Skip a gate that is not available (missing tool or missing input).
skip() {
	local name=$1 reason=$2
	printf '\n==> %s\n[SKIP] %s: %s\n' "$name" "$name" "$reason"
	add_result SKIP "$name" "$reason"
	skipped=$((skipped + 1))
}

# Run a gate only if a prerequisite file exists; otherwise record a SKIP.
# gate_opt NAME PREREQ COMMAND...
gate_opt() {
	local name=$1 prereq=$2
	shift 2
	if [ -e "$prereq" ]; then
		gate "$name" "$@"
	else
		skip "$name" "not present ($prereq)"
	fi
}

# --- tracked source inventory ---------------------------------------------

mapfile -d '' -t c_h_files < <(git ls-files -z '*.c' '*.h')
mapfile -d '' -t all_c_files < <(git ls-files -z '*.c')

c_files=()
fuzz_files=()
for file in "${all_c_files[@]}"; do
	case $file in
	tests/fuzz/*) fuzz_files+=("$file") ;;
	tests/unit/*) ;;  # intentional __wrap_* / fault-injection test harnesses
	*) c_files+=("$file") ;;
	esac
done

# --- gate implementations -------------------------------------------------

# Doxyfile already sets WARN_AS_ERROR=YES; also count warnings/errors in the
# diagnostic stream so a future config change cannot silently weaken the gate.
doxygen_gate() {
	local output rc count
	if ! output=$(doxygen Doxyfile 2>&1); then
		printf '%s\n' "$output"
		return 1
	fi
	count=$(printf '%s\n' "$output" | grep -Eic '(^|[[:space:]])(warning|error):' || true)
	if [ "${count:-0}" -gt 0 ]; then
		printf '%s\n' "$output"
		printf 'doxygen: %s warning(s)/error(s) found\n' "$count"
		return 1
	fi
	return 0
}

# Locate a built harness probe for the harness-meta self-test. Meson registers
# harness-probe as an executable and runs test_harness_meta.py in --quick; this
# --full/--ci gate checks the same contract explicitly.
find_harness_probe() {
	local candidate
	for candidate in \
		build/tests/unit/harness_probe \
		build/tests/unit/harness-probe \
		build/harness_probe \
		build-harness/tests/unit/harness_probe; do
		if [ -x "$candidate" ]; then
			printf '%s\n' "$candidate"
			return 0
		fi
	done
	return 1
}

# meson setup + ninja + meson test. Setup is skipped for an existing build; a
# missing compilation database triggers a reconfigure because clang-tidy needs
# it. clang-tidy is a separate gate below.
build_gates() {
	if [ ! -f build/build.ninja ]; then
		gate "meson setup build" meson setup build
	elif [ ! -f build/compile_commands.json ]; then
		gate "compile database (meson reconfigure)" \
			meson setup --reconfigure build
	fi
	gate "ninja -C build" ninja -C build
	gate "meson test -C build --print-errorlogs" \
		meson test -C build --print-errorlogs
}

clang_tidy_gates() {
	if [ "${#c_files[@]}" -gt 0 ]; then
		gate "clang-tidy (run-clang-tidy.sh)" \
			tools/dev/run-clang-tidy.sh "${c_files[@]}"
	else
		skip "clang-tidy" "no tracked C files outside tests/fuzz/ and tests/unit/"
	fi

	# Fuzz targets are not in the default compile DB; tidy them only when they
	# actually are, otherwise clang-tidy would parse them without flags. This
	# is static analysis, not fuzzing, so it is safe for --ci.
	fuzz_in_db=()
	if [ "${#fuzz_files[@]}" -gt 0 ] && [ -f build/compile_commands.json ]; then
		for file in "${fuzz_files[@]}"; do
			grep -qF -- "$file" build/compile_commands.json && fuzz_in_db+=("$file")
		done
	fi
	if [ "${#fuzz_in_db[@]}" -gt 0 ]; then
		gate "clang-tidy (fuzz)" tools/dev/run-clang-tidy.sh "${fuzz_in_db[@]}"
	else
		skip "clang-tidy (fuzz)" \
			"no fuzz units in build/compile_commands.json"
	fi
}

# --- selected gates -------------------------------------------------------

printf 'sessd check (%s%s%s)\n' "$mode" \
	"$([ "$fix" -eq 1 ] && printf ' +fix')" \
	"$([ "$with_mutation" -eq 1 ] && printf ' +mutation')"

# -- default / quick gates -------------------------------------------------
gate "version.sh check" bash tools/dev/version.sh check

if [ "$fix" -eq 1 ]; then
	gate "check-shebangs.sh --fix (autofix)" \
		bash tools/dev/check-shebangs.sh --fix
else
	gate "check-shebangs.sh" bash tools/dev/check-shebangs.sh check
fi

gate "check-adr-refs.sh" bash tools/dev/check-adr-refs.sh

if [ "${#c_h_files[@]}" -gt 0 ]; then
	if command -v clang-format >/dev/null 2>&1; then
		cf_version="$(clang-format --version 2>/dev/null || true)"
		case "$cf_version" in
			*'version 23.1.8'*) ;;
			*) printf '[WARN] clang-format %s; CI pins 23.1.8 (pip install clang-format==23.1.8)\n' "$cf_version" >&2 ;;
		esac
	fi
	if [ "$fix" -eq 1 ]; then
		gate "clang-format -i (autofix)" \
			clang-format -i --style=file -- "${c_h_files[@]}"
	else
		gate "clang-format --dry-run --Werror" \
			clang-format --dry-run --Werror --style=file -- "${c_h_files[@]}"
	fi
else
	skip "clang-format --dry-run --Werror" "no tracked C/H files"
fi

# rot-gate.py and check_lcov_exclusions.py are informational debt gates:
# they report accumulated findings without failing the build. CI runs them
# in a dedicated non-blocking step (see ci.yml), so check.sh does not gate on
# them. The NOLINT link check must pass.
gate_opt "NOLINT link check" tools/dev/check-nolint.py \
	python3 tools/dev/check-nolint.py
gate "SPDX headers" python3 tools/dev/check_spdx_headers.py
gate "CI policy" python3 tools/dev/check_ci_policy.py
gate "AI artifacts" python3 tools/dev/check_ai_artifacts.py
gate "ASCII and LF" python3 tools/dev/check_text_encoding.py

# -- full and ci gates -----------------------------------------------------
if [ "$mode" = full ] || [ "$mode" = ci ]; then
	build_gates
	clang_tidy_gates
	gate "doxygen Doxyfile (0 warnings/errors)" doxygen_gate
	gate "audit_public_headers.py" \
		python3 tools/dev/audit_public_headers.py
	gate "docs-contract" \
		python3 tests/unit/test_docs_contract.py
fi

# -- full-only gates -------------------------------------------------------
if [ "$mode" = full ]; then
	probe=
	if probe=$(find_harness_probe); then
		gate "harness-meta" \
			python3 tests/unit/test_harness_meta.py "$probe"
	else
		skip "harness-meta" \
			"no harness_probe binary in build dirs"
	fi

	if [ -f coverage.xml ]; then
		gate "check-coverage-ratchet --check" \
			python3 tools/dev/check_coverage_ratchet.py --check
	else
		skip "check-coverage-ratchet --check" \
			"coverage.xml not found (generate with build-cov + gcovr)"
	fi

	# The mutation gate is slow by design: it runs only behind --mutation.
	if [ "$with_mutation" -eq 1 ]; then
		gate_opt "mutation-gate --score" tools/dev/mutation_gate.py \
			python3 tools/dev/mutation_gate.py --score
	else
		skip "mutation-gate --score" "enable with --mutation"
	fi
fi

# --- summary --------------------------------------------------------------

printf '\n===== check summary (%s) =====\n' "$mode"
printf '%-6s %-42s %s\n' '[STAT]' 'gate' 'detail'
printf '%-6s %-42s %s\n' '------' '----' '------'
for i in "${!R_STATUS[@]}"; do
	printf '[%-4s] %-42s %s\n' \
		"${R_STATUS[$i]}" "${R_NAME[$i]}" "${R_DETAIL[$i]}"
done
printf '\n[TOTAL] [OK] %d  [FAIL] %d  [SKIP] %d\n' \
	"$passed" "$failed" "$skipped"

if [ "$failed" -gt 0 ]; then
	printf 'failed gates:\n'
	for i in "${!R_STATUS[@]}"; do
		if [ "${R_STATUS[$i]}" = FAIL ]; then
			printf '  - %s (%s)\n' "${R_NAME[$i]}" "${R_DETAIL[$i]}"
		fi
	done
	exit 1
fi

printf 'all executed gates passed\n'
exit 0
