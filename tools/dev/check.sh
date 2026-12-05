#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Single entry point for the local quality gates.
#
#   bash tools/dev/check.sh --quick   # version, shebangs, ADR refs, format
#   bash tools/dev/check.sh --full    # every gate (default)
#
# Every selected gate runs even if an earlier one failed; all failures are
# collected and reported at the end (exit 1). pre-commit is deliberately not
# invoked here: its hooks are already represented by the gates below, so a
# caller may use this script as a hook without recursive invocation.

set -u

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$repo_root"

mode=full

usage() {
	cat <<EOF
usage: $0 [--quick|--full]

  --quick  only fast gates: version, shebangs, ADR refs, clang-format
  --full   every gate (default)
EOF
}

case ${1:-} in
	'') ;;
	--quick) mode=quick ;;
	--full) mode=full ;;
	-h|--help)
		usage
		exit 0
		;;
	*)
		usage >&2
		exit 2
		;;
esac
if [ "$#" -gt 1 ]; then
	usage >&2
	exit 2
fi

failures=()
passed=0
skipped=0

report_ok() {
	printf '[ok] %s\n' "$1"
	passed=$((passed + 1))
}

report_skip() {
	printf '[skip] %s: %s\n' "$1" "$2"
	skipped=$((skipped + 1))
}

# Run one gate, capturing all of its output. A failure is recorded, never
# propagated early: the full reason is printed indented under [FAIL].
gate() {
	local name=$1
	shift
	local output rc
	printf '\n==> %s\n' "$name"
	output=$("$@" 2>&1)
	rc=$?
	if [ "$rc" -eq 0 ]; then
		report_ok "$name"
	else
		printf '[FAIL] %s (exit %d)\n' "$name" "$rc"
		if [ -n "$output" ]; then
			printf '%s\n' "$output" | sed 's/^/    /'
		fi
		failures+=("$name (exit $rc)")
	fi
}

# Doxyfile already sets WARN_AS_ERROR=YES; also count warnings/errors in the
# diagnostic stream so a future config change cannot silently weaken the gate.
doxygen_gate() {
	local output rc count
	output=$(doxygen Doxyfile 2>&1)
	rc=$?
	if [ "$rc" -ne 0 ]; then
		printf '%s\n' "$output"
		return "$rc"
	fi
	count=$(printf '%s\n' "$output" | grep -Eic '(^|[[:space:]])(warning|error):' || true)
	if [ "${count:-0}" -gt 0 ]; then
		printf '%s\n' "$output"
		printf 'doxygen: %s warning(s)/error(s) found\n' "$count"
		return 1
	fi
}

mapfile -d '' -t c_h_files < <(git ls-files -z '*.c' '*.h')
mapfile -d '' -t all_c_files < <(git ls-files -z '*.c')

c_files=()
fuzz_files=()
for file in "${all_c_files[@]}"; do
	case $file in
		tests/fuzz/*) fuzz_files+=("$file") ;;
		*) c_files+=("$file") ;;
	esac
done

printf 'sessd check (%s)\n' "$mode"

if [ "$mode" = full ]; then
	# Meson test needs a configured build; clang-tidy additionally needs the
	# compilation database from that build.
	if [ ! -f build/build.ninja ]; then
		gate "meson setup build" meson setup build
	fi
	if [ ! -f build/compile_commands.json ]; then
		gate "compile database (meson reconfigure)" \
			meson setup --reconfigure build
	fi
	gate "meson test -C build --print-errorlogs" \
		meson test -C build --print-errorlogs
fi

if [ "${#c_h_files[@]}" -gt 0 ]; then
	gate "clang-format --dry-run --Werror" \
		clang-format --dry-run --Werror --style=file -- "${c_h_files[@]}"
else
	report_skip "clang-format --dry-run --Werror" "no tracked C/H files"
fi

if [ "$mode" = full ]; then
	if [ "${#c_files[@]}" -gt 0 ]; then
		gate "clang-tidy (run-clang-tidy.sh)" \
			tools/dev/run-clang-tidy.sh "${c_files[@]}"
	else
		report_skip "clang-tidy" "no tracked C files outside tests/fuzz/"
	fi

	# Fuzz targets are not in the compile DB by default; tidy them only when
	# they actually are, otherwise clang-tidy would parse them without flags.
	fuzz_in_db=()
	if [ "${#fuzz_files[@]}" -gt 0 ] && [ -f build/compile_commands.json ]; then
		for file in "${fuzz_files[@]}"; do
			grep -qF -- "$file" build/compile_commands.json && fuzz_in_db+=("$file")
		done
	fi
	if [ "${#fuzz_in_db[@]}" -gt 0 ]; then
		gate "clang-tidy (fuzz)" tools/dev/run-clang-tidy.sh "${fuzz_in_db[@]}"
	else
		report_skip "clang-tidy (fuzz)" \
			"no fuzz units in build/compile_commands.json"
	fi

	gate "doxygen Doxyfile (0 warnings/errors)" doxygen_gate
	gate "audit_public_headers.py" python3 tools/dev/audit_public_headers.py
fi

gate "version.sh check" tools/dev/version.sh check
gate "check-shebangs.sh" bash tools/dev/check-shebangs.sh
gate "check-adr-refs.sh" bash tools/dev/check-adr-refs.sh

printf '\n===== check summary =====\n'
printf '[ok] %d  [skip] %d  [FAIL] %d\n' \
	"$passed" "$skipped" "${#failures[@]}"
if [ "${#failures[@]}" -gt 0 ]; then
	printf 'failed gates:\n'
	for failure in "${failures[@]}"; do
		printf '  - %s\n' "$failure"
	done
	exit 1
fi
printf 'all gates passed\n'
exit 0
