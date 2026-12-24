#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Run one test under Valgrind and fail if any process, including forked
# children, reported an error. The test harness parent often exits 0 even when
# a forked child leaked; collecting per-process logs closes that gap.
set -u

export SESSD_UNDER_VALGRIND=1
SESSD_VALGRIND_SUPP="$(dirname -- "$0")/valgrind-sqlite.supp"
log_dir=$(mktemp -d "${TMPDIR:-/tmp}/sessd-valgrind.XXXXXX") || exit 1
cleanup() {
	rm -rf "$log_dir"
}
trap cleanup 0 1 2 15

valgrind --trace-children=yes --child-silent-after-fork=no \
	--suppressions="$SESSD_VALGRIND_SUPP" \
	--leak-check=full --show-leak-kinds=all --error-exitcode=99 \
	--log-file="$log_dir/%p.log" "$@"
rc=$?

if grep -Eq 'ERROR SUMMARY: [1-9][0-9]* errors' "$log_dir"/*.log 2>/dev/null; then
	echo "valgrind-wrapper: memory errors were reported" >&2
	grep -H -B2 -A30 -E 'definitely lost in loss record|Invalid read|Invalid write' \
		"$log_dir"/*.log >&2 || true
	grep -H -E 'ERROR SUMMARY|definitely lost|indirectly lost' "$log_dir"/*.log >&2 || true
	rc=99
fi

exit "$rc"
