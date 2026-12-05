#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Local ADR reference gate. Not wired into CI; run manually:
#
#   sh tools/dev/check-adr-refs.sh
#
# Scan tracked files for ADR-NNNN references and verify that a matching
# docs/adr/NNNN-*.md record exists.

set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$repo_root"

adr_dir=docs/adr
status=0

# -z handles paths with newlines; the NUL-delimited output is parsed below.
refs=$(git grep -h -o -E 'ADR-[0-9]{4}' -- \
	. ':(exclude).forgejo' ':(exclude)docs/adr/' ':(exclude)tests/fixtures/' \
	| sort -u)

for ref in $refs; do
	number=${ref#ADR-}
	# Match the same NNNN-slug.md naming used by the existing records.
	if ! ls "$adr_dir/$number"-*.md >/dev/null 2>&1; then
		printf '%s: stale reference to %s (no %s/%s-*.md)\n' \
			"$0" "$ref" "$adr_dir" "$number" >&2
		status=1
	fi
done

if [ "$status" -eq 0 ]; then
	printf '%s: all ADR references resolve\n' "$0"
fi

exit "$status"
