#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Static check: the shipped PAM documentation must never recommend
# `[default=die]` with pam_sessd. The authfail instance always returns
# PAM_IGNORE; under Linux-PAM's `default` action that is mapped to a hard
# denial (PAM_PERM_DENIED), which locks out the account, including root.
# The safe controls are `optional` or an explicit `[success=ok default=ignore]`.
#
# Warnings that merely explain the trap ("Do NOT use [default=die] ...") are
# fine; only a config line that actually pairs `[default=die]` with the module
# is forbidden. Run from any directory, with no privileges and no PAM runtime.

set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$ROOT"

fail() {
	echo "pam-docs-no-die: $*" >&2
	exit 1
}

# A configuration directive: optional whitespace, `auth`, whitespace, then
# the `[default=die]` control field on the same line. Prose in backticks and
# the warning paragraphs do not match because they are not line directives.
if grep -rniE '^[[:space:]]*auth[[:space:]]+\[default=die\][[:space:]]+[^[:space:]]*pam_sessd' \
	docs contrib; then
	fail "found [default=die] paired with pam_sessd in docs/ or contrib/"
fi

# Also catch the troff rendering of the directive in the man page, where the
# control field may be quoted as `.B auth [default=die] pam_sessd.so authfail`.
if grep -rniE '\.B[[:space:]]+auth[[:space:]]+\[default=die\][[:space:]]+pam_sessd' \
	docs contrib; then
	fail "found [default=die] in the man-page synopsis"
fi

# Guard the two known-good spellings so a careless global replacement cannot
# neutralise the check: both documents must still show `optional`.
grep -q 'auth optional pam_sessd.so authfail' contrib/pam/README.pam ||
	fail "contrib/pam/README.pam lost the safe 'auth optional' directive"
grep -q 'auth optional pam_sessd.so authfail' docs/usage/pam.md ||
	fail "docs/usage/pam.md lost the safe 'auth optional' directive"
grep -q 'auth optional pam_sessd.so authfail' docs/man/pam_sessd.8 ||
	fail "docs/man/pam_sessd.8 lost the safe 'auth optional' directive"

echo "pam-docs-no-die: PAM documentation uses safe authfail controls"
