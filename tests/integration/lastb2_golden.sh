#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Characterize lastb2 against a seeded daemon and a legacy btmp fixture. The
# fixture is checked in because a hand-built btmp would only test our own idea
# of the format, not the bytes a real system write.
#
# Usage: cli_golden.sh SESSD LASTB2

set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)

CLI_GOLDEN_SESSD=$1
CLI_GOLDEN_CLIENT=$2
CLI_GOLDEN_NAME=lastb2
CLI_GOLDEN_SOURCE=$ROOT

. "$ROOT/tests/helpers/cli_golden.sh"

cli_golden_init
SOCKET="$CLI_GOLDEN_TMP/io.sessd"
BTMP="$CLI_GOLDEN_TMP/btmp_failed.btmp"
cp "$ROOT/tests/fixtures/wtmp/btmp_failed.btmp" "$BTMP"

cli_golden_case help --help
cli_golden_case version --version
if [ "$(id -u)" -eq 0 ]; then
	cli_golden_case no_args --socket "$SOCKET"
	cli_golden_case user_mallory --socket "$SOCKET" -u mallory
	cli_golden_case user_missing --socket "$SOCKET" -u nobody
	cli_golden_case limit_0 --socket "$SOCKET" -n 0
	cli_golden_case limit_1 --socket "$SOCKET" -n 1
	cli_golden_case since --socket "$SOCKET" --since 2024-01-15
	cli_golden_case until --socket "$SOCKET" --until 2024-01-15
	cli_golden_case json --socket "$SOCKET" --json
	cli_golden_case json_user --socket "$SOCKET" --json -u mallory
	cli_golden_case bad_flag --socket "$SOCKET" --bogus
else
	echo "cli-golden: SKIP lastb2 daemon cases (requires root; covered by the rootful job)"
fi
cli_golden_case file -f "$BTMP"
cli_golden_case file_json -f "$BTMP" --json
cli_golden_case file_user_missing -f "$BTMP" -u nobody
cli_golden_case file_missing -f "$CLI_GOLDEN_TMP/does-not-exist.btmp"
cli_golden_case f_missing_value -f

cli_golden_finish
