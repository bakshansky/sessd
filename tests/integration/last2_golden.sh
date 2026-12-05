#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Characterize last2's command line and output against golden files. Golden
# files catch an accidental change in column layout or in how a negative limit
# is handled, wich no assertion on a single field would notice.
#
# Usage: cli_golden.sh SESSD LAST2
#
# The golden data is fixed (see tests/helpers/cli_golden.sh): alice and bob are
# closed sessions, carol is still logged in. Run with CLI_GOLDEN_UPDATE=1 to
# regenerate the checked-in goldens, then inspect the diff before committing:
# a blind regeneration just bless whatever bug you introduced.

set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)

CLI_GOLDEN_SESSD=$1
CLI_GOLDEN_CLIENT=$2
CLI_GOLDEN_NAME=last2
CLI_GOLDEN_SOURCE=$ROOT

. "$ROOT/tests/helpers/cli_golden.sh"

cli_golden_init
SOCKET="$CLI_GOLDEN_TMP/io.sessd"

cli_golden_case help --help
cli_golden_case version --version
cli_golden_case no_args --socket "$SOCKET"
cli_golden_case json --socket "$SOCKET" --json
cli_golden_case json_user --socket "$SOCKET" --json -u carol
cli_golden_case user_alice --socket "$SOCKET" -u alice
cli_golden_case limit_1 --socket "$SOCKET" -n 1
cli_golden_case limit_10 --socket "$SOCKET" -n 10
cli_golden_case limit_1000 --socket "$SOCKET" -n 1000
cli_golden_case limit_0 --socket "$SOCKET" -n 0
cli_golden_case limit_negative --socket "$SOCKET" -n -1
cli_golden_case limit_plus --socket "$SOCKET" -n +1
cli_golden_case since --socket "$SOCKET" --since 2024-01-15
cli_golden_case until --socket "$SOCKET" --until 2024-01-15
cli_golden_case until_epoch_zero --socket "$SOCKET" --until @0
cli_golden_case until_negative --socket "$SOCKET" --until @-1
cli_golden_case since_invalid_day --socket "$SOCKET" --since 2024-02-31
cli_golden_case since_at_empty --socket "$SOCKET" --since @
cli_golden_case since_epoch --socket "$SOCKET" --since @1705226400 --until @1705228200
cli_golden_case socket_equals "--socket=$SOCKET"
cli_golden_case bad_flag --socket "$SOCKET" --bogus
cli_golden_case f_missing_value -f

cli_golden_finish
