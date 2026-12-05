#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Characterize lastlog2 against golden files.
#
# Usage: lastlog2_golden.sh SESSD LASTLOG2
#
# The fixed database contains lastlog rows for alice and bob. Empty responses
# come from a fixed Varlink server because a daemon with an empty lastlog table
# would require a second database. Run with CLI_GOLDEN_UPDATE=1 to regenerate
# the goldens, then inspect the diff.

set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)

CLI_GOLDEN_SESSD=$1
CLI_GOLDEN_CLIENT=$2
CLI_GOLDEN_NAME=lastlog2
CLI_GOLDEN_SOURCE=$ROOT

. "$ROOT/tests/helpers/cli_golden.sh"

cli_golden_init
SOCKET="$CLI_GOLDEN_TMP/io.sessd"
printf '%s\n' '{"parameters":{"entries":[]}}' >"$CLI_GOLDEN_TMP/empty.json"

cli_golden_case help --help
cli_golden_case version --version
cli_golden_case no_args --socket "$SOCKET"
cli_golden_case json --socket "$SOCKET" --json
cli_golden_case user_alice --socket "$SOCKET" -u alice
cli_golden_case user_alice_json --socket "$SOCKET" --json -u alice
cli_golden_case user_nobody --socket "$SOCKET" -u nobody
cli_golden_case user_nobody_json --socket "$SOCKET" --json -u nobody
cli_golden_case socket_equals "--socket=$SOCKET"
cli_golden_case missing_socket --socket "$CLI_GOLDEN_TMP/missing.sock"
cli_golden_case bad_flag --bogus
cli_golden_case unsupported_limit -n 1
cli_golden_case unsupported_bounds --until 2024-01-15
cli_golden_case socket_missing_value --socket
cli_golden_case user_missing_value -u
cli_golden_case_fake empty_text "$CLI_GOLDEN_TMP/empty.json"
cli_golden_case_fake empty_json "$CLI_GOLDEN_TMP/empty.json" --json

cli_golden_finish
