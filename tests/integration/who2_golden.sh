#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Characterize who2 against golden files.
#
# Usage: who2_golden.sh SESSD WHO2
#
# Cases run against the real daemon in standalone mode (PAM sessions, unknown
# idle) and against fixed Varlink responses for logind sessions with a known
# idle time and for empty/malformed responses. Run with CLI_GOLDEN_UPDATE=1
# to regenerate the checked-in goldens, then inspect the diff.

set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)

CLI_GOLDEN_SESSD=$1
CLI_GOLDEN_CLIENT=$2
CLI_GOLDEN_NAME=who2
CLI_GOLDEN_SOURCE=$ROOT

. "$ROOT/tests/helpers/cli_golden.sh"

cli_golden_init
SOCKET="$CLI_GOLDEN_TMP/io.sessd"
RESPONSES="$ROOT/tests/fixtures/cli/who2/responses"

cli_golden_case help --help
cli_golden_case version --version
cli_golden_case no_args --socket "$SOCKET"
cli_golden_case json --socket "$SOCKET" --json
cli_golden_case user_carol --socket "$SOCKET" -u carol
cli_golden_case user_nobody --socket "$SOCKET" -u nobody
cli_golden_case user_nobody_json --socket "$SOCKET" --json -u nobody
cli_golden_case socket_equals "--socket=$SOCKET"
cli_golden_case missing_socket --socket "$CLI_GOLDEN_TMP/missing.sock"
cli_golden_case bad_flag --bogus
cli_golden_case unsupported_limit -n 1
cli_golden_case unsupported_since --since 2024-01-15
cli_golden_case socket_missing_value --socket
cli_golden_case user_missing_value -u
cli_golden_case_fake idle_known "$RESPONSES/logind.json"
cli_golden_case_fake empty_text "$RESPONSES/empty.json"
cli_golden_case_fake empty_json "$RESPONSES/empty.json" --json
cli_golden_case_fake malformed "$RESPONSES/malformed.json"

cli_golden_finish
