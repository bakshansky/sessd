#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Characterize daemon_detach through real forking with wrapped syscalls.
#
# Usage: daemon_detach_golden.sh TEST-DAEMON-DETACH
#
# Run with TOOL_GOLDEN_UPDATE=1 to regenerate.

set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)

TOOL_GOLDEN_CLIENT=$1
TOOL_GOLDEN_NAME=daemon-detach
TOOL_GOLDEN_SOURCE=$ROOT
CLIENT_DIR=$(dirname "$TOOL_GOLDEN_CLIENT")
TOOL_GOLDEN_WORKDIR=$(dirname "$(dirname "$(dirname "$CLIENT_DIR")")")

. "$ROOT/tests/helpers/tool_golden.sh"

tool_golden_init

tool_golden_case normal --scenario normal
tool_golden_case first_fork_fail --scenario first_fork_fail
tool_golden_case setsid_fail --scenario setsid_fail
tool_golden_case second_fork_fail --scenario second_fork_fail
tool_golden_case dup2_fail --scenario dup2_fail
tool_golden_case write_fail --scenario write_fail
tool_golden_case open_fail --scenario open_fail
tool_golden_case read_timeout --scenario read_timeout
tool_golden_case handshake_ok --scenario handshake_ok
tool_golden_case handshake_fail --scenario handshake_fail
tool_golden_case grandchild_setsid --scenario grandchild_setsid
tool_golden_case chdir_not_called --scenario chdir_not_called

tool_golden_finish
