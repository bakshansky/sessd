#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Characterize main's init/shutdown order and failure branches through the
# link-wrapped lifecycle binary.
#
# Usage: main_lifecycle_golden.sh TEST-MAIN-LIFECYCLE
#
# Run with TOOL_GOLDEN_UPDATE=1 to regenerate.

set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)

TOOL_GOLDEN_CLIENT=$1
TOOL_GOLDEN_NAME=main-lifecycle
TOOL_GOLDEN_SOURCE=$ROOT

. "$ROOT/tests/helpers/tool_golden.sh"

tool_golden_init

# golden-intent: main lifecycle no longer initializes or destroys the removed shadow writer
tool_golden_case help --scenario help
tool_golden_case version --scenario version
tool_golden_case bad_flag --scenario bad_flag
tool_golden_case foreground_normal --scenario foreground_normal
tool_golden_case config_missing --scenario config_missing
tool_golden_case log_init_fail --scenario log_init_fail
tool_golden_case detach_fail --scenario detach_fail
tool_golden_case db_open_fail --scenario db_open_fail
tool_golden_case db_open_fail_after_detach --scenario db_open_fail_after_detach
tool_golden_case varlink_fail --scenario varlink_fail
tool_golden_case live_state_fail --scenario live_state_fail
tool_golden_case pid_monitor_fail --scenario pid_monitor_fail
tool_golden_case daemon_run_ok --scenario daemon_run_ok
tool_golden_case daemon_run_fail --scenario daemon_run_fail
tool_golden_case daemonized_normal --scenario daemonized_normal
tool_golden_case config_invalid_log --scenario config_invalid_log
tool_golden_case db_migrate_fail --scenario db_migrate_fail
tool_golden_case spool_replay_fail --scenario spool_replay_fail

tool_golden_finish
