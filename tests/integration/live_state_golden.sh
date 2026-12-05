#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Characterize collect_logind through the mock logind/bus ops.
#
# Usage: live_state_golden.sh TEST-LIVE-STATE
#
# Each scenario is a separate invocation and a separate golden, so a failure
# names the exact path. Run with TOOL_GOLDEN_UPDATE=1 to regenerate.

set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)

TOOL_GOLDEN_CLIENT=$1
TOOL_GOLDEN_NAME=live-state
TOOL_GOLDEN_SOURCE=$ROOT

. "$ROOT/tests/helpers/tool_golden.sh"

tool_golden_init

tool_golden_case sessions_eio --scenario sessions_eio
tool_golden_case sessions_enotsup --scenario sessions_enotsup
tool_golden_case sessions_empty --scenario sessions_empty
tool_golden_case sessions_three --scenario sessions_three
tool_golden_case fetch_user_fail --scenario fetch_user_fail
tool_golden_case fetch_tty_fail --scenario fetch_tty_fail
tool_golden_case fetch_host_fail --scenario fetch_host_fail
tool_golden_case fetch_pid_fail --scenario fetch_pid_fail
tool_golden_case dedup_hit --scenario dedup_hit
tool_golden_case dedup_pid_miss --scenario dedup_pid_miss
tool_golden_case dedup_tty_miss --scenario dedup_tty_miss
tool_golden_case dedup_user_miss --scenario dedup_user_miss
tool_golden_case bus_fd_down --scenario bus_fd_down
tool_golden_case owner_changed --scenario owner_changed

tool_golden_finish
