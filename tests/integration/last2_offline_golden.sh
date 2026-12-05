#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Characterize last2 -f offline legacy wtmp reading against committed fixtures.
#
# Usage: last2_offline_golden.sh LAST2
#
# The harness copies the fixtures under its temporary directory so stderr paths
# normalize to <TMPDIR>. Run with TOOL_GOLDEN_UPDATE=1 to regenerate the
# checked-in goldens, then inspect the diff before committing.

set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)

TOOL_GOLDEN_CLIENT=$1
TOOL_GOLDEN_NAME=last2-offline
TOOL_GOLDEN_SOURCE=$ROOT

. "$ROOT/tests/helpers/tool_golden.sh"

tool_golden_init

FIX="$TOOL_GOLDEN_TMP/fixtures"
mkdir -p "$FIX"
cp -R "$ROOT/tests/fixtures/wtmp/." "$FIX"/

tool_golden_case help --help
tool_golden_case empty -f "$FIX/empty.wtmp"
tool_golden_case one_login -f "$FIX/one_login.wtmp"
tool_golden_case login_logout -f "$FIX/login_logout.wtmp"
tool_golden_case login_logout_long --file "$FIX/login_logout.wtmp"
tool_golden_case ten_logins -f "$FIX/ten_logins.wtmp"
tool_golden_case ten_logins_limit_3 -f "$FIX/ten_logins.wtmp" -n 3
tool_golden_case ten_logins_user -f "$FIX/ten_logins.wtmp" -u user4
tool_golden_case ten_logins_since -f "$FIX/ten_logins.wtmp" --since @1705400300
tool_golden_case ten_logins_until -f "$FIX/ten_logins.wtmp" --until @1705400600
tool_golden_case ten_logins_limit_zero -f "$FIX/ten_logins.wtmp" -n 0
tool_golden_case truncated -f "$FIX/truncated.wtmp"
tool_golden_case corrupted -f "$FIX/corrupted.wtmp"
tool_golden_case clock_backwards -f "$FIX/clock_backwards.wtmp"
tool_golden_case clock_backwards_pairing -f "$FIX/clock_backwards_pairing.wtmp"
tool_golden_case missing -f "$FIX/does-not-exist.wtmp"
tool_golden_case json_one -f "$FIX/login_logout.wtmp" --json
tool_golden_case json_limit_2 -f "$FIX/ten_logins.wtmp" --json -n 2
tool_golden_case f_missing_value -f

tool_golden_finish
