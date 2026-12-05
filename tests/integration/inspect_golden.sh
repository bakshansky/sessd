#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Characterize sessd-inspect against fixed databases.
#
# Usage: inspect_golden.sh SESSD-MIGRATE SESSD-INSPECT
#
# The only JSON fields normalized are db_size_bytes and boot ids: they describe
# the host and the SQLite build, not the database contract. Event timestamps
# and counts stay strict.

set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)

MIGRATE=$1
TOOL_GOLDEN_CLIENT=$2
TOOL_GOLDEN_NAME=inspect
TOOL_GOLDEN_SOURCE=$ROOT
TOOL_GOLDEN_JSON_HOST_NORMALIZE=1
export TOOL_GOLDEN_JSON_HOST_NORMALIZE

. "$ROOT/tests/helpers/tool_golden.sh"

tool_golden_init
TMP=$TOOL_GOLDEN_TMP
FIX="$ROOT/tests/fixtures/wtmp"

make_db() {
	"$MIGRATE" --db "$1" --wtmp /dev/null --btmp /dev/null --lastlog /dev/null \
		>/dev/null 2>&1
}

EMPTY="$TMP/empty.db"
make_db "$EMPTY"

DATA="$TMP/data.db"
make_db "$DATA"
"$MIGRATE" --db "$DATA" --wtmp "$FIX/login_logout.wtmp" --btmp "$FIX/btmp_failed.btmp" \
	--lastlog "$FIX/lastlog_uid0.lastlog" >/dev/null
python3 - "$DATA" <<'PY'
import sqlite3
import sys

connection = sqlite3.connect(sys.argv[1])
connection.execute(
	"UPDATE events SET boot_id='11111111-1111-4111-8111-111111111111' WHERE user='alice'"
)
connection.execute(
	"UPDATE events SET boot_id='22222222-2222-4222-8222-222222222222' WHERE user='mallory'"
)
connection.commit()
connection.close()
PY

CORRUPT="$TMP/corrupt.db"
cp "$DATA" "$CORRUPT"
python3 - "$CORRUPT" <<'PY'
import sys

with open(sys.argv[1], "r+b") as handle:
	handle.seek(4096)
	handle.write(b"\xff" * 64)
PY

READONLY="$TMP/readonly.db"
cp "$DATA" "$READONLY"
chmod 444 "$READONLY"

inspect_case() {
	name=$1
	db=$2
	shift 2
	tool_golden_case "$name" --db "$db" "$@"
}

tool_golden_case help --help
tool_golden_case version --version
tool_golden_case bad_flag --bogus
tool_golden_case missing_value --db

inspect_case empty_text "$EMPTY"
inspect_case empty_json "$EMPTY" --json
inspect_case data_text "$DATA"
inspect_case data_json "$DATA" --json
inspect_case corrupt_text "$CORRUPT"
inspect_case corrupt_json "$CORRUPT" --json
inspect_case missing_text "$TMP/does-not-exist.db"
inspect_case missing_json "$TMP/does-not-exist.db" --json
inspect_case readonly_text "$READONLY"
inspect_case readonly_json "$READONLY" --json

tool_golden_finish
