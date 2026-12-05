#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Characterize sessd-migrate against committed binary fixtures.
#
# Usage: migrate_golden.sh SESSD-MIGRATE
#
# Every case uses explicit --wtmp/--btmp/--lastlog paths under the temporary
# directory so the test never reads system logs. Run with
# TOOL_GOLDEN_UPDATE=1 to regenerate the goldens, then inspect the diff.

set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)

TOOL_GOLDEN_CLIENT=$1
TOOL_GOLDEN_NAME=migrate
TOOL_GOLDEN_SOURCE=$ROOT

. "$ROOT/tests/helpers/tool_golden.sh"

tool_golden_init
TMP=$TOOL_GOLDEN_TMP
FIX="$TMP/fixtures"
WTMPDB_FIX="$ROOT/tests/fixtures/wtmpdb"
LASTLOG2_FIX="$ROOT/tests/fixtures/lastlog2"
mkdir -p "$FIX"
cp -R "$ROOT/tests/fixtures/wtmp/." "$FIX"/

fail() {
	echo "migrate-golden: $*" >&2
	exit 1
}

make_db() {
	"$TOOL_GOLDEN_CLIENT" --db "$1" --wtmp /dev/null --btmp /dev/null --lastlog /dev/null \
		>/dev/null 2>&1 || fail "cannot initialize $1"
}

# migrate_case NAME DB [ARGS...]
migrate_case() {
	name=$1
	db=$2
	shift 2
	tool_golden_case "$name" --db "$db" "$@"
}

# wtmpdb_case NAME DB [ARGS...] keeps the legacy sources empty.
wtmpdb_case() {
	name=$1
	db=$2
	shift 2
	migrate_case "$name" "$db" --wtmp /dev/null --btmp /dev/null --lastlog /dev/null "$@"
}

# lastlog2_case NAME DB [ARGS...] keeps the legacy sources empty.
lastlog2_case() {
	name=$1
	db=$2
	shift 2
	migrate_case "$name" "$db" --wtmp /dev/null --btmp /dev/null --lastlog /dev/null "$@"
}

capture_state() {
	name=$1
	db=$2
	python3 "$ROOT/tests/helpers/migrate_state.py" "$db" >"$TMP/run/$name.state"
	tool_golden_compare_file "$name" state "$TMP/run/$name.state"
}

capture_lastlog() {
	name=$1
	db=$2
	python3 "$ROOT/tests/helpers/lastlog_state.py" "$db" >"$TMP/run/$name.lastlog"
	tool_golden_compare_file "$name" lastlog "$TMP/run/$name.lastlog"
}

tool_golden_case help --help
tool_golden_case version --version
tool_golden_case bad_flag --bogus
tool_golden_case missing_value --wtmp

DB="$TMP/missing-wtmp.db"
make_db "$DB"
migrate_case missing_wtmp "$DB" --wtmp "$FIX/does-not-exist.wtmp" --btmp /dev/null \
	--lastlog /dev/null

DB="$TMP/missing-btmp.db"
make_db "$DB"
migrate_case missing_btmp "$DB" --wtmp /dev/null --btmp "$FIX/does-not-exist.btmp" \
	--lastlog /dev/null

DB="$TMP/missing-lastlog.db"
make_db "$DB"
migrate_case missing_lastlog "$DB" --wtmp /dev/null --btmp /dev/null \
	--lastlog "$FIX/does-not-exist.lastlog"

DB="$TMP/dry-run.db"
make_db "$DB"
before=$(sha256sum "$DB" | cut -d' ' -f1)
migrate_case dry_run "$DB" --dry-run --wtmp "$FIX/one_login.wtmp" --btmp /dev/null \
	--lastlog "$FIX/lastlog_uid0.lastlog"
after=$(sha256sum "$DB" | cut -d' ' -f1)
[ "$before" = "$after" ] || fail "dry-run modified the database"

DB="$TMP/one-login.db"
make_db "$DB"
migrate_case one_login "$DB" --wtmp "$FIX/one_login.wtmp" --btmp /dev/null --lastlog /dev/null
capture_state one_login "$DB"

DB="$TMP/login-logout.db"
make_db "$DB"
migrate_case login_logout "$DB" --wtmp "$FIX/login_logout.wtmp" --btmp /dev/null \
	--lastlog /dev/null
capture_state login_logout "$DB"

DB="$TMP/ten-logins.db"
make_db "$DB"
migrate_case ten_logins "$DB" --wtmp "$FIX/ten_logins.wtmp" --btmp /dev/null \
	--lastlog /dev/null
capture_state ten_logins "$DB"

DB="$TMP/truncated.db"
make_db "$DB"
migrate_case truncated "$DB" --wtmp "$FIX/truncated.wtmp" --btmp /dev/null --lastlog /dev/null
capture_state truncated "$DB"

DB="$TMP/corrupted.db"
make_db "$DB"
migrate_case corrupted "$DB" --wtmp "$FIX/corrupted.wtmp" --btmp /dev/null --lastlog /dev/null
capture_state corrupted "$DB"

DB="$TMP/clock-backwards.db"
make_db "$DB"
migrate_case clock_backwards "$DB" --wtmp "$FIX/clock_backwards.wtmp" --btmp /dev/null \
	--lastlog /dev/null
capture_state clock_backwards "$DB"

DB="$TMP/btmp.db"
make_db "$DB"
migrate_case btmp "$DB" --wtmp /dev/null --btmp "$FIX/btmp_failed.btmp" --lastlog /dev/null
capture_state btmp "$DB"

DB="$TMP/lastlog.db"
make_db "$DB"
migrate_case lastlog "$DB" --wtmp /dev/null --btmp /dev/null --lastlog "$FIX/lastlog_uid0.lastlog"
capture_state lastlog "$DB"

DB="$TMP/no-resolve.db"
make_db "$DB"
migrate_case no_resolve "$DB" --wtmp /dev/null --btmp /dev/null \
	--lastlog "$FIX/lastlog_uid0.lastlog" --no-resolve
capture_state no_resolve "$DB"

DB="$TMP/idempotent.db"
make_db "$DB"
migrate_case idempotent_first "$DB" --wtmp "$FIX/login_logout.wtmp" --btmp /dev/null \
	--lastlog /dev/null
migrate_case idempotent_second "$DB" --wtmp "$FIX/login_logout.wtmp" --btmp /dev/null \
	--lastlog /dev/null
capture_state idempotent_second "$DB"

DB="$TMP/collision.db"
make_db "$DB"
migrate_case collision "$DB" --wtmp "$FIX/collision.wtmp" --btmp "$FIX/collision.btmp" \
	--lastlog /dev/null
capture_state collision "$DB"

DB="$TMP/wtmpdb-empty.db"
make_db "$DB"
wtmpdb_case wtmpdb_empty "$DB" --from-wtmpdb "$WTMPDB_FIX/empty.db"
capture_state wtmpdb_empty "$DB"

DB="$TMP/wtmpdb-one.db"
make_db "$DB"
wtmpdb_case wtmpdb_one_user "$DB" --from-wtmpdb "$WTMPDB_FIX/one_user.db"
capture_state wtmpdb_one_user "$DB"

DB="$TMP/wtmpdb-ten.db"
make_db "$DB"
wtmpdb_case wtmpdb_ten_users "$DB" --from-wtmpdb "$WTMPDB_FIX/ten_users_with_reboot.db"
capture_state wtmpdb_ten_users "$DB"

DB="$TMP/wtmpdb-orphan.db"
make_db "$DB"
wtmpdb_case wtmpdb_orphan "$DB" --from-wtmpdb "$WTMPDB_FIX/orphan_login.db"
capture_state wtmpdb_orphan "$DB"

DB="$TMP/wtmpdb-clock.db"
make_db "$DB"
wtmpdb_case wtmpdb_clock "$DB" --from-wtmpdb "$WTMPDB_FIX/clock_backwards.db"
capture_state wtmpdb_clock "$DB"

DB="$TMP/wtmpdb-corrupt.db"
make_db "$DB"
wtmpdb_case wtmpdb_corrupt_schema "$DB" --from-wtmpdb "$WTMPDB_FIX/corrupt_schema.db"

DB="$TMP/wtmpdb-partial.db"
make_db "$DB"
wtmpdb_case wtmpdb_partial_schema "$DB" --from-wtmpdb "$WTMPDB_FIX/partial_schema.db"

DB="$TMP/wtmpdb-missing.db"
make_db "$DB"
wtmpdb_case wtmpdb_missing "$DB" --from-wtmpdb "$TMP/does-not-exist.db"

DB="$TMP/wtmpdb-idempotent.db"
make_db "$DB"
wtmpdb_case wtmpdb_idempotent_first "$DB" --from-wtmpdb "$WTMPDB_FIX/one_user.db"
wtmpdb_case wtmpdb_idempotent_second "$DB" --from-wtmpdb "$WTMPDB_FIX/one_user.db"
capture_state wtmpdb_idempotent_second "$DB"

DB="$TMP/wtmpdb-cross.db"
make_db "$DB"
migrate_case wtmpdb_cross_format "$DB" --wtmp "$FIX/one_login.wtmp" \
	--btmp /dev/null --lastlog /dev/null --from-wtmpdb "$WTMPDB_FIX/one_user.db"
capture_state wtmpdb_cross_format "$DB"

DB="$TMP/wtmpdb-dry.db"
make_db "$DB"
before=$(sha256sum "$DB" | cut -d' ' -f1)
wtmpdb_case wtmpdb_dry_run "$DB" --dry-run --from-wtmpdb "$WTMPDB_FIX/one_user.db"
after=$(sha256sum "$DB" | cut -d' ' -f1)
[ "$before" = "$after" ] || fail "wtmpdb dry-run modified the database"


DB="$TMP/lastlog2-empty.db"
make_db "$DB"
lastlog2_case lastlog2_empty "$DB" --from-lastlog2 "$LASTLOG2_FIX/empty.db"
capture_state lastlog2_empty "$DB"
capture_lastlog lastlog2_empty "$DB"

DB="$TMP/lastlog2-five.db"
make_db "$DB"
lastlog2_case lastlog2_five_users "$DB" --from-lastlog2 "$LASTLOG2_FIX/five_users.db"
capture_state lastlog2_five_users "$DB"
capture_lastlog lastlog2_five_users "$DB"

DB="$TMP/lastlog2-null-tty.db"
make_db "$DB"
lastlog2_case lastlog2_null_tty "$DB" --from-lastlog2 "$LASTLOG2_FIX/null_tty.db"
capture_state lastlog2_null_tty "$DB"
capture_lastlog lastlog2_null_tty "$DB"

DB="$TMP/lastlog2-zero.db"
make_db "$DB"
lastlog2_case lastlog2_zero_time "$DB" --from-lastlog2 "$LASTLOG2_FIX/zero_time.db"
capture_state lastlog2_zero_time "$DB"
capture_lastlog lastlog2_zero_time "$DB"

DB="$TMP/lastlog2-idempotent.db"
make_db "$DB"
lastlog2_case lastlog2_idempotent_first "$DB" --from-lastlog2 "$LASTLOG2_FIX/five_users.db"
lastlog2_case lastlog2_idempotent_second "$DB" --from-lastlog2 "$LASTLOG2_FIX/five_users.db"
capture_state lastlog2_idempotent_second "$DB"
capture_lastlog lastlog2_idempotent_second "$DB"

DB="$TMP/lastlog2-newer.db"
make_db "$DB"
migrate_case lastlog2_overwrite_newer "$DB" --wtmp /dev/null --btmp /dev/null \
	--lastlog "$FIX/lastlog_uid0.lastlog" --from-lastlog2 "$LASTLOG2_FIX/newer_root.db"
capture_lastlog lastlog2_overwrite_newer "$DB"

DB="$TMP/lastlog2-older.db"
make_db "$DB"
migrate_case lastlog2_overwrite_older "$DB" --wtmp /dev/null --btmp /dev/null \
	--lastlog "$FIX/lastlog_uid0.lastlog" --from-lastlog2 "$LASTLOG2_FIX/older_root.db"
capture_lastlog lastlog2_overwrite_older "$DB"

DB="$TMP/lastlog2-corrupt.db"
make_db "$DB"
lastlog2_case lastlog2_corrupt_schema "$DB" --from-lastlog2 "$LASTLOG2_FIX/corrupt_schema.db"

DB="$TMP/lastlog2-partial.db"
make_db "$DB"
lastlog2_case lastlog2_partial_schema "$DB" --from-lastlog2 "$LASTLOG2_FIX/partial_schema.db"

DB="$TMP/lastlog2-missing.db"
make_db "$DB"
lastlog2_case lastlog2_missing "$DB" --from-lastlog2 "$TMP/does-not-exist.db"

DB="$TMP/lastlog2-dry.db"
make_db "$DB"
before=$(sha256sum "$DB" | cut -d' ' -f1)
lastlog2_case lastlog2_dry_run "$DB" --dry-run --from-lastlog2 "$LASTLOG2_FIX/five_users.db"
after=$(sha256sum "$DB" | cut -d' ' -f1)
[ "$before" = "$after" ] || fail "lastlog2 dry-run modified the database"

tool_golden_finish
