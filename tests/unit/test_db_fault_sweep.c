/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * Exhaustive fault-injection sweep over the SQLite write paths.
 *
 * Cartesian product: 8 write functions x 4 injection stages x 8 SQLite error
 * codes = 256 combinations. Every combination must honour the same contract:
 *   (a) rc < 0 with the mapped errno,
 *   (b) no prepared statement left on the connection,
 *   (c) event counts and lastlog count unchanged,
 *   (d) take_last_error() returns the expected reason once, then NONE,
 *   (e) SQLITE_CONSTRAINT maps to -EEXIST and sets no reason.
 *
 * The eight public write functions use prepared statements, not sqlite3_exec.
 * An "exec" stage fault is therefore delivered at statement execution (the
 * wrapped sqlite3_step); the sqlite3_exec wrapper is still provided so the
 * same injected code can be observed on exec-based paths too.
 *
 * Bind helpers in db.c collapse every SQLite failure to -EIO before calling
 * map_write_error(), so a bind-stage CONSTRAINT loses its identity: the sweep
 * asserts the real behaviour (-EIO / IO_ERROR) for that stage.
 */

#include "harness.h"

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <sqlite3.h>

#include "db_internal.h"
#include "sessd/common.h"
#include "sessd/db.h"

enum sweep_fault_stage {
	STAGE_NONE = 0,
	STAGE_PREPARE,
	STAGE_BIND,
	STAGE_STEP,
	STAGE_EXEC,
};

enum sweep_write_op {
	OP_EVENT_INSERT = 0,
	OP_EVENT_CONFIRM,
	OP_EVENT_CLOSE,
	OP_ABORT_EXPIRED,
	OP_LASTLOG_UPSERT,
	OP_PRUNE_BEFORE,
	OP_CLOSE_BY_PID,
	OP_CLOSE_BOOT_MISMATCH,
};

/* File-local knobs. This executable links only this translation unit, so the
 * __wrap_* symbols do not collide with the ones in test_db.c. */
static bool                   g_sw_fault_active;
static enum sweep_fault_stage g_sw_fault_stage = STAGE_NONE;
static int                    g_sw_fault_code = -1;
static int                    g_sw_bind_countdown;

static void
arm(enum sweep_fault_stage stage, int code, int bind_position)
{
	g_sw_fault_stage = stage;
	g_sw_fault_code = code;
	g_sw_bind_countdown = bind_position;
	g_sw_fault_active = true;
}

static void
disarm(void)
{
	g_sw_fault_active = false;
	g_sw_fault_stage = STAGE_NONE;
	g_sw_fault_code = -1;
	g_sw_bind_countdown = 0;
}

/* Returns SQLITE_OK when execution should proceed to the real bind. */
static int
bind_fault_code(void)
{
	if (!g_sw_fault_active || g_sw_fault_stage != STAGE_BIND) {
		return SQLITE_OK;
	}
	if (g_sw_bind_countdown > 0) {
		g_sw_bind_countdown -= 1;
		return SQLITE_OK;
	}
	g_sw_fault_active = false;
	return g_sw_fault_code;
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int __wrap_sqlite3_prepare_v2(sqlite3 *handle, const char *sql, int length,
                              sqlite3_stmt **statement, const char **tail);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __real_ prefix.
int __real_sqlite3_prepare_v2(sqlite3 *handle, const char *sql, int length,
                              sqlite3_stmt **statement, const char **tail);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int __wrap_sqlite3_bind_text(sqlite3_stmt *statement, int index, const char *value, int length,
                             sqlite3_destructor_type destructor);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __real_ prefix.
int __real_sqlite3_bind_text(sqlite3_stmt *statement, int index, const char *value, int length,
                             sqlite3_destructor_type destructor);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int __wrap_sqlite3_bind_int(sqlite3_stmt *statement, int index, int value);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __real_ prefix.
int __real_sqlite3_bind_int(sqlite3_stmt *statement, int index, int value);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int __wrap_sqlite3_bind_int64(sqlite3_stmt *statement, int index, sqlite3_int64 value);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __real_ prefix.
int __real_sqlite3_bind_int64(sqlite3_stmt *statement, int index, sqlite3_int64 value);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int __wrap_sqlite3_bind_null(sqlite3_stmt *statement, int index);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __real_ prefix.
int __real_sqlite3_bind_null(sqlite3_stmt *statement, int index);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int __wrap_sqlite3_step(sqlite3_stmt *statement);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __real_ prefix.
int __real_sqlite3_step(sqlite3_stmt *statement);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int __wrap_sqlite3_exec(sqlite3 *handle, const char *sql, sqlite3_callback callback, void *argument,
                        char **error_message);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __real_ prefix.
int __real_sqlite3_exec(sqlite3 *handle, const char *sql, sqlite3_callback callback, void *argument,
                        char **error_message);

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int
__wrap_sqlite3_prepare_v2(sqlite3 *handle, const char *sql, int length, sqlite3_stmt **statement,
                          const char **tail)
{
	if (g_sw_fault_active && g_sw_fault_stage == STAGE_PREPARE) {
		g_sw_fault_active = false;
		return g_sw_fault_code;
	}
	return __real_sqlite3_prepare_v2(handle, sql, length, statement, tail);
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int
__wrap_sqlite3_bind_text(sqlite3_stmt *statement, int index, const char *value, int length,
                         sqlite3_destructor_type destructor)
{
	int fault = bind_fault_code();

	if (fault != SQLITE_OK) {
		return fault;
	}
	return __real_sqlite3_bind_text(statement, index, value, length, destructor);
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int
__wrap_sqlite3_bind_int(sqlite3_stmt *statement, int index, int value)
{
	int fault = bind_fault_code();

	if (fault != SQLITE_OK) {
		return fault;
	}
	return __real_sqlite3_bind_int(statement, index, value);
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int
__wrap_sqlite3_bind_int64(sqlite3_stmt *statement, int index, sqlite3_int64 value)
{
	int fault = bind_fault_code();

	if (fault != SQLITE_OK) {
		return fault;
	}
	return __real_sqlite3_bind_int64(statement, index, value);
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int
__wrap_sqlite3_bind_null(sqlite3_stmt *statement, int index)
{
	int fault = bind_fault_code();

	if (fault != SQLITE_OK) {
		return fault;
	}
	return __real_sqlite3_bind_null(statement, index);
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int
__wrap_sqlite3_step(sqlite3_stmt *statement)
{
	/* EXEC faults on prepared-statement write paths surface here, because the
	 * eight write functions never call sqlite3_exec themselves. */
	if (g_sw_fault_active &&
	    (g_sw_fault_stage == STAGE_STEP || g_sw_fault_stage == STAGE_EXEC)) {
		g_sw_fault_active = false;
		return g_sw_fault_code;
	}
	return __real_sqlite3_step(statement);
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int
__wrap_sqlite3_exec(sqlite3 *handle, const char *sql, sqlite3_callback callback, void *argument,
                    char **error_message)
{
	if (g_sw_fault_active && g_sw_fault_stage == STAGE_EXEC) {
		g_sw_fault_active = false;
		if (error_message != NULL) {
			*error_message = NULL;
		}
		return g_sw_fault_code;
	}
	return __real_sqlite3_exec(handle, sql, callback, argument, error_message);
}

static struct sessd_event_t
sweep_event(const char *id, enum sessd_event_status status)
{
	struct sessd_event_t event = { 0 };

	event.event_id = id;
	event.session_id = id;
	event.timestamp_us = 1000;
	event.type = SESSD_EVENT_LOGIN;
	event.status = status;
	event.user = "alice";
	event.tty = "pts/1";
	event.host = "host.example";
	event.service = "sshd";
	event.source_ip = "192.0.2.10";
	event.pid = 4242;
	event.pid_start_ticks = 777;
	event.boot_id = "boot-old";
	event.logout_us = status == SESSD_EVENT_CLOSED ? 1500 : 0;
	return event;
}

static int
open_and_seed(struct sessd_db **out)
{
	struct sessd_db     *db = NULL;
	struct sessd_event_t event;

	if (sessd_db_open(":memory:", &db) != 0) {
		return -1;
	}
	event = sweep_event("base-pending", SESSD_EVENT_PENDING);
	if (sessd_db_event_insert(db, &event, NULL) != 0) {
		goto fail;
	}
	event = sweep_event("base-confirmed", SESSD_EVENT_CONFIRMED);
	if (sessd_db_event_insert(db, &event, NULL) != 0) {
		goto fail;
	}
	event = sweep_event("base-closed", SESSD_EVENT_CLOSED);
	if (sessd_db_event_insert(db, &event, NULL) != 0) {
		goto fail;
	}
	event = sweep_event("base-aborted", SESSD_EVENT_ABORTED);
	if (sessd_db_event_insert(db, &event, NULL) != 0) {
		goto fail;
	}
	*out = db;
	return 0;

fail:
	(void)sessd_db_close(db);
	return -1;
}

static void
snapshot(struct sessd_db *db, struct sessd_db_event_counts *counts, int64_t *lastlog_count)
{
	if (sessd_db_event_counts(db, counts) != 0) {
		*counts = (struct sessd_db_event_counts){ -1, -1, -1, -1, -1 };
	}
	if (sessd_db_lastlog_count(db, lastlog_count) != 0) {
		*lastlog_count = -1;
	}
}

static bool
same_snapshot(const struct sessd_db_event_counts *a, const struct sessd_db_event_counts *b,
              int64_t lastlog_a, int64_t lastlog_b)
{
	return a->total == b->total && a->confirmed == b->confirmed && a->pending == b->pending &&
	       a->closed == b->closed && a->aborted == b->aborted && lastlog_a == lastlog_b;
}

/* Negative-control helper: a copy of the event_insert tail with the
 * sqlite3_step() return code deliberately discarded. Enabled only through the
 * dispatch below when SESSD_FAULT_SWEEP_NEGATIVE_CONTROL is defined. */
static int
event_insert_ignoring_step_rc(struct sessd_db *db, const struct sessd_event_t *event,
                              int64_t *out_id)
{
	static const char sql[] =
		"INSERT INTO events (event_id, session_id, timestamp_us, type, status, user, "
		"created_us) VALUES ('neg-ctrl', 'neg-ctrl', 1, 1, 1, 'alice', 1)";
	sqlite3_stmt *statement = NULL;
	int           rc;

	(void)event;
	(void)out_id;
	rc = sqlite3_prepare_v2(sessd_db_raw_handle(db), sql, -1, &statement, NULL);
	if (rc != SQLITE_OK) {
		return rc == SQLITE_CONSTRAINT ? -EEXIST : -EIO;
	}
	(void)sqlite3_step(statement); /* deliberate bug: rc is ignored */
	(void)sqlite3_finalize(statement);
	return 0;
}

static int
invoke_write(enum sweep_write_op op, struct sessd_db *db)
{
	struct sessd_event_t        event;
	struct sessd_lastlog_info_t entry = { 0 };

	switch (op) {
	case OP_EVENT_INSERT:
		event = sweep_event("sweep-insert", SESSD_EVENT_PENDING);
#ifdef SESSD_FAULT_SWEEP_NEGATIVE_CONTROL
		if (g_sw_fault_stage == STAGE_STEP || g_sw_fault_stage == STAGE_EXEC) {
			return event_insert_ignoring_step_rc(db, &event, NULL);
		}
#endif
		return sessd_db_event_insert(db, &event, NULL);
	case OP_EVENT_CONFIRM:
		return sessd_db_event_confirm(db, "base-pending");
	case OP_EVENT_CLOSE:
		return sessd_db_event_close(db, "base-confirmed", 1500);
	case OP_ABORT_EXPIRED:
		return sessd_db_event_abort_expired(db, 2000, NULL);
	case OP_LASTLOG_UPSERT:
		(void)snprintf(entry.user, sizeof(entry.user), "import");
		entry.last_login_us = 2000;
		return sessd_db_lastlog_upsert(db, &entry);
	case OP_PRUNE_BEFORE:
		return sessd_db_prune_before(db, 2000, NULL);
	case OP_CLOSE_BY_PID:
		return sessd_db_session_close_by_pid(db, 4242, 777, true, NULL);
	case OP_CLOSE_BOOT_MISMATCH:
		return sessd_db_session_close_boot_mismatch(db, "boot-new", NULL);
	}
	return -1;
}

static void
expected_outcome(enum sweep_fault_stage stage, int code, int *out_errno,
                 enum sessd_db_degraded_reason *out_reason)
{
	if (stage == STAGE_BIND) {
		/* Every bind helper returns -EIO, so map_write_error() only ever
		 * sees -EIO and reports IO_ERROR -- including for CONSTRAINT. */
		*out_errno = -EIO;
		*out_reason = SESSD_DB_DEGRADED_IO_ERROR;
		return;
	}
	if (code == SQLITE_CONSTRAINT) {
		*out_errno = -EEXIST;
		*out_reason = SESSD_DB_DEGRADED_NONE;
		return;
	}
	*out_errno = -EIO;
	switch (code) {
	case SQLITE_CORRUPT:
		*out_reason = SESSD_DB_DEGRADED_CORRUPTION;
		break;
	case SQLITE_FULL:
		*out_reason = SESSD_DB_DEGRADED_DISK_FULL;
		break;
	case SQLITE_READONLY:
		*out_reason = SESSD_DB_DEGRADED_READONLY;
		break;
	case SQLITE_BUSY:
	case SQLITE_LOCKED:
		*out_reason = SESSD_DB_DEGRADED_BUSY;
		break;
	default:
		*out_reason = SESSD_DB_DEGRADED_IO_ERROR;
		break;
	}
}

static int
combo_fail(const char *context, const char *what)
{
	char detail[256];

	(void)snprintf(detail, sizeof(detail), "fault sweep %s: %s", context, what);
	harness_write_failure(__FILE__, __LINE__, detail);
	return 1;
}

static int
run_combo(enum sweep_write_op op, const char *op_name, enum sweep_fault_stage stage,
          const char *stage_name, int code)
{
	struct sessd_db              *db = NULL;
	struct sessd_db_event_counts  before;
	struct sessd_db_event_counts  after;
	int64_t                       lastlog_before = 0;
	int64_t                       lastlog_after = 0;
	enum sessd_db_degraded_reason expected_reason;
	int                           expected_errno;
	int                           rc;
	char                          context[128];

	(void)snprintf(context, sizeof(context), "op=%s stage=%s code=%d", op_name, stage_name,
	               code);
	if (open_and_seed(&db) != 0) {
		return combo_fail(context, "open_and_seed failed");
	}
	snapshot(db, &before, &lastlog_before);

	arm(stage, code, 0);
	rc = invoke_write(op, db);
	disarm();

	expected_outcome(stage, code, &expected_errno, &expected_reason);

	if (rc >= 0) {
		(void)sessd_db_close(db);
		return combo_fail(context, "expected rc < 0");
	}
	if (rc != expected_errno) {
		(void)sessd_db_close(db);
		return combo_fail(context, "unexpected errno");
	}
	if (sqlite3_next_stmt(sessd_db_raw_handle(db), NULL) != NULL) {
		(void)sessd_db_close(db);
		return combo_fail(context, "prepared statement leaked");
	}
	snapshot(db, &after, &lastlog_after);
	if (!same_snapshot(&before, &after, lastlog_before, lastlog_after)) {
		(void)sessd_db_close(db);
		return combo_fail(context, "database state changed");
	}
	if (sessd_db_take_last_error(db) != expected_reason) {
		(void)sessd_db_close(db);
		return combo_fail(context, "unexpected degraded reason");
	}
	if (sessd_db_take_last_error(db) != SESSD_DB_DEGRADED_NONE) {
		(void)sessd_db_close(db);
		return combo_fail(context, "reason was not consumed");
	}
	return sessd_db_close(db) == 0 ? 0 : combo_fail(context, "close failed");
}

static const struct {
	enum sweep_write_op op;
	const char         *name;
} write_ops[] = {
	{ OP_EVENT_INSERT, "event_insert" },     { OP_EVENT_CONFIRM, "event_confirm" },
	{ OP_EVENT_CLOSE, "event_close" },       { OP_ABORT_EXPIRED, "abort_expired" },
	{ OP_LASTLOG_UPSERT, "lastlog_upsert" }, { OP_PRUNE_BEFORE, "prune_before" },
	{ OP_CLOSE_BY_PID, "close_by_pid" },     { OP_CLOSE_BOOT_MISMATCH, "close_boot_mismatch" },
};

static const struct {
	enum sweep_fault_stage stage;
	const char            *name;
} fault_stages[] = {
	{ STAGE_PREPARE, "prepare" },
	{ STAGE_BIND, "bind" },
	{ STAGE_STEP, "step" },
	{ STAGE_EXEC, "exec" },
};

static const struct {
	int         code;
	const char *name;
} sqlite_codes[] = {
	{ SQLITE_CORRUPT, "CORRUPT" },   { SQLITE_FULL, "FULL" },
	{ SQLITE_READONLY, "READONLY" }, { SQLITE_BUSY, "BUSY" },
	{ SQLITE_LOCKED, "LOCKED" },     { SQLITE_IOERR, "IOERR" },
	{ SQLITE_NOMEM, "NOMEM" },       { SQLITE_CONSTRAINT, "CONSTRAINT" },
};

_Static_assert(SESSD_ARRAY_SIZE(write_ops) == 8U, "expected 8 write functions");
_Static_assert(SESSD_ARRAY_SIZE(fault_stages) == 4U, "expected 4 injection stages");
_Static_assert(SESSD_ARRAY_SIZE(sqlite_codes) == 8U, "expected 8 SQLite error codes");

static int
test_fault_sweep(void)
{
	for (size_t op = 0U; op < SESSD_ARRAY_SIZE(write_ops); ++op) {
		for (size_t stage = 0U; stage < SESSD_ARRAY_SIZE(fault_stages); ++stage) {
			for (size_t code = 0U; code < SESSD_ARRAY_SIZE(sqlite_codes); ++code) {
				int rc = run_combo(write_ops[op].op, write_ops[op].name,
				                   fault_stages[stage].stage,
				                   fault_stages[stage].name,
				                   sqlite_codes[code].code);

				ASSERT_EQ_INT(rc, 0);
			}
		}
	}
	/* The sweep covers every (write op, fault stage, SQLite code) combination. */
	ASSERT_EQ_INT((int)(SESSD_ARRAY_SIZE(write_ops) * SESSD_ARRAY_SIZE(fault_stages) *
	                    SESSD_ARRAY_SIZE(sqlite_codes)),
	              8 * 4 * 8);
	return 0;
}

/* Proves the negative-control helper really ignores the step return code:
 * with an injected IOERR it still reports success. When
 * SESSD_FAULT_SWEEP_NEGATIVE_CONTROL is defined the sweep dispatches through
 * this helper and fails at assertion (a) instead. */
static int
test_negative_control_helper(void)
{
	struct sessd_db     *db = NULL;
	struct sessd_event_t event = sweep_event("neg-ctrl-check", SESSD_EVENT_PENDING);

	if (open_and_seed(&db) != 0) {
		return 1;
	}
	arm(STAGE_STEP, SQLITE_IOERR, 0);
	ASSERT_EQ_INT(event_insert_ignoring_step_rc(db, &event, NULL), 0);
	disarm();
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_fault_sweep),
	RUN_TEST(test_negative_control_helper),
};

TEST_MAIN(cases)
