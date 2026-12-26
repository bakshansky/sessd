/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * Degraded-mode axioms: the reason a database enters degraded mode is sticky,
 * observability never lies about it, and reads keep working while writes stop.
 *
 * The fault injector below wraps sqlite3_step() and matches the SQL text of the
 * statement via sqlite3_sql(). This delivers a real SQLite error code through
 * the production write path (db.c map_write_error() -> session.c note_db_error())
 * instead of poking manager fields by hand. The write fault and the bounded
 * quick_check fault are independent slots, so the CORRUPTION override can be
 * exercised by pairing an operational write error with a corrupt quick_check.
 *
 * Tests:
 *   T1  write-op x SQLite-code matrix: degraded=true, reason != NONE and equal
 *       to map_write_error()'s expectation; CORRUPTION override is separate.
 *   T2  stickiness of the reason across follow-up events: the test asserts the
 *       target invariant (reason unchanged).
 *   T3  -ETIMEDOUT is a no-op on both a clean and a degraded manager.
 *   T4  Status reports the injected reason honestly for busy/io_error/
 *       disk_full/readonly, with db_health_checked_ms kept fresh.
 *   T5  read models work while degraded (0 / -ENOENT), writes return -EIO.
 *   T6  docs/operations/troubleshooting.md names == reason_name() (6 values).
 *
 * Linker wraps required:
 *   -Wl,--wrap=sqlite3_step
 */

#include "harness.h"

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <jansson.h>
#include <sqlite3.h>

#include "sessd/common.h"
#include "sessd/db.h"
#include "sessd/live_state.h"
#include "sessd/session.h"
#include "sessd/util_time.h"

#include "varlink_dispatch.h"

/* SQL fragments used to target the exact write step; the read lookups and the
 * bounded quick_check never match these, so fault injection is deterministic. */
#define AX_SQL_INSERT_EVENT "INSERT INTO events"
#define AX_SQL_CONFIRM_EVENT "UPDATE events SET status = ? WHERE session_id"
#define AX_SQL_CLOSE_EVENT "UPDATE events SET status = ?, logout_us"
#define AX_SQL_ABORT_EVENT "UPDATE events SET status = ? WHERE status"
#define AX_SQL_QUICK_CHECK "quick_check"

struct ax_step_fault {
	bool        armed;
	const char *fragment;
	int         code;
};

/* Slot 0 targets the write, slot 1 targets the follow-up quick_check. */
static struct ax_step_fault ax_write_fault;
static struct ax_step_fault ax_check_fault;

static void
ax_fault_clear(struct ax_step_fault *fault)
{
	fault->armed = false;
	fault->fragment = NULL;
	fault->code = SQLITE_OK;
}

static void
ax_fault_arm(struct ax_step_fault *fault, const char *fragment, int code)
{
	ax_fault_clear(fault);
	fault->armed = true;
	fault->fragment = fragment;
	fault->code = code;
}

static void
ax_faults_clear_all(void)
{
	ax_fault_clear(&ax_write_fault);
	ax_fault_clear(&ax_check_fault);
}

// NOLINTBEGIN(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires these prefixes.
int __wrap_sqlite3_step(sqlite3_stmt *statement);
int __real_sqlite3_step(sqlite3_stmt *statement);
// NOLINTEND(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

int
__wrap_sqlite3_step(sqlite3_stmt *statement)
{
	struct ax_step_fault *slots[2] = { &ax_write_fault, &ax_check_fault };
	const char           *sql;

	if (ax_write_fault.armed || ax_check_fault.armed) {
		sql = sqlite3_sql(statement);
		if (sql != NULL) {
			for (size_t index = 0U; index < SESSD_ARRAY_SIZE(slots); ++index) {
				struct ax_step_fault *fault = slots[index];

				if (fault->armed && fault->fragment != NULL &&
				    strstr(sql, fault->fragment) != NULL) {
					int code = fault->code;

					/* One shot: the same fault must not trip a later step. */
					ax_fault_clear(fault);
					return code;
				}
			}
		}
	}
	return __real_sqlite3_step(statement);
}

enum ax_write_op {
	AX_OP_LOGIN = 0,
	AX_OP_LOGIN_CONFIRMED,
	AX_OP_LOGIN_FAILED,
	AX_OP_CONFIRM,
	AX_OP_LOGOUT,
	AX_OP_ABORT_EXPIRED,
	AX_OP_COUNT,
};

static const struct {
	enum ax_write_op op;
	const char      *name;
	const char      *sql;
} ax_write_ops[] = {
	{ AX_OP_LOGIN, "login", AX_SQL_INSERT_EVENT },
	{ AX_OP_LOGIN_CONFIRMED, "login_confirmed", AX_SQL_INSERT_EVENT },
	{ AX_OP_LOGIN_FAILED, "login_failed", AX_SQL_INSERT_EVENT },
	{ AX_OP_CONFIRM, "confirm", AX_SQL_CONFIRM_EVENT },
	{ AX_OP_LOGOUT, "logout", AX_SQL_CLOSE_EVENT },
	{ AX_OP_ABORT_EXPIRED, "abort_expired", AX_SQL_ABORT_EVENT },
};

static const struct {
	int         code;
	const char *name;
} ax_sqlite_codes[] = {
	{ SQLITE_CORRUPT, "CORRUPT" }, { SQLITE_FULL, "FULL" },     { SQLITE_READONLY, "READONLY" },
	{ SQLITE_BUSY, "BUSY" },       { SQLITE_LOCKED, "LOCKED" }, { SQLITE_IOERR, "IOERR" },
	{ SQLITE_NOMEM, "NOMEM" },
};

_Static_assert(SESSD_ARRAY_SIZE(ax_write_ops) == (size_t)AX_OP_COUNT, "expected 6 write ops");
_Static_assert(SESSD_ARRAY_SIZE(ax_sqlite_codes) == 7U, "expected 7 SQLite codes");

static struct sessd_login_request
ax_make_request(const char *event_id, const char *user)
{
	struct sessd_login_request request = { 0 };

	request.event_id = event_id;
	request.user = user;
	request.tty = "pts/2";
	request.host = "host.example";
	request.service = "sshd";
	request.source_ip = "192.0.2.20";
	return request;
}

static struct sessd_event_t
ax_make_event(const char *id)
{
	struct sessd_event_t event = { 0 };

	event.event_id = id;
	event.session_id = id;
	event.timestamp_us = 1000;
	event.type = SESSD_EVENT_LOGIN;
	event.status = SESSD_EVENT_CONFIRMED;
	event.user = "alice";
	event.tty = "pts/0";
	event.service = "sshd";
	return event;
}

/* Run one session write entry point. Every one of these reaches note_db_error()
 * when the underlying SQLite write fails. */
static int
ax_perform_write(enum ax_write_op op, struct sessd_session_manager *manager, const char *event_id)
{
	struct sessd_login_request  request;
	struct sessd_login_response response;

	switch (op) {
	case AX_OP_LOGIN:
		request = ax_make_request(event_id, "alice");
		return sessd_session_login(manager, &request, &response);
	case AX_OP_LOGIN_CONFIRMED:
		request = ax_make_request(event_id, "alice");
		return sessd_session_login_confirmed(manager, &request, &response);
	case AX_OP_LOGIN_FAILED:
		request = ax_make_request(event_id, "alice");
		return sessd_session_login_failed(manager, &request, 0, &response);
	case AX_OP_CONFIRM:
		return sessd_session_confirm(manager, "ax-confirm-target");
	case AX_OP_LOGOUT:
		return sessd_session_logout(manager, "ax-logout-target", 0);
	case AX_OP_ABORT_EXPIRED: {
		int64_t aborted = 0;

		return sessd_session_abort_expired(manager, 0, &aborted);
	}
	case AX_OP_COUNT:
		break;
	}
	return -EINVAL;
}

/* map_write_error()'s reason for a SQLite step failure. */
static enum sessd_db_degraded_reason
ax_expected_reason(int code)
{
	switch (code) {
	case SQLITE_CORRUPT:
		return SESSD_DB_DEGRADED_CORRUPTION;
	case SQLITE_FULL:
		return SESSD_DB_DEGRADED_DISK_FULL;
	case SQLITE_READONLY:
		return SESSD_DB_DEGRADED_READONLY;
	case SQLITE_BUSY:
	case SQLITE_LOCKED:
		return SESSD_DB_DEGRADED_BUSY;
	default:
		return SESSD_DB_DEGRADED_IO_ERROR; /* IOERR, NOMEM */
	}
}

static int
ax_open_manager(struct sessd_db **out_db, struct sessd_session_manager *manager)
{
	struct sessd_db *db = NULL;

	if (sessd_db_open(":memory:", &db) != 0) {
		return -1;
	}
	if (sessd_session_init(manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US) != 0) {
		(void)sessd_db_close(db);
		return -1;
	}
	*out_db = db;
	return 0;
}

static int
ax_fail(const char *what)
{
	harness_write_failure(__FILE__, __LINE__, what);
	return 1;
}

static int
ax_detail_fail(const char *context, const char *what)
{
	char detail[256];

	(void)snprintf(detail, sizeof(detail), "%s: %s", context, what);
	harness_write_failure(__FILE__, __LINE__, detail);
	return 1;
}

/* ---------------------------------------------------------------- T1 ------ */

static int
test_t1_write_error_matrix(void)
{
	char context[160];

	for (size_t op = 0U; op < SESSD_ARRAY_SIZE(ax_write_ops); ++op) {
		for (size_t code = 0U; code < SESSD_ARRAY_SIZE(ax_sqlite_codes); ++code) {
			struct sessd_db              *db = NULL;
			struct sessd_session_manager  manager;
			enum sessd_db_degraded_reason expected;
			int                           rc;

			(void)snprintf(context, sizeof(context), "T1 op=%s code=%s",
			               ax_write_ops[op].name, ax_sqlite_codes[code].name);
			if (ax_open_manager(&db, &manager) != 0) {
				return ax_fail(context);
			}

			ax_fault_arm(&ax_write_fault, ax_write_ops[op].sql,
			             ax_sqlite_codes[code].code);
			rc = ax_perform_write(ax_write_ops[op].op, &manager, "ax-matrix-event");
			ax_faults_clear_all();

			if (rc != -EIO) {
				(void)sessd_db_close(db);
				return ax_detail_fail(context, "write did not return -EIO");
			}
			if (!manager.db_degraded || manager.db_ok) {
				(void)sessd_db_close(db);
				return ax_detail_fail(context, "db_degraded/db_ok not set");
			}
			if (manager.db_degraded_reason == SESSD_DB_DEGRADED_NONE) {
				(void)sessd_db_close(db);
				return ax_detail_fail(context, "reason is NONE");
			}
			expected = ax_expected_reason(ax_sqlite_codes[code].code);
			if (manager.db_degraded_reason != expected) {
				(void)sessd_db_close(db);
				return ax_detail_fail(context,
				                      "reason != map_write_error() expectation");
			}
			if (sessd_db_close(db) != 0) {
				return ax_detail_fail(context, "close failed");
			}
			/* Every injected (op, code) pair must yield -EIO, the expected
			 * degraded reason, and a clean close. */
			ASSERT_EQ_INT(rc, -EIO);
			ASSERT_EQ_INT((int)manager.db_degraded, 1);
			ASSERT_EQ_INT((int)manager.db_ok, 0);
			ASSERT_EQ_INT((int)manager.db_degraded_reason, (int)expected);
		}
	}
	return 0;
}

/* CORRUPTION override: an operational write error (IO_ERROR) is upgraded to
 * CORRUPTION when the bounded quick_check that follows reports damage. Both
 * faults are delivered through real sqlite3_step() calls. */
static int
test_t1_corruption_override(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	struct sessd_login_request   request;
	struct sessd_login_response  response;
	int                          rc;

	if (ax_open_manager(&db, &manager) != 0) {
		return ax_fail("T1 corruption override");
	}
	ax_fault_arm(&ax_write_fault, AX_SQL_INSERT_EVENT, SQLITE_IOERR);
	ax_fault_arm(&ax_check_fault, AX_SQL_QUICK_CHECK, SQLITE_CORRUPT);
	request = ax_make_request("ax-override-event", "alice");
	rc = sessd_session_login_confirmed(&manager, &request, &response);
	ax_faults_clear_all();

	ASSERT_EQ_INT(rc, -EIO);
	ASSERT_TRUE(manager.db_degraded);
	ASSERT_EQ_INT(manager.db_degraded_reason, SESSD_DB_DEGRADED_CORRUPTION);
	ASSERT_TRUE(strcmp(sessd_db_degraded_reason_name(manager.db_degraded_reason),
	                   "corruption") == 0);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

/* ---------------------------------------------------------------- T2 ------ */

/**
 * test_t2_stickiness() - sticky-reason invariant.
 *
 * Target invariant: once degraded, db_degraded_reason never changes until the
 * daemon restarts. A repeat failure with a different code and a bare -EIO with
 * an empty last_error must leave the reason unchanged; flag stickiness and
 * read-path no-ops are asserted as well.
 */
static int
test_t2_stickiness(void)
{
	struct sessd_db              *db = NULL;
	struct sessd_session_manager  manager;
	struct sessd_login_request    request;
	struct sessd_login_response   response;
	struct sessd_event_t          event;
	enum sessd_db_degraded_reason base;
	enum sessd_db_degraded_reason after_repeat;
	enum sessd_db_degraded_reason after_empty_eio;
	int                           rc;

	if (ax_open_manager(&db, &manager) != 0) {
		return ax_fail("T2 stickiness");
	}

	/* Base degradation: CORRUPTION through a real write failure. */
	ax_fault_arm(&ax_write_fault, AX_SQL_INSERT_EVENT, SQLITE_CORRUPT);
	request = ax_make_request("ax-sticky-base", "alice");
	rc = sessd_session_login_confirmed(&manager, &request, &response);
	ax_faults_clear_all();
	ASSERT_EQ_INT(rc, -EIO);
	ASSERT_EQ_INT(manager.db_degraded_reason, SESSD_DB_DEGRADED_CORRUPTION);
	base = manager.db_degraded_reason;

	/* Repeat error with a different code: a DB-level fault fills last_error,
	 * then note_db_failure() feeds it back into the health decision. */
	event = ax_make_event("ax-sticky-repeat");
	ax_fault_arm(&ax_write_fault, AX_SQL_INSERT_EVENT, SQLITE_FULL);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EIO);
	ax_faults_clear_all();
	rc = sessd_session_note_db_failure(&manager, -EIO);
	ax_faults_clear_all();
	after_repeat = manager.db_degraded_reason;
	ASSERT_EQ_INT(rc, -EIO);

	/* Bare -EIO with an empty last_error falls back to IO_ERROR. */
	ASSERT_EQ_INT(sessd_db_take_last_error(db), SESSD_DB_DEGRADED_NONE);
	rc = sessd_session_note_db_failure(&manager, -EIO);
	after_empty_eio = manager.db_degraded_reason;
	ASSERT_EQ_INT(rc, -EIO);

	/* The reason moved even though the database was already degraded. Assert
	 * the target invariant (reason unchanged) after recording the chain. */
	printf("# T2: sticky reason violated: %s -> %s -> %s\n",
	       sessd_db_degraded_reason_name(base), sessd_db_degraded_reason_name(after_repeat),
	       sessd_db_degraded_reason_name(after_empty_eio));
	ASSERT_EQ_INT(after_repeat, base);
	ASSERT_EQ_INT(after_empty_eio, base);

	/* The flag itself and the read-path no-ops DO hold today. */
	{
		enum sessd_db_degraded_reason before;

		ASSERT_TRUE(manager.db_degraded);
		ASSERT_TRUE(!manager.db_ok);
		before = manager.db_degraded_reason;

		sessd_session_note_quick_check_result(&manager, 0, "T2");
		ASSERT_EQ_INT(manager.db_degraded_reason, (int)before);
		ASSERT_TRUE(manager.db_degraded);
		sessd_session_note_quick_check_result(&manager, -ETIMEDOUT, "T2");
		ASSERT_EQ_INT(manager.db_degraded_reason, (int)before);
		ASSERT_TRUE(manager.db_degraded);
		ASSERT_EQ_INT(sessd_db_take_last_error(db), SESSD_DB_DEGRADED_NONE);
		ASSERT_EQ_INT(manager.db_degraded_reason, (int)before);
	}

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

/* ---------------------------------------------------------------- T3 ------ */

static int
test_t3_etimedout_noop(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	struct sessd_login_request   request;
	struct sessd_login_response  response;

	if (ax_open_manager(&db, &manager) != 0) {
		return ax_fail("T3 ETIMEDOUT");
	}

	/* Clean manager: a timed-out check changes nothing. */
	sessd_session_note_quick_check_result(&manager, -ETIMEDOUT, "T3");
	ASSERT_TRUE(manager.db_ok);
	ASSERT_TRUE(!manager.db_degraded);
	ASSERT_EQ_INT(manager.db_degraded_reason, SESSD_DB_DEGRADED_NONE);

	/* Degraded manager: a timed-out check keeps the reason and the flags. */
	ax_fault_arm(&ax_write_fault, AX_SQL_INSERT_EVENT, SQLITE_IOERR);
	request = ax_make_request("ax-timedout-event", "alice");
	ASSERT_EQ_INT(sessd_session_login_confirmed(&manager, &request, &response), -EIO);
	ax_faults_clear_all();
	ASSERT_EQ_INT(manager.db_degraded_reason, SESSD_DB_DEGRADED_IO_ERROR);

	sessd_session_note_quick_check_result(&manager, -ETIMEDOUT, "T3");
	ASSERT_TRUE(manager.db_degraded);
	ASSERT_TRUE(!manager.db_ok);
	ASSERT_EQ_INT(manager.db_degraded_reason, SESSD_DB_DEGRADED_IO_ERROR);

	/* A clean result clears db_ok but must not clear a sticky reason. */
	sessd_session_note_quick_check_result(&manager, 0, "T3");
	ASSERT_TRUE(manager.db_degraded);
	ASSERT_EQ_INT(manager.db_degraded_reason, SESSD_DB_DEGRADED_IO_ERROR);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

/* ---------------------------------------------------------------- T4 ------ */

struct ax_fixture {
	struct sessd_db             *db;
	struct sessd_session_manager manager;
	struct sessd_live_state     *live;
};

static int
ax_fixture_init(struct ax_fixture *fixture)
{
	fixture->db = NULL;
	fixture->live = NULL;
	if (ax_open_manager(&fixture->db, &fixture->manager) != 0) {
		return -1;
	}
	if (sessd_live_state_init(SESSD_LIVE_STATE_STANDALONE, fixture->db, &fixture->manager, NULL,
	                          &fixture->live) != 0) {
		(void)sessd_db_close(fixture->db);
		fixture->db = NULL;
		return -1;
	}
	return 0;
}

static void
ax_fixture_destroy(struct ax_fixture *fixture)
{
	sessd_live_state_destroy(fixture->live);
	(void)sessd_db_close(fixture->db);
	fixture->live = NULL;
	fixture->db = NULL;
}

static json_t *
ax_call_status(struct ax_fixture *fixture)
{
	json_t *request = json_object();
	json_t *response;

	if (request == NULL) {
		return NULL;
	}
	if (json_object_set_new(request, "method", json_string("io.sessd.Status")) != 0 ||
	    json_object_set_new(request, "parameters", json_object()) != 0) {
		json_decref(request);
		return NULL;
	}
	response = sessd_varlink_dispatch(fixture->db, &fixture->manager, fixture->live, NULL, 0, 0,
	                                  -1, request);
	json_decref(request);
	return response;
}

static int
test_t4_status_reason_honesty(void)
{
	static const struct {
		int         code;
		const char *label;
	} cases[] = {
		{ SQLITE_BUSY, "busy" },
		{ SQLITE_IOERR, "io_error" },
		{ SQLITE_FULL, "disk_full" },
		{ SQLITE_READONLY, "readonly" },
	};

	for (size_t index = 0U; index < SESSD_ARRAY_SIZE(cases); ++index) {
		struct ax_fixture fixture;
		json_t           *response;
		const char       *reason;
		int64_t           now_ms = 0;
		int               rc;

		if (ax_fixture_init(&fixture) != 0) {
			return ax_fail("T4 fixture init");
		}

		/* Honest degradation: an injected real write failure, not a field poke. */
		ax_fault_arm(&ax_write_fault, AX_SQL_INSERT_EVENT, cases[index].code);
		rc = ax_perform_write(AX_OP_LOGIN_CONFIRMED, &fixture.manager, "ax-status-event");
		ax_faults_clear_all();
		if (rc != -EIO) {
			ax_fixture_destroy(&fixture);
			return ax_detail_fail(cases[index].label, "write did not degrade");
		}
		ASSERT_EQ_INT(fixture.manager.db_degraded_reason,
		              (int)ax_expected_reason(cases[index].code));

		/* Keep the health timestamp fresh so Status reports the cached reason
		 * instead of running its own quick_check. */
		ASSERT_EQ_INT(sessd_time_now_ms(&now_ms), 0);
		fixture.manager.db_health_checked_ms = now_ms;

		response = ax_call_status(&fixture);
		if (response == NULL) {
			ax_fixture_destroy(&fixture);
			return ax_detail_fail(cases[index].label, "Status returned NULL");
		}
		reason = json_string_value(json_object_get(response, "db_degraded_reason"));
		if (reason == NULL || strcmp(reason, cases[index].label) != 0) {
			json_decref(response);
			ax_fixture_destroy(&fixture);
			return ax_detail_fail(cases[index].label, "db_degraded_reason mismatch");
		}
		if (!json_is_true(json_object_get(response, "db_degraded")) ||
		    !json_is_false(json_object_get(response, "healthy"))) {
			json_decref(response);
			ax_fixture_destroy(&fixture);
			return ax_detail_fail(cases[index].label,
			                      "healthy/db_degraded flags mismatch");
		}
		json_decref(response);
		ax_fixture_destroy(&fixture);
	}
	return 0;
}

/* ---------------------------------------------------------------- T5 ------ */

static int
test_t5_reads_work_when_degraded(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	struct sessd_db_event_counts counts;
	struct sessd_session_t      *rows = NULL;
	struct sessd_lastlog_t       lastlog;
	size_t                       count = 0;

	if (ax_open_manager(&db, &manager) != 0) {
		return ax_fail("T5 reads while degraded");
	}

	/* Degrade through a real write failure. */
	ax_fault_arm(&ax_write_fault, AX_SQL_INSERT_EVENT, SQLITE_IOERR);
	ASSERT_EQ_INT(ax_perform_write(AX_OP_LOGIN_CONFIRMED, &manager, "ax-degraded-event"), -EIO);
	ax_faults_clear_all();
	ASSERT_TRUE(manager.db_degraded);

	/* Read models keep returning their honest empty answers, never -EIO. */
	ASSERT_EQ_INT(sessd_db_event_counts(db, &counts), 0);
	ASSERT_EQ_INT((int)counts.total, 0);
	ASSERT_EQ_INT(sessd_db_session_list(db, NULL, &rows, &count), 0);
	ASSERT_EQ_INT((int)count, 0);
	sessd_db_sessions_free(rows);
	ASSERT_EQ_INT(sessd_db_lastlog_get(db, "nobody", &lastlog), -ENOENT);

	/* Writes are rejected by db_write_guard. */
	ASSERT_EQ_INT(ax_perform_write(AX_OP_LOGIN_CONFIRMED, &manager, "ax-blocked-event"), -EIO);
	ASSERT_TRUE(manager.db_degraded);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

/* ---------------------------------------------------------------- T6 ------ */

static FILE *
ax_open_troubleshooting_doc(void)
{
	static const char *const candidates[] = {
		"docs/operations/troubleshooting.md",
		"../docs/operations/troubleshooting.md",
		"../../docs/operations/troubleshooting.md",
	};
	char  derived[512];
	FILE *stream;

	for (size_t index = 0U; index < SESSD_ARRAY_SIZE(candidates); ++index) {
		stream = fopen(candidates[index], "r");
		if (stream != NULL) {
			return stream;
		}
	}

	/* Derive from __FILE__ as a final fallback (e.g. an out-of-tree build). */
	(void)snprintf(derived, sizeof(derived), "%s/../../docs/operations/troubleshooting.md",
	               __FILE__);
	stream = fopen(derived, "r");
	return stream;
}

static int
test_t6_docs_name_consistency(void)
{
	FILE  *stream;
	char  *content;
	long   length;
	size_t used = 0;
	size_t doc_names = 0;

	stream = ax_open_troubleshooting_doc();
	if (stream == NULL) {
		return ax_fail("T6 cannot open docs/operations/troubleshooting.md");
	}
	if (fseek(stream, 0L, SEEK_END) != 0) {
		(void)fclose(stream);
		return ax_fail("T6 fseek end");
	}
	length = ftell(stream);
	if (length < 0 || (uintmax_t)length > (uintmax_t)SIZE_MAX - 1U ||
	    fseek(stream, 0L, SEEK_SET) != 0) {
		(void)fclose(stream);
		return ax_fail("T6 ftell/rewind");
	}
	content = malloc((size_t)length + 1U);
	if (content == NULL) {
		(void)fclose(stream);
		return ax_fail("T6 malloc");
	}
	used = fread(content, 1U, (size_t)length, stream);
	if (used == 0U || used > (size_t)length) {
		free(content);
		(void)fclose(stream);
		return ax_fail("T6 bad troubleshooting.md read");
	}
	content[used] = '\0';
	(void)fclose(stream);

	for (int reason = 0; reason < 6; ++reason) {
		const char *name =
			sessd_db_degraded_reason_name((enum sessd_db_degraded_reason)reason);
		char token[64];

		if (name == NULL || name[0] == '\0') {
			free(content);
			return ax_fail("T6 empty reason name");
		}
		/* The docs wrap every reason name in backticks; match that exact token
		 * so a bare substring (e.g. "none" inside another word) cannot pass. */
		(void)snprintf(token, sizeof(token), "`%s`", name);
		if (strstr(content, token) == NULL) {
			free(content);
			return ax_detail_fail(name,
			                      "T6 reason name absent from troubleshooting.md");
		}
		doc_names += 1U;
	}
	free(content);
	ASSERT_EQ_INT((int)doc_names, 6);
	return 0;
}

/* -------------------------------------------------------- controls -------- */

static int
test_controls(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	struct sessd_login_request   request;
	struct sessd_login_response  response;

	/* Positive control: with no fault armed, a real write succeeds and the
	 * manager stays healthy. Proves the wrapper is not spuriously firing. */
	if (ax_open_manager(&db, &manager) != 0) {
		return ax_fail("controls");
	}
	request = ax_make_request("ax-control-clean", "alice");
	ASSERT_EQ_INT(sessd_session_login_confirmed(&manager, &request, &response), 0);
	ASSERT_TRUE(manager.db_ok);
	ASSERT_TRUE(!manager.db_degraded);
	ASSERT_EQ_INT(manager.db_degraded_reason, SESSD_DB_DEGRADED_NONE);
	ASSERT_EQ_INT(sessd_db_close(db), 0);

	/* Targeting control: a fault whose fragment matches no statement leaves
	 * the write path untouched. Proves fault matching is precise. */
	if (ax_open_manager(&db, &manager) != 0) {
		return ax_fail("controls");
	}
	ax_fault_arm(&ax_write_fault, "NO_SUCH_SQL_FRAGMENT", SQLITE_IOERR);
	request = ax_make_request("ax-control-targeting", "alice");
	ASSERT_EQ_INT(sessd_session_login_confirmed(&manager, &request, &response), 0);
	ax_faults_clear_all();
	ASSERT_TRUE(!manager.db_degraded);
	ASSERT_EQ_INT(manager.db_degraded_reason, SESSD_DB_DEGRADED_NONE);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_controls),
	RUN_TEST(test_t1_write_error_matrix),
	RUN_TEST(test_t1_corruption_override),
	RUN_TEST(test_t2_stickiness),
	RUN_TEST(test_t3_etimedout_noop),
	RUN_TEST(test_t4_status_reason_honesty),
	RUN_TEST(test_t5_reads_work_when_degraded),
	RUN_TEST(test_t6_docs_name_consistency),
};

TEST_MAIN(cases)
