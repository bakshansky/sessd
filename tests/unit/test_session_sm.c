/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <sqlite3.h>

#include "db_internal.h"
#include "sessd/common.h"
#include "sessd/db.h"
#include "sessd/session.h"
#include "sessd/util_string.h"

#define SESSD_SM_SEED UINT32_C(0x5E55D)
#define SESSD_SM_TRACES 512
#define SESSD_SM_OPS_PER_TRACE 8
#define SESSD_SM_EVENTS 8
/* Far enough below INT64_MAX/2 to be a valid confirmed timestamp, yet far
 * above any wall-clock microsecond value: a cutoff of this size aborts/prunes
 * every eligible row. A cutoff of 0 (or 1) selects none. */
#define SESSD_SM_CUTOFF_ALL (INT64_MAX / 8)

enum ref_state {
	RS_ABSENT = 0,
	RS_PENDING,
	RS_CONFIRMED,
	RS_CLOSED,
	RS_ABORTED,
	RS_COUNT,
};

#define EDGE_ILLEGAL (-2)
#define EDGE_SAME (-1)

enum per_event_col {
	COL_LOGIN = 0,
	COL_LOGIN_CONFIRMED,
	COL_LOGIN_FAILED,
	COL_CONFIRM,
	COL_LOGOUT,
	COL_COUNT,
};

enum op_kind {
	OP_LOGIN = 0,
	OP_LOGIN_CONFIRMED,
	OP_LOGIN_FAILED,
	OP_CONFIRM,
	OP_LOGOUT,
	OP_ABORT,
	OP_PRUNE,
	OP_COUNT,
};

struct ref_row {
	bool    present;
	int     state; /* one of enum ref_state; RS_ABSENT when !present */
	char    event_id[32];
	char    session_id[SESSD_UUID_STR_LEN];
	int64_t login_us;
	int64_t logout_us;
};

struct ref_model {
	struct ref_row rows[SESSD_SM_EVENTS];
};

/* Explicit adjacency list. There is deliberately NO numeric ordering here:
 * ABORTED (sessd status 3) > CLOSED (sessd status 2), so a rank comparison such
 * as "from <= to" would wrongly admit CLOSED -> ABORTED. Every cell is written
 * out by hand. EDGE_SAME is an idempotent retry; EDGE_ILLEGAL must surface as
 * -ENOENT from the public session API. */
static const int allowed_edge[RS_COUNT][COL_COUNT] = {
	/* from \ op        LOGIN  LOGIN_CONFIRMED  LOGIN_FAILED  CONFIRM     LOGOUT */
	/* ABSENT */ { RS_PENDING, RS_CONFIRMED, RS_CLOSED, EDGE_ILLEGAL, EDGE_ILLEGAL },
	/* PENDING */ { EDGE_SAME, EDGE_SAME, EDGE_SAME, RS_CONFIRMED, EDGE_ILLEGAL },
	/* CONFIRMED */ { EDGE_SAME, EDGE_SAME, EDGE_SAME, EDGE_SAME, RS_CLOSED },
	/* CLOSED */ { EDGE_SAME, EDGE_SAME, EDGE_SAME, EDGE_ILLEGAL, EDGE_SAME },
	/* ABORTED */ { EDGE_SAME, EDGE_SAME, EDGE_SAME, EDGE_ILLEGAL, EDGE_ILLEGAL },
};

/* Bulk operations. ABORT only has an edge out of PENDING; PRUNE only has an
 * edge out of the two terminal states. CLOSED -> ABORTED stays illegal. */
static const int abort_edge[RS_COUNT] = {
	/* ABSENT */ EDGE_SAME,
	/* PENDING */ RS_ABORTED,
	/* CONFIRMED */ EDGE_SAME,
	/* CLOSED */ EDGE_SAME,
	/* ABORTED */ EDGE_SAME,
};

static const int prune_edge[RS_COUNT] = {
	/* ABSENT */ EDGE_SAME,
	/* PENDING */ EDGE_SAME,
	/* CONFIRMED */ EDGE_SAME,
	/* CLOSED */ RS_ABSENT,
	/* ABORTED */ RS_ABSENT,
};

static uint32_t
prng_next(uint32_t *state)
{
	uint32_t x = *state;

	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	*state = x;
	return x;
}

static enum sessd_event_status
state_to_status(int state)
{
	return (enum sessd_event_status)(state - RS_PENDING + (int)SESSD_EVENT_PENDING);
}

static struct sessd_login_request
make_request(const char *event_id, const char *user)
{
	struct sessd_login_request request = { 0 };

	request.event_id = event_id;
	request.user = user;
	request.tty = "pts/2";
	request.host = "host.example";
	request.service = "sshd";
	request.source_ip = "192.0.2.20";
	request.container = NULL;
	request.pid = 4321;
	request.pid_start_ticks = 8765;
	request.boot_id = "boot-1";
	return request;
}

static int
raw_count(struct sessd_db *db, const char *sql, int64_t *out)
{
	sqlite3      *handle = sessd_db_raw_handle(db);
	sqlite3_stmt *statement = NULL;
	int           rc;

	*out = 0;
	if (handle == NULL) {
		return -1;
	}
	if (sqlite3_prepare_v2(handle, sql, -1, &statement, NULL) != SQLITE_OK) {
		return -1;
	}
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW) {
		*out = sqlite3_column_int64(statement, 0);
	}
	sqlite3_finalize(statement);
	return rc == SQLITE_ROW ? 0 : -1;
}

static int
raw_exec(struct sessd_db *db, const char *sql)
{
	sqlite3 *handle = sessd_db_raw_handle(db);
	char    *error_message = NULL;
	int      rc;

	if (handle == NULL) {
		return -1;
	}
	rc = sqlite3_exec(handle, sql, NULL, NULL, &error_message);
	sqlite3_free(error_message);
	return rc == SQLITE_OK ? 0 : -1;
}

/* Refresh only the timestamp fields from the DB. Status and session_id are
 * deliberately NOT read here: check_state() must observe them through the
 * public API so the check cannot become self-fulfilling. */
static void
refresh_timestamps(struct sessd_db *db, struct ref_model *model)
{
	sqlite3      *handle = sessd_db_raw_handle(db);
	sqlite3_stmt *statement = NULL;

	if (handle == NULL) {
		return;
	}
	if (sqlite3_prepare_v2(handle, "SELECT event_id, timestamp_us, logout_us FROM events", -1,
	                       &statement, NULL) != SQLITE_OK) {
		return;
	}
	while (sqlite3_step(statement) == SQLITE_ROW) {
		const unsigned char *text = sqlite3_column_text(statement, 0);
		const char          *event_id = text == NULL ? "" : (const char *)text;

		for (int index = 0; index < SESSD_SM_EVENTS; ++index) {
			struct ref_row *row = &model->rows[index];

			if (!row->present || strcmp(row->event_id, event_id) != 0) {
				continue;
			}
			row->login_us = sqlite3_column_int64(statement, 1);
			row->logout_us = sqlite3_column_type(statement, 2) == SQLITE_NULL
			                         ? 0
			                         : sqlite3_column_int64(statement, 2);
			break;
		}
	}
	sqlite3_finalize(statement);
}

/* Glow after every operation: compare the public observation with the reference
 * model, reconcile all five count buckets, and prove session ids are stable and
 * unique. Returns 0 on agreement, 1 on the first divergence. */
static int
check_state(struct sessd_db *db, const struct ref_model *model)
{
	struct sessd_db_event_counts counts;
	int64_t                      expected[4] = { 0, 0, 0, 0 };
	int64_t                      raw_total = 0;
	int64_t                      raw_distinct = 0;
	int                          present = 0;

	ASSERT_EQ_INT(sessd_db_event_counts(db, &counts), 0);

	for (int index = 0; index < SESSD_SM_EVENTS; ++index) {
		const struct ref_row       *row = &model->rows[index];
		struct sessd_event_lookup_t lookup;
		char                        event_id[32];
		int                         rc;

		(void)snprintf(event_id, sizeof(event_id), "evt-%d", index);
		rc = sessd_db_event_find_by_event_id(db, event_id, &lookup);
		if (!row->present) {
			ASSERT_EQ_INT(rc, -ENOENT);
			continue;
		}
		ASSERT_EQ_INT(rc, 0);
		ASSERT_EQ_INT(lookup.status, (int)state_to_status(row->state));
		ASSERT_TRUE(strcmp(lookup.session_id, row->session_id) == 0);
		expected[(int)state_to_status(row->state)] += 1;
		present += 1;

		/* Invariants carried by the reference model. */
		if (row->state == RS_CLOSED) {
			ASSERT_TRUE(row->logout_us > 0);
		}
		if (row->state == RS_PENDING) {
			ASSERT_EQ_INT(row->logout_us, 0);
		}
		if (row->state == RS_CONFIRMED) {
			ASSERT_EQ_INT(row->logout_us, 0);
		}
	}

	ASSERT_EQ_INT(counts.pending, expected[SESSD_EVENT_PENDING]);
	ASSERT_EQ_INT(counts.confirmed, expected[SESSD_EVENT_CONFIRMED]);
	ASSERT_EQ_INT(counts.closed, expected[SESSD_EVENT_CLOSED]);
	ASSERT_EQ_INT(counts.aborted, expected[SESSD_EVENT_ABORTED]);
	ASSERT_EQ_INT(counts.total, present);
	ASSERT_EQ_INT(counts.total,
	              counts.pending + counts.confirmed + counts.closed + counts.aborted);

	/* A duplicate or an unmodelled extra row breaks either the total or the
	 * distinct-session-id count. */
	ASSERT_EQ_INT(raw_count(db, "SELECT COUNT(*) FROM events", &raw_total), 0);
	ASSERT_EQ_INT(raw_total, present);
	ASSERT_EQ_INT(raw_count(db, "SELECT COUNT(DISTINCT session_id) FROM events", &raw_distinct),
	              0);
	ASSERT_EQ_INT(raw_distinct, present);
	return 0;
}

static int
apply_op(struct sessd_db *db, struct sessd_session_manager *mgr, struct ref_model *model,
         enum op_kind op, int index, uint32_t *rng, int64_t *timestamp_counter)
{
	struct ref_row *row = &model->rows[index];
	char            event_id[32];
	int             from = row->present ? row->state : RS_ABSENT;
	int             target;

	(void)snprintf(event_id, sizeof(event_id), "evt-%d", index);

	switch (op) {
	case OP_LOGIN:
	case OP_LOGIN_CONFIRMED:
	case OP_LOGIN_FAILED: {
		struct sessd_login_request  request = make_request(event_id, "alice");
		struct sessd_login_response response = { 0 };
		int                         created;
		int                         rc = 0;

		if (op == OP_LOGIN) {
			created = allowed_edge[from][COL_LOGIN];
			rc = sessd_session_login(mgr, &request, &response);
		} else if (op == OP_LOGIN_CONFIRMED) {
			int64_t timestamp_us = INT64_C(1000000) + *timestamp_counter;

			*timestamp_counter += 1;
			created = allowed_edge[from][COL_LOGIN_CONFIRMED];
			rc = sessd_session_login_confirmed_at(mgr, &request, timestamp_us,
			                                      &response);
		} else {
			int64_t timestamp_us = INT64_C(2000000) + *timestamp_counter;

			*timestamp_counter += 1;
			created = allowed_edge[from][COL_LOGIN_FAILED];
			rc = sessd_session_login_failed(mgr, &request, timestamp_us, &response);
		}
		ASSERT_EQ_INT(rc, 0);
		ASSERT_TRUE(created == RS_PENDING || created == RS_CONFIRMED ||
		            created == RS_CLOSED || created == EDGE_SAME);
		if (from != RS_ABSENT) {
			/* First-write-wins (session.c:236-245): a retried event_id
			 * returns the original row, whatever its current state. */
			ASSERT_TRUE(response.existing);
			ASSERT_EQ_INT(response.status, (int)state_to_status(row->state));
			ASSERT_TRUE(strcmp(response.session_id, row->session_id) == 0);
		} else {
			ASSERT_TRUE(!response.existing);
			ASSERT_EQ_INT(response.status, (int)state_to_status(created));
			row->present = true;
			row->state = created;
			ASSERT_EQ_INT(sessd_strlcpy(row->session_id, sizeof(row->session_id),
			                            response.session_id),
			              0);
			ASSERT_EQ_INT(sessd_strlcpy(row->event_id, sizeof(row->event_id), event_id),
			              0);
		}
		break;
	}
	case OP_CONFIRM:
	case OP_LOGOUT: {
		const char *session_id = row->present ? row->session_id : "absent-session";
		int         rc;

		target = allowed_edge[from][op == OP_CONFIRM ? COL_CONFIRM : COL_LOGOUT];
		if (op == OP_CONFIRM) {
			rc = sessd_session_confirm(mgr, session_id);
		} else {
			rc = sessd_session_logout(mgr, session_id, 0);
		}
		if (target == EDGE_ILLEGAL) {
			ASSERT_EQ_INT(rc, -ENOENT);
		} else {
			ASSERT_EQ_INT(rc, 0);
			if (target != EDGE_SAME) {
				row->state = target;
			}
		}
		break;
	}
	case OP_ABORT: {
		bool    abort_all = (prng_next(rng) & 1U) != 0;
		int64_t now_us = abort_all ? SESSD_SM_CUTOFF_ALL : 1;
		int64_t cutoff = now_us - mgr->pending_timeout_us;
		int64_t aborted = -1;
		int     expected = 0;

		ASSERT_EQ_INT(sessd_session_abort_expired(mgr, now_us, &aborted), 0);
		if (cutoff < 0) {
			cutoff = 0;
		}
		for (int other = 0; other < SESSD_SM_EVENTS; ++other) {
			struct ref_row *candidate = &model->rows[other];

			if (!candidate->present || candidate->state != RS_PENDING ||
			    candidate->login_us >= cutoff) {
				continue;
			}
			ASSERT_EQ_INT(abort_edge[candidate->state], RS_ABORTED);
			candidate->state = RS_ABORTED;
			expected += 1;
		}
		ASSERT_EQ_INT(aborted, expected);
		break;
	}
	case OP_PRUNE: {
		bool    prune_all = (prng_next(rng) & 1U) != 0;
		int64_t before_us = prune_all ? SESSD_SM_CUTOFF_ALL : 0;
		int64_t deleted = -1;
		int     expected = 0;

		ASSERT_EQ_INT(sessd_db_prune_before(db, before_us, &deleted), 0);
		for (int other = 0; other < SESSD_SM_EVENTS; ++other) {
			struct ref_row *candidate = &model->rows[other];

			if (!candidate->present || candidate->login_us >= before_us ||
			    prune_edge[candidate->state] != RS_ABSENT) {
				continue;
			}
			candidate->present = false;
			candidate->state = RS_ABSENT;
			expected += 1;
		}
		ASSERT_EQ_INT(deleted, expected);
		break;
	}
	default:
		ASSERT_TRUE(false);
	}

	refresh_timestamps(db, model);
	return 0;
}

static int
test_property_traces(void)
{
	uint32_t rng = SESSD_SM_SEED;

	for (int trace = 0; trace < SESSD_SM_TRACES; ++trace) {
		struct sessd_db             *db = NULL;
		struct sessd_session_manager manager;
		struct ref_model             model = { 0 };
		int64_t                      timestamp_counter = 0;

		ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
		ASSERT_EQ_INT(sessd_session_init(&manager, db, INT64_C(1000000)), 0);

		for (int step = 0; step < SESSD_SM_OPS_PER_TRACE; ++step) {
			enum op_kind op = (enum op_kind)(prng_next(&rng) % (uint32_t)OP_COUNT);
			int          index = (int)(prng_next(&rng) % (uint32_t)SESSD_SM_EVENTS);

			ASSERT_EQ_INT(
				apply_op(db, &manager, &model, op, index, &rng, &timestamp_counter),
				0);
			ASSERT_EQ_INT(check_state(db, &model), 0);
		}
		ASSERT_EQ_INT(sessd_db_close(db), 0);
	}
	return 0;
}

static int
test_invariants(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	struct ref_model             model = { 0 };
	struct sessd_login_request   request;
	struct sessd_login_response  response;
	uint32_t                     rng = SESSD_SM_SEED;
	int64_t                      timestamp_counter = 0;
	int64_t                      aborted = -1;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, INT64_C(1000000)), 0);

	/* LOGIN_CONFIRMED over PENDING must not promote: first write wins. */
	ASSERT_EQ_INT(apply_op(db, &manager, &model, OP_LOGIN, 0, &rng, &timestamp_counter), 0);
	request = make_request("evt-0", "alice");
	ASSERT_EQ_INT(sessd_session_login_confirmed(&manager, &request, &response), 0);
	ASSERT_TRUE(response.existing);
	ASSERT_EQ_INT(response.status, SESSD_EVENT_PENDING);
	ASSERT_TRUE(strcmp(response.session_id, model.rows[0].session_id) == 0);
	ASSERT_EQ_INT(model.rows[0].logout_us, 0);
	ASSERT_EQ_INT(check_state(db, &model), 0);

	/* CONFIRM is idempotent. */
	ASSERT_EQ_INT(apply_op(db, &manager, &model, OP_CONFIRM, 0, &rng, &timestamp_counter), 0);
	ASSERT_EQ_INT(sessd_session_confirm(&manager, model.rows[0].session_id), 0);
	ASSERT_EQ_INT(check_state(db, &model), 0);

	/* LOGOUT is idempotent and CLOSED carries a real terminal timestamp. */
	ASSERT_EQ_INT(apply_op(db, &manager, &model, OP_LOGOUT, 0, &rng, &timestamp_counter), 0);
	ASSERT_EQ_INT(sessd_session_logout(&manager, model.rows[0].session_id, 0), 0);
	ASSERT_TRUE(model.rows[0].logout_us > 0);
	ASSERT_EQ_INT(check_state(db, &model), 0);

	/* A second PENDING session: logout is still NULL. */
	ASSERT_EQ_INT(apply_op(db, &manager, &model, OP_LOGIN, 1, &rng, &timestamp_counter), 0);
	ASSERT_EQ_INT(model.rows[1].logout_us, 0);

	/* Rank trap: ABORTED (sessd status 3) > CLOSED (status 2), but the bulk
	 * abort must leave the CLOSED row alone and only abort the PENDING one. */
	ASSERT_EQ_INT(sessd_session_abort_expired(&manager, SESSD_SM_CUTOFF_ALL, &aborted), 0);
	ASSERT_EQ_INT(aborted, 1);
	ASSERT_EQ_INT(model.rows[0].state, RS_CLOSED);
	model.rows[1].state = RS_ABORTED;
	refresh_timestamps(db, &model);
	ASSERT_EQ_INT(check_state(db, &model), 0);

	/* ABORTED is terminal: every other edge out of it is -ENOENT, and a
	 * retried event_id returns the ABORTED row unchanged. */
	ASSERT_EQ_INT(sessd_session_confirm(&manager, model.rows[1].session_id), -ENOENT);
	ASSERT_EQ_INT(sessd_session_logout(&manager, model.rows[1].session_id, 0), -ENOENT);
	request = make_request("evt-1", "alice");
	ASSERT_EQ_INT(sessd_session_login_confirmed(&manager, &request, &response), 0);
	ASSERT_TRUE(response.existing);
	ASSERT_EQ_INT(response.status, SESSD_EVENT_ABORTED);
	ASSERT_EQ_INT(check_state(db, &model), 0);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
run_valid_trace(struct ref_model *model)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	uint32_t                     rng = SESSD_SM_SEED;
	int64_t                      timestamp_counter = 0;
	int                          rc;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, INT64_C(1000000)), 0);
	ASSERT_EQ_INT(apply_op(db, &manager, model, OP_LOGIN, 0, &rng, &timestamp_counter), 0);
	ASSERT_EQ_INT(apply_op(db, &manager, model, OP_CONFIRM, 0, &rng, &timestamp_counter), 0);
	ASSERT_EQ_INT(apply_op(db, &manager, model, OP_LOGOUT, 0, &rng, &timestamp_counter), 0);
	rc = check_state(db, model);
	ASSERT_EQ_INT(rc, 0);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_negative_control(void)
{
	struct ref_model model = { 0 };

	/* Positive control: an honest trace satisfies the checker. */
	ASSERT_EQ_INT(run_valid_trace(&model), 0);

	/* CONFIRMED -> PENDING via the raw SQL seam. A poisoned row after Confirm
	 * must make the checker diverge from its model. */
	{
		struct sessd_db             *db = NULL;
		struct sessd_session_manager manager;
		uint32_t                     rng = SESSD_SM_SEED;
		int64_t                      timestamp_counter = 0;

		model = (struct ref_model){ 0 };
		ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
		ASSERT_EQ_INT(sessd_session_init(&manager, db, INT64_C(1000000)), 0);
		ASSERT_EQ_INT(apply_op(db, &manager, &model, OP_LOGIN, 0, &rng, &timestamp_counter),
		              0);
		ASSERT_EQ_INT(
			apply_op(db, &manager, &model, OP_CONFIRM, 0, &rng, &timestamp_counter), 0);
		ASSERT_EQ_INT(raw_exec(db, "UPDATE events SET status = 0 WHERE event_id = 'evt-0'"),
		              0);
		ASSERT_EQ_INT(check_state(db, &model), 1);
		ASSERT_EQ_INT(sessd_db_close(db), 0);
	}

	/* Duplicate / unmodelled extra row: totals no longer reconcile. */
	{
		struct sessd_db             *db = NULL;
		struct sessd_session_manager manager;
		uint32_t                     rng = SESSD_SM_SEED;
		int64_t                      timestamp_counter = 0;

		model = (struct ref_model){ 0 };
		ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
		ASSERT_EQ_INT(sessd_session_init(&manager, db, INT64_C(1000000)), 0);
		ASSERT_EQ_INT(apply_op(db, &manager, &model, OP_LOGIN, 0, &rng, &timestamp_counter),
		              0);
		ASSERT_EQ_INT(
			raw_exec(db, "INSERT INTO events (session_id, timestamp_us, type, status, "
			             "user, created_us, event_id) VALUES "
			             "('extra-session', 100, 1, 1, 'alice', 100, 'evt-extra')"),
			0);
		ASSERT_EQ_INT(check_state(db, &model), 1);
		ASSERT_EQ_INT(sessd_db_close(db), 0);
	}

	/* Desynchronised model: the DB is honest, the reference is not. */
	{
		struct sessd_db             *db = NULL;
		struct sessd_session_manager manager;
		uint32_t                     rng = SESSD_SM_SEED;
		int64_t                      timestamp_counter = 0;

		model = (struct ref_model){ 0 };
		ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
		ASSERT_EQ_INT(sessd_session_init(&manager, db, INT64_C(1000000)), 0);
		ASSERT_EQ_INT(apply_op(db, &manager, &model, OP_LOGIN, 0, &rng, &timestamp_counter),
		              0);
		ASSERT_EQ_INT(
			apply_op(db, &manager, &model, OP_CONFIRM, 0, &rng, &timestamp_counter), 0);
		model.rows[0].state = RS_PENDING;
		ASSERT_EQ_INT(check_state(db, &model), 1);
		ASSERT_EQ_INT(sessd_db_close(db), 0);
	}
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_property_traces),
	RUN_TEST(test_invariants),
	RUN_TEST(test_negative_control),
};

TEST_MAIN(cases)
