/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "sessd/db.h"
#include "sessd/maintenance.h"
#include "sessd/session.h"

struct fixture {
	struct sessd_db             *db;
	struct sessd_session_manager session;
};

static int
fixture_init(struct fixture *fixture)
{
	fixture->db = NULL;
	ASSERT_EQ_INT(sessd_db_open(":memory:", &fixture->db), 0);
	ASSERT_EQ_INT(sessd_session_init(&fixture->session, fixture->db,
	                                 SESSD_SESSION_DEFAULT_TIMEOUT_US),
	              0);
	return 0;
}

static void
fixture_destroy(struct fixture *fixture)
{
	(void)sessd_db_close(fixture->db);
}

static int
insert_event(struct fixture *fixture, const char *session_id, const char *user,
             int64_t timestamp_us, enum sessd_event_status status, const char *boot_id)
{
	struct sessd_event_t event = {
		.event_id = session_id,
		.session_id = session_id,
		.timestamp_us = timestamp_us,
		.type = SESSD_EVENT_LOGIN,
		.status = status,
		.user = user,
		.tty = "pts/0",
		.host = "host-a",
		.service = "sshd",
		.source_ip = "10.0.0.1",
		.container = NULL,
		.pid = 0,
		.pid_start_ticks = 0,
		.boot_id = boot_id,
		.logout_us = 0,
	};

	return sessd_db_event_insert(fixture->db, &event, NULL);
}

static int
test_abort_expired(void)
{
	struct fixture                  fixture;
	struct sessd_maintenance_result result = { 0 };
	struct sessd_event_lookup_t     lookup;
	int64_t                         now_us = INT64_C(1000000000);

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	ASSERT_EQ_INT(insert_event(&fixture, "pending-1", "alice", now_us - INT64_C(120000000),
	                           SESSD_EVENT_PENDING, "boot-a"),
	              0);
	ASSERT_EQ_INT(insert_event(&fixture, "confirmed-1", "bob", now_us - INT64_C(120000000),
	                           SESSD_EVENT_CONFIRMED, "boot-a"),
	              0);

	ASSERT_EQ_INT(
		sessd_maintenance_run(fixture.db, &fixture.session, "boot-a", now_us, &result), 0);
	ASSERT_TRUE(result.aborted == 1);
	ASSERT_TRUE(result.recovered == 0);
	ASSERT_TRUE(result.pruned == 0);
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(fixture.db, "pending-1", &lookup), 0);
	ASSERT_EQ_INT(lookup.status, SESSD_EVENT_ABORTED);
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(fixture.db, "confirmed-1", &lookup), 0);
	ASSERT_EQ_INT(lookup.status, SESSD_EVENT_CONFIRMED);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_boot_recovery(void)
{
	struct fixture                  fixture;
	struct sessd_maintenance_result result = { 0 };
	struct sessd_open_session_t    *sessions = NULL;
	size_t                          count = 0;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	ASSERT_EQ_INT(
		insert_event(&fixture, "old-boot", "alice", 100, SESSD_EVENT_CONFIRMED, "old"), 0);
	ASSERT_EQ_INT(
		insert_event(&fixture, "new-boot", "bob", 200, SESSD_EVENT_CONFIRMED, "current"),
		0);
	ASSERT_EQ_INT(insert_event(&fixture, "no-boot", "carol", 300, SESSD_EVENT_CONFIRMED, NULL),
	              0);

	ASSERT_EQ_INT(sessd_maintenance_run(fixture.db, &fixture.session, "current", 1000, &result),
	              0);
	ASSERT_TRUE(result.recovered == 1);
	ASSERT_TRUE(result.aborted == 0);
	ASSERT_EQ_INT(sessd_db_session_list_open(fixture.db, &sessions, &count), 0);
	ASSERT_EQ_INT((int)count, 2);
	sessd_db_open_sessions_free(sessions);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_prune(void)
{
	struct fixture                  fixture;
	struct sessd_maintenance_result result = { 0 };
	struct sessd_event_lookup_t     lookup;
	int64_t                         now_us = INT64_C(1000000000000);
	int64_t old_us = now_us - INT64_C(366) * INT64_C(86400) * INT64_C(1000000);

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	ASSERT_EQ_INT(
		insert_event(&fixture, "old-row", "alice", old_us, SESSD_EVENT_ABORTED, "boot-a"),
		0);
	ASSERT_EQ_INT(insert_event(&fixture, "new-row", "bob", now_us - INT64_C(1000000),
	                           SESSD_EVENT_ABORTED, "boot-a"),
	              0);

	ASSERT_EQ_INT(
		sessd_maintenance_run(fixture.db, &fixture.session, "boot-a", now_us, &result), 0);
	ASSERT_TRUE(result.pruned == 1);
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(fixture.db, "old-row", &lookup), -ENOENT);
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(fixture.db, "new-row", &lookup), 0);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_empty_boot_id(void)
{
	struct fixture                  fixture;
	struct sessd_maintenance_result result = { 0 };

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	ASSERT_EQ_INT(insert_event(&fixture, "keep", "alice", 100, SESSD_EVENT_CONFIRMED, "old"),
	              0);
	ASSERT_EQ_INT(sessd_maintenance_run(fixture.db, &fixture.session, "", 1000, &result), 0);
	ASSERT_TRUE(result.recovered == 0);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_guards(void)
{
	struct sessd_maintenance_result result;
	struct sessd_db                *db = NULL;
	struct sessd_session_manager    session;

	ASSERT_EQ_INT(sessd_maintenance_run(NULL, NULL, NULL, 0, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&session, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	ASSERT_EQ_INT(sessd_maintenance_run(db, &session, "boot", 0, NULL), -EINVAL);
	result = (struct sessd_maintenance_result){ 0 };
	ASSERT_EQ_INT(sessd_maintenance_run(db, &session, "boot", 0, &result), 0);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
corrupt_page(const char *path)
{
	unsigned char junk[4096];
	int           fd;

	for (size_t index = 0; index < sizeof(junk); ++index) {
		junk[index] = 0xffU;
	}
	fd = open(path, O_RDWR);
	ASSERT_TRUE(fd >= 0);
	ASSERT_TRUE(lseek(fd, 4096, SEEK_SET) == 4096);
	ASSERT_TRUE(write(fd, junk, sizeof(junk)) == (ssize_t)sizeof(junk));
	ASSERT_EQ_INT(close(fd), 0);
	return 0;
}

static int
test_quick_check_healthy(void)
{
	char                            path[] = "/tmp/sessd-maint-healthy-XXXXXX";
	struct sessd_db                *db = NULL;
	struct sessd_session_manager    session;
	struct sessd_maintenance_result result = { 0 };
	int                             fd;

	fd = mkstemp(path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(close(fd), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	ASSERT_EQ_INT(sessd_db_open(path, &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&session, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	ASSERT_EQ_INT(sessd_maintenance_run(db, &session, "", 1000, &result), 0);
	ASSERT_TRUE(session.db_ok);
	ASSERT_TRUE(!session.db_degraded);
	ASSERT_EQ_INT(session.db_degraded_reason, SESSD_DB_DEGRADED_NONE);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	(void)unlink(path);
	return 0;
}

static int
test_quick_check_corruption(void)
{
	char                            path[] = "/tmp/sessd-maint-corrupt-XXXXXX";
	struct sessd_db                *db = NULL;
	struct sessd_session_manager    session;
	struct sessd_maintenance_result result = { 0 };
	int                             fd;

	fd = mkstemp(path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(close(fd), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	ASSERT_EQ_INT(sessd_db_open(path, &db), 0);
	for (int index = 0; index < 50; ++index) {
		char id[32];

		(void)snprintf(id, sizeof(id), "corrupt-%d", index);
		ASSERT_EQ_INT(sessd_db_event_insert(db,
		                                    &(struct sessd_event_t){
							    .event_id = id,
							    .session_id = id,
							    .timestamp_us = 1000 + index,
							    .type = SESSD_EVENT_LOGIN,
							    .status = SESSD_EVENT_CONFIRMED,
							    .user = "alice",
							    .tty = "pts/0",
							    .service = "sshd",
						    },
		                                    NULL),
		              0);
	}
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	ASSERT_EQ_INT(corrupt_page(path), 0);

	ASSERT_EQ_INT(sessd_db_open(path, &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&session, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	ASSERT_EQ_INT(sessd_maintenance_run(db, &session, "", 1000, &result), 0);
	ASSERT_TRUE(!session.db_ok);
	ASSERT_TRUE(session.db_degraded);
	ASSERT_EQ_INT(session.db_degraded_reason, SESSD_DB_DEGRADED_CORRUPTION);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	(void)unlink(path);
	return 0;
}

/**
 * test_abort_expired_when_degraded() - PENDING rows expire even when the
 * daily maintenance pass (prune/recovery) is skipped for a degraded DB.
 */
static int
test_abort_expired_when_degraded(void)
{
	struct fixture                  fixture;
	struct sessd_maintenance_result result = { 0 };
	struct sessd_event_lookup_t     lookup;
	int64_t                         now_us = INT64_C(1000000000);

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	ASSERT_EQ_INT(insert_event(&fixture, "degraded-pending", "alice",
	                           now_us - INT64_C(120000000), SESSD_EVENT_PENDING, "boot-a"),
	              0);
	fixture.session.db_degraded = true;
	fixture.session.db_ok = false;
	fixture.session.db_degraded_reason = SESSD_DB_DEGRADED_CORRUPTION;

	ASSERT_EQ_INT(
		sessd_maintenance_run(fixture.db, &fixture.session, "boot-a", now_us, &result), 0);
	ASSERT_TRUE(result.aborted == 0);
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(fixture.db, "degraded-pending", &lookup),
	              0);
	ASSERT_EQ_INT(lookup.status, SESSD_EVENT_PENDING);

	/* The dedicated short-timer entry point still expires the row, because it
	 * must run even when the daily pass is skipped for a degraded DB. */
	ASSERT_EQ_INT(sessd_maintenance_abort_expired(&fixture.session, now_us, &result.aborted),
	              0);
	ASSERT_EQ_INT(result.aborted, 1);
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(fixture.db, "degraded-pending", &lookup),
	              0);
	ASSERT_EQ_INT(lookup.status, SESSD_EVENT_ABORTED);
	ASSERT_TRUE(fixture.session.db_degraded);
	fixture_destroy(&fixture);
	return 0;
}

/**
 * test_abort_expired_guards() - argument validation for the new entry point.
 */
static int
test_abort_expired_guards(void)
{
	struct sessd_session_manager session = { 0 };
	int64_t                      aborted = -1;

	ASSERT_EQ_INT(sessd_maintenance_abort_expired(NULL, 0, &aborted), -EINVAL);
	ASSERT_EQ_INT(sessd_maintenance_abort_expired(&session, 0, &aborted), -EINVAL);
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_abort_expired),
	RUN_TEST(test_boot_recovery),
	RUN_TEST(test_prune),
	RUN_TEST(test_empty_boot_id),
	RUN_TEST(test_guards),
	RUN_TEST(test_quick_check_healthy),
	RUN_TEST(test_quick_check_corruption),
	RUN_TEST(test_abort_expired_when_degraded),
	RUN_TEST(test_abort_expired_guards),
};

TEST_MAIN(cases)
