/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "sessd/common.h"
#include "sessd/db.h"
#include "sessd/session.h"
#include "sessd/util_time.h"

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
test_login_confirm_logout(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	struct sessd_login_request   request;
	struct sessd_login_response  response;
	struct sessd_event_lookup_t  lookup;
	struct sessd_lastlog_t       lastlog;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	request = make_request("event-1", "alice");

	ASSERT_EQ_INT(sessd_session_login(&manager, &request, &response), 0);
	ASSERT_EQ_INT(response.status, SESSD_EVENT_PENDING);
	ASSERT_TRUE(response.existing == false);
	ASSERT_TRUE(strlen(response.session_id) == 36U);
	ASSERT_EQ_INT(sessd_db_lastlog_get(db, "alice", &lastlog), -ENOENT);

	ASSERT_EQ_INT(sessd_session_confirm(&manager, response.session_id), 0);
	ASSERT_EQ_INT(sessd_session_confirm(&manager, response.session_id), 0);
	ASSERT_EQ_INT(sessd_db_lastlog_get(db, "alice", &lastlog), 0);
	{
		struct sessd_open_session_t *open_sessions = NULL;
		size_t                       open_count = 0;

		ASSERT_EQ_INT(sessd_db_session_list_open(db, &open_sessions, &open_count), 0);
		ASSERT_EQ_INT((int)open_count, 1);
		ASSERT_TRUE(strcmp(open_sessions[0].boot_id, "boot-1") == 0);
		sessd_db_open_sessions_free(open_sessions);
	}
	ASSERT_TRUE(strcmp(lastlog.user, "alice") == 0);

	ASSERT_EQ_INT(sessd_session_logout(&manager, response.session_id, 0), 0);
	ASSERT_EQ_INT(sessd_session_logout(&manager, response.session_id, 0), 0);
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(db, response.session_id, &lookup), 0);
	ASSERT_EQ_INT(lookup.status, SESSD_EVENT_CLOSED);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_login_idempotent(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	struct sessd_login_request   request;
	struct sessd_login_response  first;
	struct sessd_login_response  second;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	request = make_request("event-2", "bob");

	ASSERT_EQ_INT(sessd_session_login(&manager, &request, &first), 0);
	ASSERT_EQ_INT(sessd_session_login(&manager, &request, &second), 0);
	ASSERT_TRUE(strcmp(first.session_id, second.session_id) == 0);
	ASSERT_TRUE(second.existing);
	ASSERT_EQ_INT(second.status, SESSD_EVENT_PENDING);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_abort_expired(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	struct sessd_login_request   request;
	struct sessd_login_response  response;
	struct sessd_event_lookup_t  lookup;
	int64_t                      before_login = 0;
	int64_t                      now_us = 0;
	int64_t                      aborted = 0;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, 1000), 0);
	request = make_request("event-3", "carol");
	ASSERT_EQ_INT(sessd_time_now_us(&before_login), 0);

	ASSERT_EQ_INT(sessd_session_login(&manager, &request, &response), 0);
	ASSERT_EQ_INT(sessd_session_abort_expired(&manager, before_login + 500, &aborted), 0);
	ASSERT_TRUE(aborted == 0);

	ASSERT_EQ_INT(sessd_time_now_us(&now_us), 0);
	ASSERT_EQ_INT(sessd_session_abort_expired(&manager, now_us + 2000, &aborted), 0);
	ASSERT_TRUE(aborted == 1);
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(db, response.session_id, &lookup), 0);
	ASSERT_EQ_INT(lookup.status, SESSD_EVENT_ABORTED);
	ASSERT_EQ_INT(sessd_session_confirm(&manager, response.session_id), -ENOENT);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_pending_survives_restart_and_aborts(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	struct sessd_login_request   request;
	struct sessd_login_response  response;
	struct sessd_event_lookup_t  lookup;
	char                         path[] = "/tmp/sessd-session-test-XXXXXX";
	int64_t                      before_login = 0;
	int64_t                      after_login = 0;
	int64_t                      aborted = 0;
	int                          fd;

	fd = mkstemp(path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(close(fd), 0);
	ASSERT_EQ_INT(unlink(path), 0);

	ASSERT_EQ_INT(sessd_db_open(path, &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, 1000), 0);
	ASSERT_EQ_INT(sessd_time_now_us(&before_login), 0);
	request = make_request("event-restart", "ivan");
	ASSERT_EQ_INT(sessd_session_login(&manager, &request, &response), 0);
	ASSERT_EQ_INT(sessd_time_now_us(&after_login), 0);
	ASSERT_EQ_INT(sessd_db_close(db), 0);

	db = NULL;
	ASSERT_EQ_INT(sessd_db_open(path, &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, 1000), 0);
	ASSERT_EQ_INT(sessd_session_abort_expired(&manager, before_login + 500, &aborted), 0);
	ASSERT_TRUE(aborted == 0);
	/* Use a cutoff based on a timestamp captured after the login. A fixed
	 * before_login+5000 window is flaky under Valgrind when the DB reopen
	 * takes longer than 4 ms. */
	ASSERT_EQ_INT(sessd_session_abort_expired(&manager, after_login + 2000, &aborted), 0);
	ASSERT_TRUE(aborted == 1);
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(db, response.session_id, &lookup), 0);
	ASSERT_EQ_INT(lookup.status, SESSD_EVENT_ABORTED);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_login_confirmed_at_time_edges(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	struct sessd_login_request   request;
	struct sessd_login_response  response;
	struct sessd_session_t      *active = NULL;
	size_t                       count = 0;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);

	request = make_request("time-epoch", "time");
	ASSERT_EQ_INT(sessd_session_login_confirmed_at(&manager, &request, 0, &response), 0);
	ASSERT_EQ_INT(sessd_db_session_list_active(db, &active, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_TRUE(active[0].login_us == 0);
	sessd_db_sessions_free(active);

	request = make_request("time-negative", "time");
	ASSERT_EQ_INT(sessd_session_login_confirmed_at(&manager, &request, -1, &response), -EINVAL);

	request = make_request("time-max", "time");
	ASSERT_EQ_INT(
		sessd_session_login_confirmed_at(&manager, &request, INT64_MAX / 2, &response), 0);

	request = make_request("time-overflow", "time");
	ASSERT_EQ_INT(
		sessd_session_login_confirmed_at(&manager, &request, INT64_MAX / 2 + 1, &response),
		-EINVAL);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_invalid_arguments(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	struct sessd_login_request   request = { 0 };
	struct sessd_login_response  response = { 0 };

	ASSERT_EQ_INT(sessd_session_init(NULL, db, 1000), -EINVAL);
	ASSERT_EQ_INT(sessd_session_init(&manager, NULL, 1000), -EINVAL);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, 0), -EINVAL);
	ASSERT_EQ_INT(sessd_session_login(NULL, &request, &response), -EINVAL);
	ASSERT_EQ_INT(sessd_session_confirm(NULL, "x"), -EINVAL);
	ASSERT_EQ_INT(sessd_session_logout(NULL, "x", 0), -EINVAL);
	ASSERT_EQ_INT(sessd_session_abort_expired(NULL, 0, NULL), -EINVAL);
	return 0;
}

static int
test_login_confirmed_and_logout(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	struct sessd_login_request   request;
	struct sessd_login_response  first;
	struct sessd_login_response  second;
	struct sessd_login_response  retry;
	struct sessd_session_t      *active = NULL;
	size_t                       count = 0;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);

	request = make_request("confirmed-1", "alice");
	ASSERT_EQ_INT(sessd_session_login_confirmed(&manager, &request, &first), 0);
	ASSERT_EQ_INT(first.status, SESSD_EVENT_CONFIRMED);
	ASSERT_TRUE(first.existing == false);
	ASSERT_EQ_INT(sessd_session_login_confirmed(&manager, &request, &retry), 0);
	ASSERT_TRUE(retry.existing == true);
	ASSERT_TRUE(strcmp(retry.session_id, first.session_id) == 0);

	request = make_request("confirmed-2", "alice");
	request.tty = "pts/3";
	ASSERT_EQ_INT(sessd_session_login_confirmed(&manager, &request, &second), 0);
	ASSERT_EQ_INT(sessd_db_session_list_active(db, &active, &count), 0);
	ASSERT_EQ_INT((int)count, 2);
	sessd_db_sessions_free(active);

	ASSERT_EQ_INT(sessd_session_logout(&manager, second.session_id, 0), 0);
	ASSERT_EQ_INT(sessd_db_session_list_active(db, &active, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_TRUE(strcmp(active[0].session_id, first.session_id) == 0);
	sessd_db_sessions_free(active);

	ASSERT_EQ_INT(sessd_session_logout(&manager, first.session_id, 0), 0);
	ASSERT_EQ_INT(sessd_db_session_list_active(db, &active, &count), 0);
	ASSERT_EQ_INT((int)count, 0);
	sessd_db_sessions_free(active);

	ASSERT_EQ_INT(sessd_session_logout(&manager, "missing-session", 0), -ENOENT);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_logout_validation_and_newest(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	struct sessd_login_request   request;
	struct sessd_login_response  first;
	struct sessd_login_response  second;
	struct sessd_session_t      *active = NULL;
	size_t                       count = 0;
	int64_t                      now_us = 0;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	ASSERT_EQ_INT(sessd_time_now_us(&now_us), 0);

	request = make_request("dup-1", "alice");
	request.tty = "pts/7";
	request.service = "sshd";
	ASSERT_EQ_INT(sessd_session_login_confirmed(&manager, &request, &first), 0);
	request = make_request("dup-2", "alice");
	request.tty = "pts/7";
	request.service = "sshd";
	ASSERT_EQ_INT(sessd_session_login_confirmed(&manager, &request, &second), 0);

	ASSERT_EQ_INT(sessd_session_logout(&manager, second.session_id, now_us - INT64_C(1000000)),
	              -EINVAL);
	ASSERT_EQ_INT(sessd_db_session_list_active(db, &active, &count), 0);
	ASSERT_EQ_INT((int)count, 2);
	sessd_db_sessions_free(active);

	ASSERT_EQ_INT(sessd_session_logout(&manager, second.session_id,
	                                   now_us + INT64_C(3600) * INT64_C(1000000)),
	              -EINVAL);

	ASSERT_EQ_INT(sessd_session_logout(&manager, second.session_id, 0), 0);
	ASSERT_EQ_INT(sessd_db_session_list_active(db, &active, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_TRUE(strcmp(active[0].session_id, first.session_id) == 0);
	sessd_db_sessions_free(active);

	ASSERT_EQ_INT(sessd_session_logout(&manager, first.session_id, now_us - INT64_C(1000000)),
	              -EINVAL);
	ASSERT_EQ_INT(sessd_session_logout(&manager, first.session_id,
	                                   now_us + INT64_C(3600) * INT64_C(1000000)),
	              -EINVAL);
	ASSERT_EQ_INT(sessd_session_logout(&manager, first.session_id, 0), 0);
	ASSERT_EQ_INT(sessd_db_session_list_active(db, &active, &count), 0);
	ASSERT_EQ_INT((int)count, 0);
	sessd_db_sessions_free(active);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_write_error_degrades_readonly(void)
{
	char                         path[] = "/tmp/sessd-session-readonly-XXXXXX";
	struct sessd_db             *writer = NULL;
	struct sessd_db             *reader = NULL;
	struct sessd_session_manager manager;
	struct sessd_login_request   request;
	struct sessd_login_response  response;
	int                          fd;

	fd = mkstemp(path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(close(fd), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	ASSERT_EQ_INT(sessd_db_open(path, &writer), 0);
	ASSERT_EQ_INT(sessd_db_close(writer), 0);
	ASSERT_EQ_INT(sessd_db_open_readonly(path, &reader), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, reader, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);

	request = make_request("readonly-event", "alice");
	ASSERT_EQ_INT(sessd_session_login_confirmed(&manager, &request, &response), -EIO);
	ASSERT_TRUE(!manager.db_ok);
	ASSERT_TRUE(manager.db_degraded);
	ASSERT_EQ_INT(manager.db_degraded_reason, SESSD_DB_DEGRADED_READONLY);

	ASSERT_EQ_INT(sessd_db_close(reader), 0);
	(void)unlink(path);
	return 0;
}

static int
test_quick_check_result_mapping(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);

	sessd_session_note_quick_check_result(&manager, 0, "test");
	ASSERT_TRUE(manager.db_ok);
	ASSERT_TRUE(!manager.db_degraded);
	ASSERT_EQ_INT(manager.db_degraded_reason, SESSD_DB_DEGRADED_NONE);

	sessd_session_note_quick_check_result(&manager, 1, "test");
	ASSERT_TRUE(!manager.db_ok);
	ASSERT_TRUE(manager.db_degraded);
	ASSERT_EQ_INT(manager.db_degraded_reason, SESSD_DB_DEGRADED_CORRUPTION);

	/* A timeout must not clear an existing sticky degradation; a slow check
	 * says nothing about the health of the DB we already know is corrupt. */
	sessd_session_note_quick_check_result(&manager, -ETIMEDOUT, "test");
	ASSERT_TRUE(manager.db_degraded);
	ASSERT_EQ_INT(manager.db_degraded_reason, SESSD_DB_DEGRADED_CORRUPTION);

	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	sessd_session_note_quick_check_result(&manager, -ENOSPC, "test");
	ASSERT_EQ_INT(manager.db_degraded_reason, SESSD_DB_DEGRADED_DISK_FULL);

	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	sessd_session_note_quick_check_result(&manager, -EROFS, "test");
	ASSERT_EQ_INT(manager.db_degraded_reason, SESSD_DB_DEGRADED_READONLY);

	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	sessd_session_note_quick_check_result(&manager, -EBUSY, "test");
	ASSERT_EQ_INT(manager.db_degraded_reason, SESSD_DB_DEGRADED_BUSY);

	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	sessd_session_note_quick_check_result(&manager, -EIO, "test");
	ASSERT_EQ_INT(manager.db_degraded_reason, SESSD_DB_DEGRADED_IO_ERROR);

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
test_startup_health_ok(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	sessd_session_configure_db_health(&manager, db, true);
	ASSERT_TRUE(manager.db_ok);
	ASSERT_TRUE(!manager.db_degraded);
	ASSERT_EQ_INT(manager.db_degraded_reason, SESSD_DB_DEGRADED_NONE);
	ASSERT_TRUE(manager.db_health_checked_ms > 0);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_startup_health_corrupt(void)
{
	char                         path[] = "/tmp/sessd-startup-corrupt-XXXXXX";
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	int                          fd;

	fd = mkstemp(path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(close(fd), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	ASSERT_EQ_INT(sessd_db_open(path, &db), 0);
	for (int index = 0; index < 50; ++index) {
		char id[32];

		(void)snprintf(id, sizeof(id), "startup-%d", index);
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
	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	sessd_session_configure_db_health(&manager, db, true);
	ASSERT_TRUE(!manager.db_ok);
	ASSERT_TRUE(manager.db_degraded);
	ASSERT_EQ_INT(manager.db_degraded_reason, SESSD_DB_DEGRADED_CORRUPTION);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	(void)unlink(path);
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_login_confirm_logout),
	RUN_TEST(test_login_idempotent),
	RUN_TEST(test_login_confirmed_and_logout),
	RUN_TEST(test_logout_validation_and_newest),
	RUN_TEST(test_abort_expired),
	RUN_TEST(test_pending_survives_restart_and_aborts),
	RUN_TEST(test_login_confirmed_at_time_edges),
	RUN_TEST(test_startup_health_ok),
	RUN_TEST(test_startup_health_corrupt),
	RUN_TEST(test_quick_check_result_mapping),
	RUN_TEST(test_write_error_degrades_readonly),
	RUN_TEST(test_invalid_arguments),
};

TEST_MAIN(cases)
