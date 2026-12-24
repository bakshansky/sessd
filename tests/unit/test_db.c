/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sqlite3.h>

#include "db_internal.h"
#include "db_migrate.h"
#include "sessd/common.h"
#include "sessd/db.h"
#include "sessd/session.h"
#include "sessd/util_uuid.h"

/* Fault-injection knobs. Each wrapper is pass-through unless the matching
 * test enables a failure, so ordinary tests exercise the real SQLite code. */
static int  g_realloc_fail_after = -1;
static bool g_fail_calloc;
static bool g_fail_busy_timeout;
static bool g_fail_open_v2;
static int  g_exec_fail_after = -1;
static int  g_prepare_fail_after = -1;
static int  g_step_fail_code = -1;
static int  g_step_fail_after;
static int  g_bind_fail_after = -1;

static bool
bind_should_fail(void)
{
	if (g_bind_fail_after < 0) {
		return false;
	}
	if (g_bind_fail_after == 0) {
		g_bind_fail_after = -1;
		return true;
	}
	g_bind_fail_after -= 1;
	return false;
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
void *__wrap_calloc(size_t count, size_t size);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __real_ prefix.
void *__real_calloc(size_t count, size_t size);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
void *__wrap_realloc(void *pointer, size_t size);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __real_ prefix.
void *__real_realloc(void *pointer, size_t size);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int __wrap_sqlite3_busy_timeout(sqlite3 *handle, int milliseconds);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __real_ prefix.
int __real_sqlite3_busy_timeout(sqlite3 *handle, int milliseconds);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int __wrap_sqlite3_exec(sqlite3 *handle, const char *sql, sqlite3_callback callback, void *argument,
                        char **error_message);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __real_ prefix.
int __real_sqlite3_exec(sqlite3 *handle, const char *sql, sqlite3_callback callback, void *argument,
                        char **error_message);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int __wrap_sqlite3_open_v2(const char *filename, sqlite3 **db, int flags, const char *vfs);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __real_ prefix.
int __real_sqlite3_open_v2(const char *filename, sqlite3 **db, int flags, const char *vfs);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int __wrap_sqlite3_step(sqlite3_stmt *statement);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __real_ prefix.
int __real_sqlite3_step(sqlite3_stmt *statement);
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
void *
__wrap_calloc(size_t count, size_t size)
{
	if (g_fail_calloc) {
		g_fail_calloc = false;
		return NULL;
	}
	return __real_calloc(count, size);
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
void *
__wrap_realloc(void *pointer, size_t size)
{
	if (g_realloc_fail_after >= 0) {
		if (g_realloc_fail_after == 0) {
			g_realloc_fail_after = -1;
			return NULL;
		}
		g_realloc_fail_after -= 1;
	}
	return __real_realloc(pointer, size);
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int
__wrap_sqlite3_busy_timeout(sqlite3 *handle, int milliseconds)
{
	if (g_fail_busy_timeout) {
		g_fail_busy_timeout = false;
		return SQLITE_NOMEM;
	}
	return __real_sqlite3_busy_timeout(handle, milliseconds);
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int
__wrap_sqlite3_exec(sqlite3 *handle, const char *sql, sqlite3_callback callback, void *argument,
                    char **error_message)
{
	if (g_exec_fail_after >= 0) {
		if (g_exec_fail_after == 0) {
			g_exec_fail_after = -1;
			if (error_message != NULL) {
				*error_message = NULL;
			}
			return SQLITE_IOERR;
		}
		g_exec_fail_after -= 1;
	}
	return __real_sqlite3_exec(handle, sql, callback, argument, error_message);
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int
__wrap_sqlite3_open_v2(const char *filename, sqlite3 **db, int flags, const char *vfs)
{
	if (g_fail_open_v2) {
		g_fail_open_v2 = false;
		return SQLITE_NOMEM;
	}
	return __real_sqlite3_open_v2(filename, db, flags, vfs);
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int
__wrap_sqlite3_step(sqlite3_stmt *statement)
{
	if (g_step_fail_code >= 0) {
		if (g_step_fail_after == 0) {
			int code = g_step_fail_code;

			g_step_fail_code = -1;
			return code;
		}
		g_step_fail_after -= 1;
	}
	return __real_sqlite3_step(statement);
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int
__wrap_sqlite3_prepare_v2(sqlite3 *handle, const char *sql, int length, sqlite3_stmt **statement,
                          const char **tail)
{
	if (g_prepare_fail_after >= 0) {
		if (g_prepare_fail_after == 0) {
			g_prepare_fail_after = -1;
			return SQLITE_NOMEM;
		}
		g_prepare_fail_after -= 1;
	}
	return __real_sqlite3_prepare_v2(handle, sql, length, statement, tail);
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int
__wrap_sqlite3_bind_text(sqlite3_stmt *statement, int index, const char *value, int length,
                         sqlite3_destructor_type destructor)
{
	if (bind_should_fail()) {
		return SQLITE_NOMEM;
	}
	return __real_sqlite3_bind_text(statement, index, value, length, destructor);
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int
__wrap_sqlite3_bind_int(sqlite3_stmt *statement, int index, int value)
{
	if (bind_should_fail()) {
		return SQLITE_NOMEM;
	}
	return __real_sqlite3_bind_int(statement, index, value);
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int
__wrap_sqlite3_bind_int64(sqlite3_stmt *statement, int index, sqlite3_int64 value)
{
	if (bind_should_fail()) {
		return SQLITE_NOMEM;
	}
	return __real_sqlite3_bind_int64(statement, index, value);
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int
__wrap_sqlite3_bind_null(sqlite3_stmt *statement, int index)
{
	if (bind_should_fail()) {
		return SQLITE_NOMEM;
	}
	return __real_sqlite3_bind_null(statement, index);
}

static struct sessd_event_t
make_login(const char *session_id, const char *user, int64_t timestamp_us,
           enum sessd_event_status status)
{
	struct sessd_event_t event = { 0 };

	event.event_id = session_id;
	event.session_id = session_id;
	event.timestamp_us = timestamp_us;
	event.type = SESSD_EVENT_LOGIN;
	event.status = status;
	event.user = user;
	event.tty = "pts/1";
	event.host = "host.example";
	event.service = "sshd";
	event.source_ip = "192.0.2.10";
	event.container = NULL;
	event.pid = 1234;
	event.pid_start_ticks = 5678;
	event.boot_id = "boot-1";
	event.logout_us = 0;
	return event;
}

static int
exec_raw(struct sessd_db *db, const char *sql)
{
	sqlite3 *handle = sessd_db_raw_handle(db);

	return handle == NULL ? -1 : sqlite3_exec(handle, sql, NULL, NULL, NULL);
}

static int
raw_query_int(struct sessd_db *db, const char *sql, int *out)
{
	sqlite3      *handle = sessd_db_raw_handle(db);
	sqlite3_stmt *statement = NULL;
	int           rc;

	if (handle == NULL || out == NULL) {
		return -1;
	}
	rc = sqlite3_prepare_v2(handle, sql, -1, &statement, NULL);
	if (rc != SQLITE_OK) {
		return -1;
	}
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW) {
		*out = sqlite3_column_int(statement, 0);
	}
	(void)sqlite3_finalize(statement);
	return rc == SQLITE_ROW ? 0 : -1;
}

static int
make_temp_path(char *path)
{
	int fd = mkstemp(path);

	if (fd < 0) {
		return -1;
	}
	if (close(fd) != 0) {
		(void)unlink(path);
		return -1;
	}
	return unlink(path) == 0 ? 0 : -1;
}

static int
unlink_at_path(const char *path, const char *suffix)
{
	char derived[SESSD_MAX_PATH_LEN + 8U];

	(void)snprintf(derived, sizeof(derived), "%s%s", path, suffix);
	return unlink(derived);
}

static int
create_empty_file(const char *path)
{
	int fd = open(path, O_RDWR | O_CREAT, 0600);

	if (fd < 0) {
		return -1;
	}
	return close(fd) == 0 ? 0 : -1;
}

static int
make_corrupt_db(char *path, size_t path_size)
{
	struct sessd_db *db = NULL;
	unsigned char    junk[4096];
	sqlite3         *raw = NULL;
	int              fd;

	(void)snprintf(path, path_size, "/tmp/sessd-db-diag-XXXXXX");
	if (make_temp_path(path) != 0) {
		return -1;
	}
	if (sessd_db_open(path, &db) != 0) {
		return -1;
	}
	(void)sessd_db_close(db);
	for (size_t index = 0; index < sizeof(junk); ++index) {
		junk[index] = 0xffU;
	}
	fd = open(path, O_RDWR);
	if (fd < 0) {
		return -1;
	}
	if (lseek(fd, 4096, SEEK_SET) != 4096 ||
	    write(fd, junk, sizeof(junk)) != (ssize_t)sizeof(junk) || close(fd) != 0) {
		return -1;
	}
	if (sqlite3_open(path, &raw) != SQLITE_OK) {
		return -1;
	}
	(void)sqlite3_close(raw);
	return 0;
}

static int
list_sessions(const struct sessd_db *db, const char *user, size_t limit, int64_t since_us,
              int64_t until_us, struct sessd_session_t **out, size_t *count)
{
	struct sessd_session_filter filter = {
		.user = user,
		.limit = limit,
		.has_since = since_us != 0,
		.since_us = since_us,
		.has_until = until_us != 0,
		.until_us = until_us,
	};

	return sessd_db_session_list(db, &filter, out, count);
}

static int
test_schema_version(void)
{
	struct sessd_db *db = NULL;
	int              trusted = -1;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_TRUE(db != NULL);
	ASSERT_EQ_INT(sessd_db_schema_version(db), SESSD_DB_SCHEMA_VERSION);
	ASSERT_EQ_INT(raw_query_int(db, "PRAGMA trusted_schema", &trusted), 0);
	ASSERT_EQ_INT(trusted, 0);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_pending_confirm_updates_lastlog(void)
{
	struct sessd_db       *db = NULL;
	struct sessd_event_t   event;
	struct sessd_lastlog_t lastlog;
	int64_t                row_id = 0;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	event = make_login("session-1", "alice", 1000, SESSD_EVENT_PENDING);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, &row_id), 0);
	ASSERT_TRUE(row_id > 0);
	ASSERT_EQ_INT(sessd_db_lastlog_get(db, "alice", &lastlog), -ENOENT);

	ASSERT_EQ_INT(sessd_db_event_confirm(db, "session-1"), 0);
	ASSERT_EQ_INT(sessd_db_lastlog_get(db, "alice", &lastlog), 0);
	ASSERT_TRUE(strcmp(lastlog.user, "alice") == 0);
	ASSERT_TRUE(lastlog.last_timestamp_us == 1000);
	ASSERT_TRUE(strcmp(lastlog.last_tty, "pts/1") == 0);
	ASSERT_TRUE(strcmp(lastlog.last_host, "host.example") == 0);
	ASSERT_TRUE(strcmp(lastlog.last_service, "sshd") == 0);
	ASSERT_TRUE(strcmp(lastlog.last_source_ip, "192.0.2.10") == 0);

	ASSERT_EQ_INT(sessd_db_event_confirm(db, "session-1"), -ENOENT);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_confirmed_insert_updates_lastlog(void)
{
	struct sessd_db       *db = NULL;
	struct sessd_event_t   event;
	struct sessd_lastlog_t lastlog;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	event = make_login("session-2", "bob", 2000, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	ASSERT_EQ_INT(sessd_db_lastlog_get(db, "bob", &lastlog), 0);
	ASSERT_TRUE(lastlog.last_timestamp_us == 2000);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_lastlog_keeps_newer_timestamp(void)
{
	struct sessd_db       *db = NULL;
	struct sessd_event_t   event;
	struct sessd_lastlog_t lastlog;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	event = make_login("session-3", "carol", 3000, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	event = make_login("session-4", "carol", 2000, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	ASSERT_EQ_INT(sessd_db_lastlog_get(db, "carol", &lastlog), 0);
	ASSERT_TRUE(lastlog.last_timestamp_us == 3000);

	event = make_login("session-5", "carol", 4000, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	ASSERT_EQ_INT(sessd_db_lastlog_get(db, "carol", &lastlog), 0);
	ASSERT_TRUE(lastlog.last_timestamp_us == 4000);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_aborted_login_does_not_update_lastlog(void)
{
	struct sessd_db       *db = NULL;
	struct sessd_event_t   event;
	struct sessd_lastlog_t lastlog;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	event = make_login("session-6", "dave", 5000, SESSD_EVENT_ABORTED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	ASSERT_EQ_INT(sessd_db_lastlog_get(db, "dave", &lastlog), -ENOENT);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_close_session(void)
{
	struct sessd_db     *db = NULL;
	struct sessd_event_t event;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	event = make_login("session-7", "erin", 6000, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	ASSERT_EQ_INT(sessd_db_event_close(db, "session-7", 7000), 0);
	ASSERT_EQ_INT(sessd_db_event_close(db, "session-7", 8000), -ENOENT);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_duplicate_session_rejected(void)
{
	struct sessd_db     *db = NULL;
	struct sessd_event_t event;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	event = make_login("session-8", "frank", 8000, SESSD_EVENT_PENDING);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EEXIST);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_file_database_persists(void)
{
	struct sessd_db       *db = NULL;
	struct sessd_event_t   event;
	struct sessd_lastlog_t lastlog;
	char                   path[] = "/tmp/sessd-db-test-XXXXXX";
	int                    fd;
	int                    rc;

	fd = mkstemp(path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(close(fd), 0);
	ASSERT_EQ_INT(unlink(path), 0);

	ASSERT_EQ_INT(sessd_db_open(path, &db), 0);
	event = make_login("session-9", "grace", 9000, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	ASSERT_EQ_INT(sessd_db_close(db), 0);

	db = NULL;
	ASSERT_EQ_INT(sessd_db_open(path, &db), 0);
	ASSERT_EQ_INT(sessd_db_lastlog_get(db, "grace", &lastlog), 0);
	ASSERT_TRUE(lastlog.last_timestamp_us == 9000);
	ASSERT_EQ_INT(sessd_db_close(db), 0);

	rc = unlink(path);
	ASSERT_EQ_INT(rc, 0);
	return 0;
}

static int
test_event_lookup_and_abort(void)
{
	struct sessd_db            *db = NULL;
	struct sessd_event_t        event;
	struct sessd_event_lookup_t lookup;
	int64_t                     aborted = 0;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	event = make_login("session-10", "heidi", 10000, SESSD_EVENT_PENDING);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);

	ASSERT_EQ_INT(sessd_db_event_find_by_event_id(db, "session-10", &lookup), 0);
	ASSERT_TRUE(strcmp(lookup.session_id, "session-10") == 0);
	ASSERT_EQ_INT(lookup.status, SESSD_EVENT_PENDING);
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(db, "session-10", &lookup), 0);

	ASSERT_EQ_INT(sessd_db_event_abort_expired(db, 10001, &aborted), 0);
	ASSERT_TRUE(aborted == 1);
	ASSERT_EQ_INT(sessd_db_event_find_by_event_id(db, "session-10", &lookup), 0);
	ASSERT_EQ_INT(lookup.status, SESSD_EVENT_ABORTED);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
reject_schema_version(int version)
{
	char             path[] = "/tmp/sessd-schema-legacy-XXXXXX";
	char             sql[128];
	struct sessd_db *db = NULL;
	sqlite3         *raw = NULL;
	int              fd;

	fd = mkstemp(path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(close(fd), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	ASSERT_EQ_INT(sqlite3_open(path, &raw), SQLITE_OK);
	ASSERT_EQ_INT(sqlite3_exec(raw, "CREATE TABLE events (id INTEGER);", NULL, NULL, NULL),
	              SQLITE_OK);
	(void)snprintf(sql, sizeof(sql), "PRAGMA user_version = %d;", version);
	ASSERT_EQ_INT(sqlite3_exec(raw, sql, NULL, NULL, NULL), SQLITE_OK);
	ASSERT_EQ_INT(sqlite3_close(raw), SQLITE_OK);

	ASSERT_EQ_INT(sessd_db_open(path, &db), -ENOTSUP);
	ASSERT_TRUE(db == NULL);
	(void)unlink(path);
	return 0;
}

static int
test_reject_old_schemas(void)
{
	ASSERT_EQ_INT(reject_schema_version(-1), 0);
	ASSERT_EQ_INT(reject_schema_version(1), 0);
	ASSERT_EQ_INT(reject_schema_version(2), 0);
	ASSERT_EQ_INT(reject_schema_version(3), 0);
	return 0;
}

static int
test_open_session_queries(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_open_session_t *sessions = NULL;
	struct sessd_session_t      *history = NULL;
	size_t                       count = 0;
	int64_t                      closed = 0;
	struct sessd_event_t         event;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	event = make_login("open-1", "alice", 1000, SESSD_EVENT_CONFIRMED);
	event.pid = 4242;
	event.pid_start_ticks = 777;
	event.boot_id = "boot-a";
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	event = make_login("open-2", "bob", 2000, SESSD_EVENT_CONFIRMED);
	event.pid = 0;
	event.pid_start_ticks = 0;
	event.boot_id = "boot-a";
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);

	ASSERT_EQ_INT(sessd_db_session_list_open(db, &sessions, &count), 0);
	ASSERT_EQ_INT((int)count, 2);
	ASSERT_TRUE(sessions[0].pid == 0);
	ASSERT_TRUE(sessions[1].pid == 4242);
	ASSERT_TRUE(sessions[1].pid_start_ticks == 777);
	ASSERT_TRUE(strcmp(sessions[1].boot_id, "boot-a") == 0);
	sessd_db_open_sessions_free(sessions);

	ASSERT_EQ_INT(sessd_db_session_close_by_pid(db, 0, 0, false, &closed), 0);
	ASSERT_TRUE(closed == 0);
	ASSERT_EQ_INT(sessd_db_session_close_by_pid(db, 4242, 778, true, &closed), 0);
	ASSERT_TRUE(closed == 0);
	ASSERT_EQ_INT(sessd_db_session_close_by_pid(db, 4242, 777, true, &closed), 0);
	ASSERT_TRUE(closed == 1);

	ASSERT_EQ_INT(list_sessions(db, "alice", 10, 0, 0, &history, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_TRUE(history[0].still_logged_in == false);
	ASSERT_TRUE(history[0].logout_us == 1000);
	sessd_db_sessions_free(history);

	ASSERT_EQ_INT(sessd_db_session_close_boot_mismatch(db, "", &closed), 0);
	ASSERT_TRUE(closed == 0);
	ASSERT_EQ_INT(sessd_db_session_close_boot_mismatch(db, "boot-a", &closed), 0);
	ASSERT_TRUE(closed == 0);
	ASSERT_EQ_INT(sessd_db_session_close_boot_mismatch(db, "boot-b", &closed), 0);
	ASSERT_TRUE(closed == 1);
	ASSERT_EQ_INT(sessd_db_session_list_open(db, &sessions, &count), 0);
	ASSERT_EQ_INT((int)count, 0);
	sessd_db_open_sessions_free(sessions);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_who_active_sessions(void)
{
	struct sessd_db        *db = NULL;
	struct sessd_session_t *sessions = NULL;
	size_t                  count = 0;
	struct sessd_event_t    event;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	event = make_login("who-1", "alice", 100, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	event = make_login("who-2", "bob", 200, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	event = make_login("who-3", "carol", 300, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	event = make_login("who-4", "pending", 400, SESSD_EVENT_PENDING);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	event = make_login("who-5", "closed", 500, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	ASSERT_EQ_INT(sessd_db_event_close(db, "who-5", 600), 0);
	event = make_login("who-6", "aborted", 600, SESSD_EVENT_ABORTED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);

	ASSERT_EQ_INT(sessd_db_session_list_active(db, &sessions, &count), 0);
	ASSERT_EQ_INT((int)count, 3);
	ASSERT_TRUE(strcmp(sessions[0].session_id, "who-3") == 0);
	ASSERT_TRUE(strcmp(sessions[1].session_id, "who-2") == 0);
	ASSERT_TRUE(strcmp(sessions[2].session_id, "who-1") == 0);
	ASSERT_TRUE(sessions[0].still_logged_in);
	sessd_db_sessions_free(sessions);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_last_session_model(void)
{
	struct sessd_db        *db = NULL;
	struct sessd_session_t *sessions = NULL;
	size_t                  count = 0;
	struct sessd_event_t    event;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	event = make_login("last-1", "alice", 100, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	event = make_login("last-2", "alice", 200, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	event = make_login("last-3", "alice", 300, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	ASSERT_EQ_INT(sessd_db_event_close(db, "last-3", 350), 0);
	event = make_login("last-4", "alice", 400, SESSD_EVENT_PENDING);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	event = make_login("last-5", "bob", 500, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	event = make_login("last-6", "alice", 600, SESSD_EVENT_ABORTED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);

	ASSERT_EQ_INT(list_sessions(db, "alice", 0, 0, 0, &sessions, &count), 0);
	ASSERT_EQ_INT((int)count, 3);
	ASSERT_TRUE(strcmp(sessions[0].session_id, "last-3") == 0);
	ASSERT_TRUE(sessions[0].still_logged_in == false);
	ASSERT_TRUE(sessions[0].logout_us == 350);
	ASSERT_EQ_INT(sessions[0].type, SESSD_EVENT_LOGIN);
	sessd_db_sessions_free(sessions);

	ASSERT_EQ_INT(list_sessions(db, "alice", 2, 0, 0, &sessions, &count), 0);
	ASSERT_EQ_INT((int)count, 2);
	ASSERT_TRUE(strcmp(sessions[0].session_id, "last-3") == 0);
	ASSERT_TRUE(strcmp(sessions[1].session_id, "last-2") == 0);
	sessd_db_sessions_free(sessions);

	ASSERT_EQ_INT(list_sessions(db, "alice", 10, 250, 0, &sessions, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_TRUE(strcmp(sessions[0].session_id, "last-3") == 0);
	sessd_db_sessions_free(sessions);

	ASSERT_EQ_INT(list_sessions(db, "alice", 10, 0, 250, &sessions, &count), 0);
	ASSERT_EQ_INT((int)count, 2);
	ASSERT_TRUE(strcmp(sessions[0].session_id, "last-2") == 0);
	ASSERT_TRUE(strcmp(sessions[1].session_id, "last-1") == 0);
	sessd_db_sessions_free(sessions);

	ASSERT_EQ_INT(list_sessions(db, NULL, 10, 0, 0, &sessions, &count), 0);
	ASSERT_EQ_INT((int)count, 4);
	sessd_db_sessions_free(sessions);

	{
		struct sessd_session_filter filter = {
			.user = "alice",
			.limit = 10,
			.has_until = true,
			.until_us = 0,
		};

		ASSERT_EQ_INT(sessd_db_session_list(db, &filter, &sessions, &count), 0);
		ASSERT_EQ_INT((int)count, 0);
		sessd_db_sessions_free(sessions);
	}
	{
		struct sessd_session_filter filter = {
			.user = "alice",
			.limit = 10,
			.has_since = true,
			.since_us = 250,
			.has_until = true,
			.until_us = 350,
		};

		ASSERT_EQ_INT(sessd_db_session_list(db, &filter, &sessions, &count), 0);
		ASSERT_EQ_INT((int)count, 1);
		ASSERT_TRUE(strcmp(sessions[0].session_id, "last-3") == 0);
		sessd_db_sessions_free(sessions);
	}
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_lastlog_read_model(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_lastlog_info_t *rows = NULL;
	size_t                       count = 0;
	struct sessd_event_t         event;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	event = make_login("log-1", "alice", 100, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	event = make_login("log-2", "bob", 200, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);

	ASSERT_EQ_INT(sessd_db_lastlog_list(db, "alice", &rows, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_TRUE(strcmp(rows[0].user, "alice") == 0);
	ASSERT_TRUE(rows[0].last_login_us == 100);
	ASSERT_TRUE(strcmp(rows[0].tty, "pts/1") == 0);
	sessd_db_lastlogs_free(rows);

	ASSERT_EQ_INT(sessd_db_lastlog_list(db, NULL, &rows, &count), 0);
	ASSERT_EQ_INT((int)count, 2);
	ASSERT_TRUE(strcmp(rows[0].user, "bob") == 0);
	ASSERT_TRUE(strcmp(rows[1].user, "alice") == 0);
	sessd_db_lastlogs_free(rows);

	ASSERT_EQ_INT(sessd_db_lastlog_list(db, "missing", &rows, &count), 0);
	ASSERT_EQ_INT((int)count, 0);
	ASSERT_TRUE(rows == NULL);
	sessd_db_lastlogs_free(rows);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_prune_keeps_lastlog(void)
{
	struct sessd_db       *db = NULL;
	struct sessd_event_t   event;
	struct sessd_lastlog_t lastlog;
	char                   id[SESSD_UUID_STR_LEN];
	int64_t                deleted = 0;
	int                    index;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	event = make_login("keep", "keeper", 50000, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	for (index = 0; index < 15000; ++index) {
		ASSERT_EQ_INT(sessd_uuid_v7(id), 0);
		event = make_login(id, "prune", (int64_t)index + 1, SESSD_EVENT_ABORTED);
		ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	}

	ASSERT_EQ_INT(sessd_db_prune_before(db, 20000, &deleted), 0);
	ASSERT_TRUE(deleted == 10000);
	ASSERT_EQ_INT(sessd_db_prune_before(db, 20000, &deleted), 0);
	ASSERT_TRUE(deleted == 5000);
	ASSERT_EQ_INT(sessd_db_prune_before(db, 20000, &deleted), 0);
	ASSERT_TRUE(deleted == 0);
	ASSERT_EQ_INT(sessd_db_lastlog_get(db, "keeper", &lastlog), 0);
	ASSERT_TRUE(lastlog.last_timestamp_us == 50000);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_open_and_prepare_failures(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_db_event_counts counts;
	char                         path[] = "/tmp/sessd-db-corrupt-XXXXXX";
	int                          fd;

	ASSERT_EQ_INT(sessd_db_open("/proc/sessd-no-such-dir/history.db", &db), -EIO);
	ASSERT_TRUE(db == NULL);

	fd = mkstemp(path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_TRUE(write(fd, "not a database", 14U) == 14);
	ASSERT_EQ_INT(close(fd), 0);
	ASSERT_EQ_INT(sessd_db_open_readonly(path, &db), 0);
	ASSERT_EQ_INT(sessd_db_event_counts(db, &counts), -EIO);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_write_to_readonly_database(void)
{
	struct sessd_db     *db = NULL;
	struct sessd_event_t event;
	char                 path[] = "/tmp/sessd-db-readonly-XXXXXX";
	int                  fd;

	fd = mkstemp(path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(close(fd), 0);
	ASSERT_EQ_INT(sessd_db_open(path, &db), 0);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	ASSERT_EQ_INT(sessd_db_open_readonly(path, &db), 0);
	{
		int query_only = 0;
		int trusted = -1;

		ASSERT_EQ_INT(raw_query_int(db, "PRAGMA query_only", &query_only), 0);
		ASSERT_EQ_INT(query_only, 1);
		ASSERT_EQ_INT(raw_query_int(db, "PRAGMA trusted_schema", &trusted), 0);
		ASSERT_EQ_INT(trusted, 0);
	}
	event = make_login("readonly-1", "alice", 1000, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EIO);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_text_length_validation(void)
{
	struct sessd_db     *db = NULL;
	struct sessd_event_t event;
	char                 long_user[SESSD_MAX_USER_LEN + 44U];

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	for (size_t index = 0; index < sizeof(long_user) - 1U; ++index) {
		long_user[index] = 'a';
	}
	long_user[sizeof(long_user) - 1U] = '\0';

	event = make_login("long-1", long_user, 1000, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_inspection_helpers(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_db_event_counts counts;
	struct sessd_lastlog_info_t  entry = { 0 };
	struct sessd_lastlog_info_t *lastlogs = NULL;
	struct sessd_lastlog_t       lastlog;
	struct sessd_event_t         event;
	char                         oldest_boot[SESSD_MAX_BOOT_ID_LEN];
	char                         newest_boot[SESSD_MAX_BOOT_ID_LEN];
	char                         message[256];
	int64_t                      oldest_us = 0;
	int64_t                      newest_us = 0;
	int64_t                      lastlog_count = 0;
	size_t                       lastlog_rows = 0;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	event = make_login("inspect-1", "alice", 1000, SESSD_EVENT_CONFIRMED);
	event.boot_id = "boot-a";
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	event = make_login("inspect-2", "bob", 2000, SESSD_EVENT_PENDING);
	event.boot_id = "boot-b";
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	event = make_login("inspect-3", "carol", 3000, SESSD_EVENT_CONFIRMED);
	event.boot_id = "boot-b";
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	ASSERT_EQ_INT(sessd_db_event_close(db, "inspect-3", 3500), 0);
	event = make_login("inspect-4", "dave", 4000, SESSD_EVENT_ABORTED);
	event.boot_id = "boot-c";
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);

	ASSERT_EQ_INT(sessd_db_event_counts(db, &counts), 0);
	ASSERT_EQ_INT((int)counts.total, 4);
	ASSERT_EQ_INT((int)counts.confirmed, 1);
	ASSERT_EQ_INT((int)counts.pending, 1);
	ASSERT_EQ_INT((int)counts.closed, 1);
	ASSERT_EQ_INT((int)counts.aborted, 1);
	ASSERT_EQ_INT(sessd_db_event_counts(NULL, &counts), -EINVAL);
	ASSERT_EQ_INT(sessd_db_event_counts(db, NULL), -EINVAL);

	ASSERT_EQ_INT(sessd_db_event_time_bounds(db, &oldest_us, &newest_us), 0);
	ASSERT_TRUE(oldest_us == 1000 && newest_us == 4000);
	ASSERT_EQ_INT(sessd_db_event_time_bounds(NULL, &oldest_us, &newest_us), -EINVAL);
	ASSERT_EQ_INT(sessd_db_event_time_bounds(db, NULL, &newest_us), -EINVAL);
	ASSERT_EQ_INT(sessd_db_event_time_bounds(db, &oldest_us, NULL), -EINVAL);

	ASSERT_EQ_INT(sessd_db_lastlog_count(db, &lastlog_count), 0);
	ASSERT_TRUE(lastlog_count == 2);
	ASSERT_EQ_INT(sessd_db_lastlog_count(NULL, &lastlog_count), -EINVAL);
	ASSERT_EQ_INT(sessd_db_lastlog_count(db, NULL), -EINVAL);

	ASSERT_EQ_INT(sessd_db_boot_ids(db, oldest_boot, sizeof(oldest_boot), newest_boot,
	                                sizeof(newest_boot)),
	              0);
	ASSERT_TRUE(strcmp(oldest_boot, "boot-a") == 0);
	ASSERT_TRUE(strcmp(newest_boot, "boot-c") == 0);
	ASSERT_EQ_INT(sessd_db_boot_ids(NULL, oldest_boot, sizeof(oldest_boot), newest_boot,
	                                sizeof(newest_boot)),
	              -EINVAL);
	ASSERT_EQ_INT(
		sessd_db_boot_ids(db, NULL, sizeof(oldest_boot), newest_boot, sizeof(newest_boot)),
		-EINVAL);
	ASSERT_EQ_INT(
		sessd_db_boot_ids(db, oldest_boot, sizeof(oldest_boot), NULL, sizeof(newest_boot)),
		-EINVAL);

	ASSERT_EQ_INT(sessd_db_quick_check(db, message, sizeof(message)), 0);
	ASSERT_TRUE(strcmp(message, "ok") == 0);
	ASSERT_EQ_INT(sessd_db_quick_check(NULL, message, sizeof(message)), -EINVAL);
	ASSERT_EQ_INT(sessd_db_quick_check(db, NULL, sizeof(message)), -EINVAL);
	ASSERT_EQ_INT(sessd_db_quick_check(db, message, 0), -EINVAL);

	entry.user[0] = 'a';
	entry.user[1] = '\0';
	entry.last_login_us = 5000;
	entry.tty[0] = 'p';
	entry.tty[1] = '\0';
	entry.host[0] = 'h';
	entry.host[1] = '\0';
	entry.service[0] = 's';
	entry.service[1] = '\0';
	(void)snprintf(entry.source_ip, sizeof(entry.source_ip), "198.51.100.7");
	ASSERT_EQ_INT(sessd_db_lastlog_upsert(db, &entry), 0);
	ASSERT_EQ_INT(sessd_db_lastlog_get(db, "a", &lastlog), 0);
	ASSERT_TRUE(lastlog.last_timestamp_us == 5000);
	ASSERT_TRUE(strcmp(lastlog.last_source_ip, "198.51.100.7") == 0);
	entry.last_login_us = 4000;
	(void)snprintf(entry.source_ip, sizeof(entry.source_ip), "198.51.100.99");
	ASSERT_EQ_INT(sessd_db_lastlog_upsert(db, &entry), 0);
	ASSERT_EQ_INT(sessd_db_lastlog_get(db, "a", &lastlog), 0);
	ASSERT_TRUE(lastlog.last_timestamp_us == 5000);
	ASSERT_TRUE(strcmp(lastlog.last_source_ip, "198.51.100.7") == 0);

	entry.last_login_us = 6000;
	(void)snprintf(entry.source_ip, sizeof(entry.source_ip), "198.51.100.8");
	ASSERT_EQ_INT(sessd_db_lastlog_upsert(db, &entry), 0);
	ASSERT_EQ_INT(sessd_db_lastlog_get(db, "a", &lastlog), 0);
	ASSERT_TRUE(lastlog.last_timestamp_us == 6000);
	ASSERT_TRUE(strcmp(lastlog.last_source_ip, "198.51.100.8") == 0);
	ASSERT_EQ_INT(sessd_db_lastlog_list(db, "a", &lastlogs, &lastlog_rows), 0);
	ASSERT_EQ_INT((int)lastlog_rows, 1);
	ASSERT_TRUE(strcmp(lastlogs[0].source_ip, "198.51.100.8") == 0);
	sessd_db_lastlogs_free(lastlogs);

	ASSERT_EQ_INT(sessd_db_lastlog_upsert(NULL, &entry), -EINVAL);
	ASSERT_EQ_INT(sessd_db_lastlog_upsert(db, NULL), -EINVAL);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_readonly_open_guards(void)
{
	struct sessd_db *db = NULL;
	char             long_path[SESSD_MAX_PATH_LEN + 1U];

	for (size_t index = 0; index < sizeof(long_path) - 1U; ++index) {
		long_path[index] = 'a';
	}
	long_path[sizeof(long_path) - 1U] = '\0';
	ASSERT_EQ_INT(sessd_db_open_readonly(NULL, &db), -EINVAL);
	ASSERT_EQ_INT(sessd_db_open_readonly(":memory:", NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_open_readonly(long_path, &db), -ENAMETOOLONG);
	ASSERT_EQ_INT(sessd_db_open_readonly("/tmp/sessd-no-such-readonly-db", &db), -ENOENT);
	return 0;
}

static int
test_close_and_lookup_helpers(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_event_t         event;
	struct sessd_event_lookup_t  lookup;
	struct sessd_open_session_t *open = NULL;
	size_t                       open_count = 0;
	int64_t                      closed = 0;
	int64_t                      login_us = 0;
	struct sessd_session_t      *active = NULL;
	size_t                       active_count = 0;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	event = make_login("helper-1", "alice", 1000, SESSD_EVENT_CONFIRMED);
	event.boot_id = "boot-a";
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);

	ASSERT_EQ_INT(sessd_db_session_list_open(db, &open, &open_count), 0);
	ASSERT_EQ_INT((int)open_count, 1);
	ASSERT_TRUE(strcmp(open[0].session_id, "helper-1") == 0);
	sessd_db_open_sessions_free(open);
	ASSERT_EQ_INT(sessd_db_session_list_open(NULL, &open, &open_count), -EINVAL);
	ASSERT_EQ_INT(sessd_db_session_list_open(db, NULL, &open_count), -EINVAL);
	ASSERT_EQ_INT(sessd_db_session_list_open(db, &open, NULL), -EINVAL);

	ASSERT_EQ_INT(sessd_db_session_login_time(db, "helper-1", &login_us), 0);
	ASSERT_TRUE(login_us == 1000);
	ASSERT_EQ_INT(sessd_db_session_login_time(db, "missing", &login_us), -ENOENT);
	ASSERT_EQ_INT(sessd_db_session_login_time(NULL, "helper-1", &login_us), -EINVAL);
	ASSERT_EQ_INT(sessd_db_session_login_time(db, NULL, &login_us), -EINVAL);
	ASSERT_EQ_INT(sessd_db_session_login_time(db, "helper-1", NULL), -EINVAL);

	ASSERT_EQ_INT(sessd_db_event_find_by_event_id(db, "helper-1", &lookup), 0);
	ASSERT_TRUE(strcmp(lookup.session_id, "helper-1") == 0);
	ASSERT_EQ_INT(sessd_db_event_find_by_event_id(db, "missing", &lookup), -ENOENT);
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(db, "missing", &lookup), -ENOENT);
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(NULL, "helper-1", &lookup), -EINVAL);

	ASSERT_EQ_INT(sessd_db_session_list_active(db, &active, &active_count), 0);
	ASSERT_EQ_INT((int)active_count, 1);
	ASSERT_TRUE(active[0].pid == 1234);
	ASSERT_TRUE(active[0].pid_start_ticks == 5678);
	sessd_db_sessions_free(active);
	ASSERT_EQ_INT(sessd_db_session_close_by_pid(db, 0, 0, false, &closed), 0);
	ASSERT_TRUE(closed == 0);
	ASSERT_EQ_INT(sessd_db_session_close_by_pid(db, 1234, 5678, true, &closed), 0);
	ASSERT_TRUE(closed == 1);
	ASSERT_EQ_INT(sessd_db_session_close_by_pid(db, 1234, 5678, false, NULL), 0);

	event = make_login("helper-2", "bob", 2000, SESSD_EVENT_CONFIRMED);
	event.pid = 2222;
	event.pid_start_ticks = 8888;
	event.boot_id = "boot-old";
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	ASSERT_EQ_INT(sessd_db_session_list_open(db, &open, &open_count), 0);
	ASSERT_EQ_INT((int)open_count, 1);
	ASSERT_TRUE(strcmp(open[0].boot_id, "boot-old") == 0);
	sessd_db_open_sessions_free(open);
	ASSERT_EQ_INT(sessd_db_session_close_boot_mismatch(db, NULL, &closed), 0);
	ASSERT_EQ_INT(sessd_db_session_close_boot_mismatch(db, "", &closed), 0);
	ASSERT_EQ_INT(sessd_db_session_close_boot_mismatch(db, "boot-new", &closed), 0);
	ASSERT_EQ_INT(sessd_db_session_list_open(db, &open, &open_count), 0);
	ASSERT_TRUE(open_count == 0);
	sessd_db_open_sessions_free(open);
	(void)closed;
	ASSERT_EQ_INT(sessd_db_session_close_boot_mismatch(db, "boot-new", NULL), 0);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_empty_and_limit_queries(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_db_event_counts counts;
	struct sessd_session_t      *sessions = NULL;
	struct sessd_open_session_t *open = NULL;
	struct sessd_lastlog_info_t *lastlogs = NULL;
	struct sessd_event_t         event;
	char                         oldest_boot[SESSD_MAX_BOOT_ID_LEN];
	char                         newest_boot[SESSD_MAX_BOOT_ID_LEN];
	char                         message[64];
	int64_t                      oldest_us = -1;
	int64_t                      newest_us = -1;
	int64_t                      count = 0;
	size_t                       rows = 0;
	int64_t                      deleted = 0;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_db_event_counts(db, &counts), 0);
	ASSERT_EQ_INT((int)counts.total, 0);
	ASSERT_EQ_INT(sessd_db_event_time_bounds(db, &oldest_us, &newest_us), 0);
	ASSERT_TRUE(oldest_us == 0 && newest_us == 0);
	ASSERT_EQ_INT(sessd_db_lastlog_count(db, &count), 0);
	ASSERT_TRUE(count == 0);
	ASSERT_EQ_INT(sessd_db_boot_ids(db, oldest_boot, sizeof(oldest_boot), newest_boot,
	                                sizeof(newest_boot)),
	              0);
	ASSERT_TRUE(oldest_boot[0] == '\0' && newest_boot[0] == '\0');
	ASSERT_EQ_INT(sessd_db_session_list_active(db, &sessions, &rows), 0);
	ASSERT_EQ_INT((int)rows, 0);
	sessd_db_sessions_free(sessions);
	ASSERT_EQ_INT(sessd_db_session_list_open(db, &open, &rows), 0);
	ASSERT_EQ_INT((int)rows, 0);
	sessd_db_open_sessions_free(open);
	ASSERT_EQ_INT(sessd_db_lastlog_list(db, NULL, &lastlogs, &rows), 0);
	ASSERT_EQ_INT((int)rows, 0);
	sessd_db_lastlogs_free(lastlogs);
	ASSERT_EQ_INT(sessd_db_lastlog_list(db, "missing", &lastlogs, &rows), 0);
	ASSERT_EQ_INT((int)rows, 0);
	sessd_db_lastlogs_free(lastlogs);
	ASSERT_EQ_INT(sessd_db_quick_check(db, message, sizeof(message)), 0);
	ASSERT_TRUE(strcmp(message, "ok") == 0);
	ASSERT_EQ_INT(sessd_db_prune_before(db, 0, NULL), 0);

	for (int index = 0; index < 20; ++index) {
		char id[32];

		for (size_t position = 0; position < sizeof(id); ++position) {
			id[position] = '\0';
		}
		id[0] = 'e';
		id[1] = (char)('a' + index / 10);
		id[2] = (char)('0' + index % 10);
		event = make_login(id, "alice", 1000 + index, SESSD_EVENT_CONFIRMED);
		ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	}
	ASSERT_EQ_INT(list_sessions(db, NULL, 0, 0, 0, &sessions, &rows), 0);
	ASSERT_EQ_INT((int)rows, 10);
	sessd_db_sessions_free(sessions);
	ASSERT_EQ_INT(list_sessions(db, NULL, 5000, 0, 0, &sessions, &rows), 0);
	ASSERT_EQ_INT((int)rows, 20);
	sessd_db_sessions_free(sessions);
	ASSERT_EQ_INT(sessd_db_event_abort_expired(db, 0, NULL), 0);
	ASSERT_EQ_INT(sessd_db_prune_before(db, 0, &deleted), 0);
	ASSERT_EQ_INT((int)deleted, 0);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_validation_and_readonly_errors(void)
{
	struct sessd_db            *db = NULL;
	struct sessd_event_t        event;
	struct sessd_lastlog_info_t lastlog = { 0 };
	char                        long_text[300];
	char                        path[] = "/tmp/sessd-db-errors-XXXXXX";
	int                         fd;

	for (size_t index = 0; index < sizeof(long_text) - 1U; ++index) {
		long_text[index] = 'x';
	}
	long_text[sizeof(long_text) - 1U] = '\0';

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	event = make_login("valid", "alice", 1000, SESSD_EVENT_CONFIRMED);
	event.user = NULL;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	event = make_login("valid", "alice", 1000, SESSD_EVENT_CONFIRMED);
	event.event_id = long_text;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	event = make_login("valid", "alice", 1000, SESSD_EVENT_CONFIRMED);
	event.session_id = long_text;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	event = make_login("valid", "alice", 1000, SESSD_EVENT_CONFIRMED);
	event.user = long_text;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	event = make_login("valid", "alice", 1000, SESSD_EVENT_CONFIRMED);
	event.tty = long_text;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	event = make_login("valid", "alice", 1000, SESSD_EVENT_CONFIRMED);
	event.host = long_text;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	event = make_login("valid", "alice", 1000, SESSD_EVENT_CONFIRMED);
	event.service = long_text;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	event = make_login("valid", "alice", 1000, SESSD_EVENT_CONFIRMED);
	event.source_ip = long_text;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	event = make_login("valid", "alice", 1000, SESSD_EVENT_CONFIRMED);
	event.container = long_text;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	event = make_login("valid", "alice", 1000, SESSD_EVENT_CONFIRMED);
	event.boot_id = long_text;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);

	lastlog.user[0] = 'a';
	lastlog.user[1] = '\0';
	lastlog.last_login_us = 1000;
	ASSERT_EQ_INT(sessd_db_lastlog_upsert(db, &lastlog), 0);
	ASSERT_EQ_INT(sessd_db_lastlog_upsert(db, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_event_find_by_event_id(NULL, "x", NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(db, NULL, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_schema_version(NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_session_list_active(NULL, NULL, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_session_list_open(NULL, NULL, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_session_list(NULL, NULL, NULL, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_lastlog_list(NULL, NULL, NULL, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_prune_before(NULL, 0, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_event_time_bounds(NULL, NULL, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_event_counts(NULL, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_lastlog_count(NULL, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_boot_ids(NULL, NULL, 0, NULL, 0), -EINVAL);
	ASSERT_EQ_INT(sessd_db_quick_check(NULL, NULL, 0), -EINVAL);
	ASSERT_EQ_INT(sessd_db_event_abort_expired(NULL, 0, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_session_close_by_pid(NULL, 0, 0, false, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_session_close_boot_mismatch(NULL, NULL, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_close(db), 0);

	fd = mkstemp(path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(close(fd), 0);
	ASSERT_EQ_INT(sessd_db_open(path, &db), 0);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	ASSERT_EQ_INT(sessd_db_open_readonly(path, &db), 0);
	ASSERT_EQ_INT(sessd_db_event_confirm(db, "missing"), -EIO);
	ASSERT_EQ_INT(sessd_db_event_close(db, "missing", 1000), -EIO);
	ASSERT_EQ_INT(sessd_db_event_abort_expired(db, 2000, NULL), -EIO);
	ASSERT_EQ_INT(sessd_db_lastlog_upsert(db, &lastlog), -EIO);
	ASSERT_EQ_INT(sessd_db_session_close_by_pid(db, 1, 0, false, NULL), -EIO);
	ASSERT_EQ_INT(sessd_db_take_last_error(db), SESSD_DB_DEGRADED_READONLY);
	ASSERT_EQ_INT(sessd_db_session_close_boot_mismatch(db, "boot", NULL), -EIO);
	ASSERT_EQ_INT(sessd_db_take_last_error(db), SESSD_DB_DEGRADED_READONLY);
	ASSERT_EQ_INT(sessd_db_prune_before(db, 0, NULL), -EIO);
	ASSERT_EQ_INT(sessd_db_take_last_error(db), SESSD_DB_DEGRADED_READONLY);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_reject_newer_schema(void)
{
	char             path[] = "/tmp/sessd-schema-newer-XXXXXX";
	struct sessd_db *db = NULL;
	sqlite3         *handle = NULL;
	sqlite3_stmt    *statement = NULL;
	int              fd;
	int              version = 0;

	fd = mkstemp(path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(close(fd), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	ASSERT_EQ_INT(sessd_db_open(path, &db), 0);
	ASSERT_EQ_INT(sessd_db_close(db), 0);

	ASSERT_EQ_INT(sqlite3_open(path, &handle), SQLITE_OK);
	ASSERT_EQ_INT(sqlite3_exec(handle, "PRAGMA user_version = 4", NULL, NULL, NULL), SQLITE_OK);
	ASSERT_EQ_INT(sqlite3_close(handle), SQLITE_OK);

	ASSERT_EQ_INT(sessd_db_open(path, &db), -ENOTSUP);
	ASSERT_TRUE(db == NULL);

	ASSERT_EQ_INT(sqlite3_open_v2(path, &handle, SQLITE_OPEN_READONLY, NULL), SQLITE_OK);
	ASSERT_EQ_INT(sqlite3_prepare_v2(handle, "PRAGMA user_version", -1, &statement, NULL),
	              SQLITE_OK);
	ASSERT_EQ_INT(sqlite3_step(statement), SQLITE_ROW);
	version = sqlite3_column_int(statement, 0);
	ASSERT_TRUE(version == 4);
	(void)sqlite3_finalize(statement);
	ASSERT_EQ_INT(sqlite3_close(handle), SQLITE_OK);
	(void)unlink(path);
	return 0;
}

static int
test_invalid_arguments(void)
{
	struct sessd_db       *db = NULL;
	struct sessd_event_t   event = { 0 };
	struct sessd_lastlog_t lastlog;

	ASSERT_EQ_INT(sessd_db_open(NULL, &db), -EINVAL);
	ASSERT_EQ_INT(sessd_db_open(":memory:", NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_close(NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_event_insert(NULL, &event, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_event_confirm(NULL, "x"), -EINVAL);
	ASSERT_EQ_INT(sessd_db_event_close(NULL, "x", 0), -EINVAL);
	ASSERT_EQ_INT(sessd_db_lastlog_get(NULL, "x", &lastlog), -EINVAL);
	ASSERT_EQ_INT(sessd_db_session_list_open(NULL, NULL, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_session_close_by_pid(NULL, 1, 0, false, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_session_close_boot_mismatch(NULL, "boot", NULL), -EINVAL);
	return 0;
}

static int
test_session_list_golden(void)
{
	static const char expected_sql[] =
		"SELECT session_id, event_id, user, tty, host, service, timestamp_us, "
		"logout_us, status, type, pid, pid_start_ticks, container FROM events "
		"WHERE type IN (1, 3) AND status IN (1, 2)";
	static const char *const all_expected[] = { "session-c", "session-b", "session-a" };
	static const char *const alice_expected[] = { "session-c", "session-a" };
	static const char *const window_expected[] = { "session-b" };
	struct sessd_db         *db = NULL;
	struct sessd_session_t  *rows = NULL;
	size_t                   count = 0;
	struct sessd_event_t     event;

	ASSERT_TRUE(strcmp(sessd_db_session_list_sql(), expected_sql) == 0);
	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);

	event = make_login("session-a", "alice", 1000, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	event = make_login("session-b", "bob", 2000, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	event = make_login("session-c", "alice", 3000, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	ASSERT_EQ_INT(sessd_db_event_close(db, "session-c", 3500), 0);
	event = make_login("session-pending", "alice", 4000, SESSD_EVENT_PENDING);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);

	ASSERT_EQ_INT(list_sessions(db, NULL, 10, 0, INT64_MAX, &rows, &count), 0);
	ASSERT_EQ_INT((int)count, 3);
	for (size_t index = 0; index < count; ++index) {
		ASSERT_TRUE(strcmp(rows[index].session_id, all_expected[index]) == 0);
	}
	sessd_db_sessions_free(rows);

	ASSERT_EQ_INT(list_sessions(db, "alice", 10, 0, INT64_MAX, &rows, &count), 0);
	ASSERT_EQ_INT((int)count, 2);
	for (size_t index = 0; index < count; ++index) {
		ASSERT_TRUE(strcmp(rows[index].session_id, alice_expected[index]) == 0);
	}
	sessd_db_sessions_free(rows);

	ASSERT_EQ_INT(list_sessions(db, NULL, 5, 1500, 2500, &rows, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_TRUE(strcmp(rows[0].session_id, window_expected[0]) == 0);
	sessd_db_sessions_free(rows);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_bulk_import(void)
{
	struct sessd_db       *db = NULL;
	struct sessd_event_t   event;
	struct sessd_lastlog_t lastlog;

	ASSERT_EQ_INT(sessd_db_begin_bulk_import(NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_end_bulk_import(NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_db_begin(db), 0);
	ASSERT_EQ_INT(sessd_db_begin_bulk_import(db), 0);
	event = make_login("bulk-a1", "alice", 100, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	event = make_login("bulk-a2", "alice", 200, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	event = make_login("bulk-b1", "bob", 150, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	ASSERT_EQ_INT(sessd_db_end_bulk_import(db), 0);
	ASSERT_EQ_INT(sessd_db_commit(db), 0);
	ASSERT_EQ_INT(sessd_db_lastlog_get(db, "alice", &lastlog), 0);
	ASSERT_TRUE(lastlog.last_timestamp_us == 200);
	ASSERT_EQ_INT(sessd_db_lastlog_get(db, "bob", &lastlog), 0);
	ASSERT_TRUE(lastlog.last_timestamp_us == 150);

	event = make_login("bulk-a3", "alice", 300, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	ASSERT_EQ_INT(sessd_db_lastlog_get(db, "alice", &lastlog), 0);
	ASSERT_TRUE(lastlog.last_timestamp_us == 300);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_bulk_import_rollback(void)
{
	struct sessd_db            *db = NULL;
	struct sessd_event_t        event;
	struct sessd_event_lookup_t lookup;
	struct sessd_lastlog_t      lastlog;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_db_begin(db), 0);
	ASSERT_EQ_INT(sessd_db_begin_bulk_import(db), 0);
	event = make_login("bulk-rollback", "alice", 100, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);

	/* Fail the third CREATE INDEX so the import dies half-finished. The caller
	 * own the surrounding transaction and must roll it back; end_bulk_import
	 * does not clean up after itself on this path. */
	g_exec_fail_after = 2;
	ASSERT_EQ_INT(sessd_db_end_bulk_import(db), -EIO);
	g_exec_fail_after = -1;
	ASSERT_EQ_INT(sessd_db_rollback(db), 0);

	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(db, "bulk-rollback", &lookup), -ENOENT);
	/* Rollback restored the dropped triggers, so a later login updates lastlog. */
	event = make_login("after-rollback", "alice", 200, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	ASSERT_EQ_INT(sessd_db_lastlog_get(db, "alice", &lastlog), 0);
	ASSERT_TRUE(lastlog.last_timestamp_us == 200);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_transactions(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_event_t         event;
	struct sessd_db_event_counts counts;

	ASSERT_EQ_INT(sessd_db_begin(NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_commit(NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_rollback(NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_begin_bulk_import(NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_end_bulk_import(NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_db_begin(db), 0);
	event = make_login("tx-rollback", "alice", 100, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	ASSERT_EQ_INT(sessd_db_rollback(db), 0);
	ASSERT_EQ_INT(sessd_db_event_counts(db, &counts), 0);
	ASSERT_EQ_INT((int)counts.total, 0);

	ASSERT_EQ_INT(sessd_db_begin(db), 0);
	event = make_login("tx-commit", "alice", 200, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	ASSERT_EQ_INT(sessd_db_commit(db), 0);
	ASSERT_EQ_INT(sessd_db_event_counts(db, &counts), 0);
	ASSERT_EQ_INT((int)counts.total, 1);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_degraded_reason_names(void)
{
	ASSERT_TRUE(strcmp(sessd_db_degraded_reason_name(SESSD_DB_DEGRADED_NONE), "none") == 0);
	ASSERT_TRUE(strcmp(sessd_db_degraded_reason_name(SESSD_DB_DEGRADED_CORRUPTION),
	                   "corruption") == 0);
	ASSERT_TRUE(strcmp(sessd_db_degraded_reason_name(SESSD_DB_DEGRADED_DISK_FULL),
	                   "disk_full") == 0);
	ASSERT_TRUE(strcmp(sessd_db_degraded_reason_name(SESSD_DB_DEGRADED_IO_ERROR), "io_error") ==
	            0);
	ASSERT_TRUE(strcmp(sessd_db_degraded_reason_name(SESSD_DB_DEGRADED_READONLY), "readonly") ==
	            0);
	ASSERT_TRUE(strcmp(sessd_db_degraded_reason_name(SESSD_DB_DEGRADED_BUSY), "busy") == 0);
	return 0;
}

static int
test_take_last_error(void)
{
	char                 path[] = "/tmp/sessd-last-error-XXXXXX";
	struct sessd_db     *writer = NULL;
	struct sessd_db     *reader = NULL;
	struct sessd_event_t event;
	int                  fd;

	ASSERT_EQ_INT(sessd_db_take_last_error(NULL), SESSD_DB_DEGRADED_NONE);

	fd = mkstemp(path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(close(fd), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	ASSERT_EQ_INT(sessd_db_open(path, &writer), 0);
	ASSERT_EQ_INT(sessd_db_take_last_error(writer), SESSD_DB_DEGRADED_NONE);
	ASSERT_EQ_INT(sessd_db_close(writer), 0);
	ASSERT_EQ_INT(sessd_db_open_readonly(path, &reader), 0);

	event = make_login("readonly-event", "alice", 1000, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(reader, &event, NULL), -EIO);
	ASSERT_EQ_INT(sessd_db_take_last_error(reader), SESSD_DB_DEGRADED_READONLY);
	ASSERT_EQ_INT(sessd_db_take_last_error(reader), SESSD_DB_DEGRADED_NONE);
	ASSERT_EQ_INT(sessd_db_close(reader), 0);
	(void)unlink(path);
	return 0;
}

static int
test_quick_check_limited(void)
{
	char             path[] = "/tmp/sessd-quick-check-XXXXXX";
	struct sessd_db *db = NULL;
	char             message[256];
	int              fd;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_db_quick_check_limited(db, 1, 50, message, sizeof(message)), 0);
	ASSERT_TRUE(strcmp(message, "ok") == 0);
	ASSERT_EQ_INT(sessd_db_quick_check_limited(db, 0, 50, message, sizeof(message)), 0);
	ASSERT_EQ_INT(sessd_db_quick_check_limited(db, 1, 0, message, sizeof(message)), 0);
	ASSERT_EQ_INT(sessd_db_quick_check_limited(NULL, 1, 50, message, sizeof(message)), -EINVAL);
	ASSERT_EQ_INT(sessd_db_quick_check_limited(db, 1, 50, NULL, sizeof(message)), -EINVAL);
	ASSERT_EQ_INT(sessd_db_quick_check_limited(db, 1, 50, message, 0), -EINVAL);
	ASSERT_EQ_INT(sessd_db_close(db), 0);

	fd = mkstemp(path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(close(fd), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	ASSERT_EQ_INT(sessd_db_open(path, &db), 0);
	for (int index = 0; index < 50; ++index) {
		char id[32];

		(void)snprintf(id, sizeof(id), "qc-%d", index);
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
	{
		unsigned char junk[4096];
		int           corrupt_fd;

		for (size_t index = 0; index < sizeof(junk); ++index) {
			junk[index] = 0xffU;
		}
		corrupt_fd = open(path, O_RDWR);
		ASSERT_TRUE(corrupt_fd >= 0);
		ASSERT_TRUE(lseek(corrupt_fd, 4096, SEEK_SET) == 4096);
		ASSERT_TRUE(write(corrupt_fd, junk, sizeof(junk)) == (ssize_t)sizeof(junk));
		ASSERT_EQ_INT(close(corrupt_fd), 0);
	}
	ASSERT_EQ_INT(sessd_db_open_readonly(path, &db), 0);
	ASSERT_EQ_INT(sessd_db_quick_check_limited(db, 1, 50, message, sizeof(message)), 1);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	(void)unlink(path);
	return 0;
}

static int
test_quick_check_limited_timeout(void)
{
	char             path[] = "/tmp/sessd-quick-timeout-XXXXXX";
	struct sessd_db *db = NULL;
	sqlite3         *raw = NULL;
	char             message[256];
	int              fd;

	fd = mkstemp(path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(close(fd), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	ASSERT_EQ_INT(sessd_db_open(path, &db), 0);
	ASSERT_EQ_INT(sessd_db_close(db), 0);

	ASSERT_EQ_INT(sqlite3_open(path, &raw), SQLITE_OK);
	{
		int rc = sqlite3_exec(
			raw,
			"WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c "
			"WHERE x < 200000) "
			"INSERT INTO events (event_id, session_id, timestamp_us, type, "
			"status, user, created_us) "
			"SELECT 'e' || x, 's' || x, x, 1, 1, 'alice', x FROM c;",
			NULL, NULL, NULL);

		ASSERT_EQ_INT(rc, SQLITE_OK);
	}
	ASSERT_EQ_INT(sqlite3_close(raw), SQLITE_OK);

	ASSERT_EQ_INT(sessd_db_open(path, &db), 0);
	{
		int rc = sessd_db_quick_check_limited(db, 0, 1, message, sizeof(message));

		ASSERT_EQ_INT(rc, -ETIMEDOUT);
	}
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	(void)unlink(path);
	return 0;
}

static int
test_container_read_model(void)
{
	static const char container[] =
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
	struct sessd_db        *db = NULL;
	struct sessd_session_t *rows = NULL;
	size_t                  count = 0;
	struct sessd_event_t    event;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	event = make_login("container-1", "alice", 1000, SESSD_EVENT_CONFIRMED);
	event.container = container;
	event.pid = 700;
	event.pid_start_ticks = 701;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);

	ASSERT_EQ_INT(sessd_db_session_list_active(db, &rows, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_TRUE(strcmp(rows[0].container, container) == 0);
	ASSERT_EQ_INT((int)rows[0].pid, 700);
	ASSERT_TRUE(rows[0].pid_start_ticks == 701);
	sessd_db_sessions_free(rows);

	ASSERT_EQ_INT(list_sessions(db, "alice", 0, 0, 0, &rows, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_TRUE(strcmp(rows[0].container, container) == 0);
	sessd_db_sessions_free(rows);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static struct sessd_event_t
make_failed(const char *event_id, const char *user, int64_t timestamp_us)
{
	struct sessd_event_t event = make_login(event_id, user, timestamp_us, SESSD_EVENT_CLOSED);

	event.type = SESSD_EVENT_FAILED;
	event.logout_us = timestamp_us;
	return event;
}

static int
test_validation_with_database(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_event_t         event = make_login("valid", "alice", 1, SESSD_EVENT_CONFIRMED);
	struct sessd_lastlog_t       lastlog;
	struct sessd_lastlog_info_t  entry = { 0 };
	struct sessd_event_lookup_t  lookup;
	struct sessd_session_t      *sessions = NULL;
	struct sessd_failed_t       *faileds = NULL;
	struct sessd_lastlog_info_t *lastlogs = NULL;
	size_t                       count = 0;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);

	ASSERT_EQ_INT(sessd_db_event_insert(db, NULL, NULL), -EINVAL);
	event.event_id = NULL;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	event = make_login("valid", "alice", 1, SESSD_EVENT_CONFIRMED);
	event.session_id = NULL;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	event = make_login("valid", "alice", 1, SESSD_EVENT_CONFIRMED);
	event.user = NULL;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	event = make_login("", "alice", 1, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	event = make_login("valid", "alice", 1, SESSD_EVENT_CONFIRMED);
	event.session_id = "";
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	event = make_login("valid", "", 1, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	event = make_login("valid", "alice", 1, SESSD_EVENT_CONFIRMED);
	event.user = "";
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	event = make_login("valid", "alice", 1, SESSD_EVENT_CONFIRMED);
	event.type = SESSD_EVENT_NONE;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	// NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange): deliberately exercises the last validation branch.
	event.type = (enum sessd_event_type)99;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	event = make_login("valid", "alice", 1, SESSD_EVENT_CONFIRMED);
	// NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange): deliberately exercises the high status bound.
	event.status = (enum sessd_event_status)99;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	// NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange): deliberately exercises the low status bound.
	event.status = (enum sessd_event_status) - 1;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	event = make_login("valid", "alice", 1, SESSD_EVENT_CONFIRMED);
	event.pid = -1;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	event.pid = 0;
	event.pid_start_ticks = -1;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	event = make_login("valid", "alice", 1, SESSD_EVENT_CONFIRMED);
	event.logout_us = 1000;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	event = make_login("valid", "alice", 1, SESSD_EVENT_CLOSED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	event = make_login("valid", "alice", 1, SESSD_EVENT_PENDING);
	event.logout_us = 1000;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	ASSERT_TRUE(sessd_db_raw_handle(NULL) == NULL);

	ASSERT_EQ_INT(sessd_db_lastlog_get(db, NULL, &lastlog), -EINVAL);
	ASSERT_EQ_INT(sessd_db_lastlog_get(db, "alice", NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_event_find_by_event_id(db, NULL, &lookup), -EINVAL);
	ASSERT_EQ_INT(sessd_db_event_find_by_event_id(db, "x", NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(db, NULL, &lookup), -EINVAL);
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(db, "x", NULL), -EINVAL);

	ASSERT_EQ_INT(sessd_db_session_list_active(db, NULL, &count), -EINVAL);
	ASSERT_EQ_INT(sessd_db_session_list_active(db, &sessions, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_session_list(db, NULL, NULL, &count), -EINVAL);
	ASSERT_EQ_INT(sessd_db_session_list(db, NULL, &sessions, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_failed_list(db, NULL, NULL, &count), -EINVAL);
	ASSERT_EQ_INT(sessd_db_failed_list(db, NULL, &faileds, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_lastlog_list(db, NULL, NULL, &count), -EINVAL);
	ASSERT_EQ_INT(sessd_db_lastlog_list(db, NULL, &lastlogs, NULL), -EINVAL);

	ASSERT_EQ_INT(sessd_db_event_confirm(db, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_event_close(db, NULL, 0), -EINVAL);
	entry.user[0] = '\0';
	ASSERT_EQ_INT(sessd_db_lastlog_upsert(db, &entry), -EINVAL);
	{
		char boot[1] = { 0 };

		ASSERT_EQ_INT(sessd_db_boot_ids(db, boot, 0U, boot, sizeof(boot)), -EINVAL);
		ASSERT_EQ_INT(sessd_db_boot_ids(db, boot, sizeof(boot), boot, 0U), -EINVAL);
	}
	ASSERT_EQ_INT(sessd_db_session_close_by_pid(db, 1, -1, true, &(int64_t){ 0 }), -EINVAL);

	ASSERT_EQ_INT(sessd_db_close(db), 0);

	{
		char long_path[SESSD_MAX_PATH_LEN + 1U];

		for (size_t index = 0; index < sizeof(long_path) - 1U; ++index) {
			long_path[index] = 'a';
		}
		long_path[sizeof(long_path) - 1U] = '\0';
		ASSERT_EQ_INT(sessd_db_open(long_path, &db), -ENAMETOOLONG);
		ASSERT_TRUE(db == NULL);
	}
	return 0;
}

static int
test_empty_database_prepare_failures(void)
{
	char                 path[] = "/tmp/sessd-db-empty-XXXXXX";
	struct sessd_db     *db = NULL;
	struct sessd_event_t event = make_login("empty-1", "alice", 1, SESSD_EVENT_CONFIRMED);
	struct sessd_lastlog_info_t  entry = { 0 };
	struct sessd_session_t      *sessions = NULL;
	struct sessd_open_session_t *open = NULL;
	struct sessd_failed_t       *faileds = NULL;
	struct sessd_lastlog_info_t *lastlogs = NULL;
	struct sessd_lastlog_t       lastlog;
	struct sessd_event_lookup_t  lookup;
	char                         boot[SESSD_MAX_BOOT_ID_LEN];
	int64_t                      oldest = 0;
	int64_t                      newest = 0;
	int64_t                      count = 0;
	int64_t                      value = 0;
	size_t                       rows = 0;

	entry.user[0] = 'a';
	entry.last_login_us = 1700000000000000;
	ASSERT_EQ_INT(make_temp_path(path), 0);
	ASSERT_EQ_INT(create_empty_file(path), 0);
	ASSERT_EQ_INT(sessd_db_open_readonly(path, &db), 0);
	ASSERT_EQ_INT(sessd_db_schema_version(db), 0);

	ASSERT_EQ_INT(sessd_db_event_counts(db, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_event_time_bounds(db, &oldest, &newest), -EIO);
	ASSERT_EQ_INT(sessd_db_lastlog_count(db, &count), -EIO);
	ASSERT_EQ_INT(sessd_db_boot_ids(db, boot, sizeof(boot), boot, sizeof(boot)), -EIO);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EIO);
	ASSERT_EQ_INT(sessd_db_event_confirm(db, "empty-1"), -EIO);
	ASSERT_EQ_INT(sessd_db_event_close(db, "empty-1", 1000), -EIO);
	ASSERT_EQ_INT(sessd_db_lastlog_get(db, "alice", &lastlog), -EIO);
	ASSERT_EQ_INT(sessd_db_event_find_by_event_id(db, "empty-1", &lookup), -EIO);
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(db, "empty-1", &lookup), -EIO);
	ASSERT_EQ_INT(sessd_db_session_login_time(db, "empty-1", &value), -EIO);
	ASSERT_EQ_INT(sessd_db_event_abort_expired(db, 0, &count), -EIO);
	ASSERT_EQ_INT(sessd_db_session_list_active(db, &sessions, &rows), -EIO);
	ASSERT_EQ_INT(sessd_db_session_list_open(db, &open, &rows), -EIO);
	ASSERT_EQ_INT(sessd_db_session_list(db, NULL, &sessions, &rows), -EIO);
	ASSERT_EQ_INT(sessd_db_failed_list(db, NULL, &faileds, &rows), -EIO);
	ASSERT_EQ_INT(sessd_db_lastlog_list(db, NULL, &lastlogs, &rows), -EIO);
	ASSERT_EQ_INT(sessd_db_session_close_by_pid(db, 1, 0, false, &count), -EIO);
	ASSERT_EQ_INT(sessd_db_session_close_boot_mismatch(db, "boot", &count), -EIO);
	ASSERT_EQ_INT(sessd_db_prune_before(db, 0, &count), -EIO);
	ASSERT_EQ_INT(sessd_db_lastlog_upsert(db, &entry), -EIO);
	ASSERT_EQ_INT(sessd_db_begin_bulk_import(db), 0);
	ASSERT_EQ_INT(sessd_db_end_bulk_import(db), -EIO);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_not_a_database_paths(void)
{
	char                         path[] = "/tmp/sessd-db-notadb-XXXXXX";
	struct sessd_db             *db = NULL;
	struct sessd_db_event_counts counts;
	char                         message[64];
	int                          fd;

	ASSERT_EQ_INT(make_temp_path(path), 0);
	fd = open(path, O_WRONLY | O_CREAT, 0600);
	ASSERT_TRUE(fd >= 0);
	ASSERT_TRUE(write(fd, "not a database", 14U) == 14);
	ASSERT_EQ_INT(close(fd), 0);

	ASSERT_EQ_INT(sessd_db_open_readonly(path, &db), 0);
	ASSERT_EQ_INT(sessd_db_schema_version(db), -EIO);
	ASSERT_EQ_INT(sessd_db_quick_check_limited(db, 1, 0, message, sizeof(message)), 1);
	ASSERT_EQ_INT(sessd_db_event_counts(db, &counts), -EIO);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_quick_check_message_buffer(void)
{
	struct sessd_db *db = NULL;
	char             message[1] = { 'x' };

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_db_quick_check(db, message, sizeof(message)), 0);
	ASSERT_EQ_INT(sessd_db_quick_check_limited(db, 1, 0, message, sizeof(message)), 0);

	g_step_fail_code = SQLITE_FULL;
	ASSERT_EQ_INT(sessd_db_quick_check_limited(db, 1, 0, message, sizeof(message)), -ENOSPC);
	g_step_fail_code = SQLITE_READONLY;
	ASSERT_EQ_INT(sessd_db_quick_check_limited(db, 1, 0, message, sizeof(message)), -EROFS);
	g_step_fail_code = SQLITE_LOCKED;
	ASSERT_EQ_INT(sessd_db_quick_check_limited(db, 1, 0, message, sizeof(message)), -EBUSY);
	g_step_fail_code = SQLITE_CORRUPT;
	ASSERT_EQ_INT(sessd_db_quick_check_limited(db, 1, 0, message, sizeof(message)), 1);
	g_step_fail_code = SQLITE_IOERR;
	ASSERT_EQ_INT(sessd_db_quick_check_limited(db, 1, 0, message, sizeof(message)), -EIO);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_injected_allocation_failures(void)
{
	struct sessd_db        *db = NULL;
	struct sessd_event_t    event = make_login("oom-1", "alice", 1000, SESSD_EVENT_CONFIRMED);
	struct sessd_session_t *sessions = NULL;
	struct sessd_open_session_t *open = NULL;
	struct sessd_failed_t       *faileds = NULL;
	struct sessd_lastlog_info_t *lastlogs = NULL;
	size_t                       count = 0;

	g_fail_calloc = true;
	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), -ENOMEM);
	ASSERT_TRUE(db == NULL);
	g_fail_calloc = true;
	ASSERT_EQ_INT(sessd_db_open_readonly("/tmp/sessd-oom-readonly", &db), -ENOMEM);
	ASSERT_TRUE(db == NULL);

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	for (int index = 0; index < 9; ++index) {
		char id[32];

		(void)snprintf(id, sizeof(id), "oom-%d", index);
		event = make_login(id, "alice", 1000 + index, SESSD_EVENT_CONFIRMED);
		ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	}
	g_realloc_fail_after = 1;
	ASSERT_EQ_INT(sessd_db_session_list(db, NULL, &sessions, &count), -ENOMEM);
	ASSERT_TRUE(sessions == NULL);
	ASSERT_EQ_INT((int)count, 0);
	g_realloc_fail_after = -1;

	g_realloc_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_session_list_active(db, &sessions, &count), -ENOMEM);
	ASSERT_TRUE(sessions == NULL);
	g_realloc_fail_after = -1;
	g_realloc_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_session_list_open(db, &open, &count), -ENOMEM);
	ASSERT_TRUE(open == NULL);
	g_realloc_fail_after = -1;
	g_realloc_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_lastlog_list(db, NULL, &lastlogs, &count), -ENOMEM);
	ASSERT_TRUE(lastlogs == NULL);
	g_realloc_fail_after = -1;

	event = make_failed("oom-failed", "alice", 2000);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	g_realloc_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_failed_list(db, NULL, &faileds, &count), -ENOMEM);
	ASSERT_TRUE(faileds == NULL);
	g_realloc_fail_after = -1;

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_injected_timeout_and_pragma_failures(void)
{
	char             path[] = "/tmp/sessd-db-timeout-XXXXXX";
	struct sessd_db *db = NULL;

	ASSERT_EQ_INT(make_temp_path(path), 0);
	ASSERT_EQ_INT(create_empty_file(path), 0);
	g_fail_busy_timeout = true;
	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), -EIO);
	ASSERT_TRUE(db == NULL);
	g_fail_busy_timeout = false;
	g_fail_busy_timeout = true;
	ASSERT_EQ_INT(sessd_db_open_readonly(path, &db), -EIO);
	ASSERT_TRUE(db == NULL);
	g_fail_busy_timeout = false;
	g_exec_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_open_readonly(path, &db), -EIO);
	ASSERT_TRUE(db == NULL);
	g_exec_fail_after = -1;
	g_exec_fail_after = 1;
	ASSERT_EQ_INT(sessd_db_open_readonly(path, &db), -EIO);
	ASSERT_TRUE(db == NULL);
	g_exec_fail_after = -1;
	g_fail_open_v2 = true;
	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), -EIO);
	ASSERT_TRUE(db == NULL);
	g_fail_open_v2 = true;
	ASSERT_EQ_INT(sessd_db_open_readonly(path, &db), -EIO);
	ASSERT_TRUE(db == NULL);
	g_exec_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), -EIO);
	ASSERT_TRUE(db == NULL);
	g_exec_fail_after = -1;
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_injected_bind_failures(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_event_t         event;
	struct sessd_lastlog_t       lastlog;
	struct sessd_lastlog_info_t  entry = { 0 };
	struct sessd_event_lookup_t  lookup;
	struct sessd_session_filter  filter = { .user = "alice", .limit = 10 };
	struct sessd_session_t      *sessions = NULL;
	struct sessd_failed_t       *faileds = NULL;
	struct sessd_lastlog_info_t *lastlogs = NULL;
	size_t                       rows = 0;
	int64_t                      count = 0;
	int64_t                      value = 0;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	event = make_login("bind-1", "alice", 1000, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);

	event = make_login("bind-text", "alice", 1100, SESSD_EVENT_CONFIRMED);
	g_bind_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EIO);
	g_bind_fail_after = 7;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EIO);
	g_bind_fail_after = 9;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EIO);
	g_bind_fail_after = -1;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);

	entry.user[0] = 'o';
	entry.user[1] = 'k';
	entry.last_login_us = 1200;
	g_bind_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_lastlog_upsert(db, &entry), -EIO);
	g_bind_fail_after = -1;
	g_bind_fail_after = 1;
	ASSERT_EQ_INT(sessd_db_lastlog_upsert(db, &entry), -EIO);
	g_bind_fail_after = -1;
	ASSERT_EQ_INT(sessd_db_lastlog_upsert(db, &entry), 0);

	g_bind_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_lastlog_get(db, "alice", &lastlog), -EIO);
	g_bind_fail_after = -1;
	ASSERT_EQ_INT(sessd_db_lastlog_get(db, "alice", &lastlog), 0);

	g_bind_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_event_find_by_event_id(db, "bind-1", &lookup), -EIO);
	g_bind_fail_after = -1;
	ASSERT_EQ_INT(sessd_db_event_find_by_event_id(db, "bind-1", &lookup), 0);
	g_bind_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(db, "bind-1", &lookup), -EIO);
	g_bind_fail_after = -1;
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(db, "bind-1", &lookup), 0);

	g_bind_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_session_login_time(db, "bind-1", &value), -EIO);
	g_bind_fail_after = -1;
	ASSERT_EQ_INT(sessd_db_session_login_time(db, "bind-1", &value), 0);

	event = make_login("bind-confirm", "alice", 1300, SESSD_EVENT_PENDING);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	g_bind_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_event_confirm(db, "bind-confirm"), -EIO);
	g_bind_fail_after = -1;
	ASSERT_EQ_INT(sessd_db_event_confirm(db, "bind-confirm"), 0);

	event = make_login("bind-abort", "alice", 1400, SESSD_EVENT_PENDING);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	g_bind_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_event_abort_expired(db, 2000, &count), -EIO);
	g_bind_fail_after = -1;
	ASSERT_EQ_INT(sessd_db_event_abort_expired(db, 2000, &count), 0);

	g_bind_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_event_close(db, "bind-confirm", 1500), -EIO);
	g_bind_fail_after = -1;
	ASSERT_EQ_INT(sessd_db_event_close(db, "bind-confirm", 1500), 0);

	event = make_login("bind-pid", "alice", 1600, SESSD_EVENT_CONFIRMED);
	event.pid = 4321;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	g_bind_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_session_close_by_pid(db, 4321, 0, false, &count), -EIO);
	g_bind_fail_after = -1;
	ASSERT_EQ_INT(sessd_db_session_close_by_pid(db, 4321, 0, false, &count), 0);

	event = make_login("bind-boot", "alice", 1700, SESSD_EVENT_CONFIRMED);
	event.boot_id = "boot-bind";
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	g_bind_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_session_close_boot_mismatch(db, "other-boot", &count), -EIO);
	g_bind_fail_after = -1;
	ASSERT_EQ_INT(sessd_db_session_close_boot_mismatch(db, "other-boot", &count), 0);

	g_bind_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_prune_before(db, 2000, &count), -EIO);
	g_bind_fail_after = -1;
	g_bind_fail_after = 1;
	ASSERT_EQ_INT(sessd_db_prune_before(db, 2000, &count), -EIO);
	g_bind_fail_after = -1;
	ASSERT_EQ_INT(sessd_db_prune_before(db, 2000, &count), 0);

	g_bind_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_session_list(db, &filter, &sessions, &rows), -EIO);
	g_bind_fail_after = -1;
	ASSERT_EQ_INT(sessd_db_session_list(db, &filter, &sessions, &rows), 0);
	sessd_db_sessions_free(sessions);
	{
		struct sessd_session_filter since_filter = {
			.limit = 10,
			.has_since = true,
			.since_us = 0,
		};
		struct sessd_session_filter until_filter = {
			.limit = 10,
			.has_until = true,
			.until_us = INT64_MAX,
		};
		struct sessd_session_filter limit_filter = { .limit = 10 };

		g_bind_fail_after = 0;
		ASSERT_EQ_INT(sessd_db_session_list(db, &since_filter, &sessions, &rows), -EIO);
		g_bind_fail_after = -1;
		g_bind_fail_after = 0;
		ASSERT_EQ_INT(sessd_db_session_list(db, &until_filter, &sessions, &rows), -EIO);
		g_bind_fail_after = -1;
		g_bind_fail_after = 0;
		ASSERT_EQ_INT(sessd_db_session_list(db, &limit_filter, &sessions, &rows), -EIO);
		g_bind_fail_after = -1;
	}

	event = make_failed("bind-failed", "alice", 1800);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	g_bind_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_failed_list(db, &filter, &faileds, &rows), -EIO);
	g_bind_fail_after = -1;
	ASSERT_EQ_INT(sessd_db_failed_list(db, &filter, &faileds, &rows), 0);
	sessd_db_faileds_free(faileds);

	g_bind_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_lastlog_list(db, "alice", &lastlogs, &rows), -EIO);
	g_bind_fail_after = -1;
	ASSERT_EQ_INT(sessd_db_lastlog_list(db, "alice", &lastlogs, &rows), 0);
	sessd_db_lastlogs_free(lastlogs);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
fill_bytes(char *buffer, size_t capacity, char value)
{
	size_t index;

	if (capacity == 0U) {
		return -1;
	}
	for (index = 0; index < capacity - 1U; ++index) {
		buffer[index] = value;
	}
	buffer[capacity - 1U] = '\0';
	return 0;
}

static int
test_full_disk_write_failure(void)
{
	char                 path[] = "/tmp/sessd-db-full-XXXXXX";
	struct sessd_db     *db = NULL;
	struct sessd_event_t event;
	char                 host[SESSD_MAX_HOST_LEN];
	char                 service[SESSD_MAX_SERVICE_LEN];
	char                 container[SESSD_MAX_CONTAINER_LEN];
	char                 tty[SESSD_MAX_TTY_LEN];
	char                 sql[64];
	int                  pages = 0;
	int                  rc = 0;

	ASSERT_EQ_INT(fill_bytes(host, sizeof(host), 'h'), 0);
	ASSERT_EQ_INT(fill_bytes(service, sizeof(service), 's'), 0);
	ASSERT_EQ_INT(fill_bytes(container, sizeof(container), 'c'), 0);
	ASSERT_EQ_INT(fill_bytes(tty, sizeof(tty), 't'), 0);
	ASSERT_EQ_INT(make_temp_path(path), 0);
	ASSERT_EQ_INT(sessd_db_open(path, &db), 0);
	ASSERT_EQ_INT(exec_raw(db, "PRAGMA journal_mode = DELETE"), SQLITE_OK);
	ASSERT_EQ_INT(raw_query_int(db, "PRAGMA page_count", &pages), 0);
	(void)snprintf(sql, sizeof(sql), "PRAGMA max_page_count = %d", pages + 1);
	ASSERT_EQ_INT(exec_raw(db, sql), SQLITE_OK);

	for (int index = 0; index < 200; ++index) {
		char id[32];

		(void)snprintf(id, sizeof(id), "full-%d", index);
		event = make_login(id, "alice", 1000 + index, SESSD_EVENT_CONFIRMED);
		event.host = host;
		event.service = service;
		event.container = container;
		event.tty = tty;
		rc = sessd_db_event_insert(db, &event, NULL);
		if (rc != 0) {
			break;
		}
	}
	ASSERT_EQ_INT(rc, -EIO);
	ASSERT_EQ_INT(sessd_db_take_last_error(db), SESSD_DB_DEGRADED_DISK_FULL);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_busy_write_and_quick_check(void)
{
	char                 path[] = "/tmp/sessd-db-busy-XXXXXX";
	struct sessd_db     *db = NULL;
	struct sessd_event_t event;
	sqlite3             *blocker = NULL;
	char                 message[64];

	ASSERT_EQ_INT(make_temp_path(path), 0);
	ASSERT_EQ_INT(sessd_db_open(path, &db), 0);
	ASSERT_EQ_INT(exec_raw(db, "PRAGMA journal_mode = DELETE"), SQLITE_OK);
	ASSERT_EQ_INT(sqlite3_busy_timeout(sessd_db_raw_handle(db), 0), SQLITE_OK);
	ASSERT_EQ_INT(sqlite3_open(path, &blocker), SQLITE_OK);
	ASSERT_EQ_INT(sqlite3_exec(blocker, "BEGIN EXCLUSIVE", NULL, NULL, NULL), SQLITE_OK);

	event = make_login("busy-1", "alice", 1000, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EIO);
	ASSERT_EQ_INT(sessd_db_take_last_error(db), SESSD_DB_DEGRADED_BUSY);
	ASSERT_EQ_INT(sessd_db_quick_check_limited(db, 1, 0, message, sizeof(message)), -EBUSY);

	ASSERT_EQ_INT(sqlite3_exec(blocker, "ROLLBACK", NULL, NULL, NULL), SQLITE_OK);
	ASSERT_EQ_INT(sqlite3_close(blocker), SQLITE_OK);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_vacuum_busy(void)
{
	char             path[] = "/tmp/sessd-db-vacuum-busy-XXXXXX";
	struct sessd_db *db = NULL;
	sqlite3         *blocker = NULL;
	char             message[128];

	ASSERT_EQ_INT(make_temp_path(path), 0);
	ASSERT_EQ_INT(sessd_db_open(path, &db), 0);
	ASSERT_EQ_INT(exec_raw(db, "PRAGMA journal_mode = DELETE"), SQLITE_OK);
	ASSERT_EQ_INT(sqlite3_busy_timeout(sessd_db_raw_handle(db), 0), SQLITE_OK);
	ASSERT_EQ_INT(sqlite3_open(path, &blocker), SQLITE_OK);
	ASSERT_EQ_INT(sqlite3_exec(blocker, "BEGIN EXCLUSIVE", NULL, NULL, NULL), SQLITE_OK);

	ASSERT_EQ_INT(sessd_db_vacuum(db, message, sizeof(message)), -EBUSY);
	ASSERT_TRUE(message[0] != '\0');

	ASSERT_EQ_INT(sqlite3_exec(blocker, "ROLLBACK", NULL, NULL, NULL), SQLITE_OK);
	ASSERT_EQ_INT(sqlite3_close(blocker), SQLITE_OK);
	ASSERT_EQ_INT(sessd_db_vacuum(db, message, sizeof(message)), 0);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_corrupt_write_failure(void)
{
	char                 path[] = "/tmp/sessd-db-corrupt-write-XXXXXX";
	struct sessd_db     *db = NULL;
	struct sessd_event_t event;
	unsigned char        junk[4096];
	int                  rootpage = 0;
	int                  fd;

	ASSERT_EQ_INT(make_temp_path(path), 0);
	ASSERT_EQ_INT(sessd_db_open(path, &db), 0);
	ASSERT_EQ_INT(exec_raw(db, "PRAGMA journal_mode = DELETE"), SQLITE_OK);
	for (int index = 0; index < 400; ++index) {
		char id[32];

		(void)snprintf(id, sizeof(id), "corrupt-%d", index);
		event = make_login(id, "alice", 1000 + index, SESSD_EVENT_CONFIRMED);
		event.boot_id = NULL;
		ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	}
	/* Corrupt the events b-tree root page, not a fixed offset: enabling
	 * auto_vacuum changes the page layout. */
	ASSERT_EQ_INT(raw_query_int(db, "SELECT rootpage FROM sqlite_master WHERE name = 'events'",
	                            &rootpage),
	              0);
	ASSERT_TRUE(rootpage > 1);
	ASSERT_EQ_INT(sessd_db_close(db), 0);

	for (size_t index = 0; index < sizeof(junk); ++index) {
		junk[index] = 0xffU;
	}
	fd = open(path, O_RDWR);
	ASSERT_TRUE(fd >= 0);
	ASSERT_TRUE(lseek(fd, (off_t)(rootpage - 1) * 4096, SEEK_SET) ==
	            (off_t)(rootpage - 1) * 4096);
	ASSERT_TRUE(write(fd, junk, sizeof(junk)) == (ssize_t)sizeof(junk));
	ASSERT_EQ_INT(close(fd), 0);

	ASSERT_EQ_INT(sessd_db_open(path, &db), 0);
	event = make_login("corrupt-write", "alice", 5000, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EIO);
	ASSERT_EQ_INT(sessd_db_take_last_error(db), SESSD_DB_DEGRADED_CORRUPTION);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_failed_list_query(void)
{
	struct sessd_db            *db = NULL;
	struct sessd_event_t        event;
	struct sessd_failed_t      *rows = NULL;
	struct sessd_session_filter filter = { 0 };
	size_t                      count = 0;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	event = make_failed("failed-1", "alice", 100);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	event = make_failed("failed-2", "bob", 200);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	event = make_failed("failed-3", "alice", 300);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);

	ASSERT_EQ_INT(sessd_db_failed_list(db, NULL, &rows, &count), 0);
	ASSERT_EQ_INT((int)count, 3);
	ASSERT_TRUE(strcmp(rows[0].event_id, "failed-3") == 0);
	ASSERT_TRUE(strcmp(rows[0].user, "alice") == 0);
	ASSERT_TRUE(rows[0].timestamp_us == 300);
	sessd_db_faileds_free(rows);

	filter.user = "alice";
	ASSERT_EQ_INT(sessd_db_failed_list(db, &filter, &rows, &count), 0);
	ASSERT_EQ_INT((int)count, 2);
	sessd_db_faileds_free(rows);

	filter.user = NULL;
	filter.has_since = true;
	filter.since_us = 150;
	filter.has_until = true;
	filter.until_us = 250;
	ASSERT_EQ_INT(sessd_db_failed_list(db, &filter, &rows, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_TRUE(strcmp(rows[0].event_id, "failed-2") == 0);
	sessd_db_faileds_free(rows);

	filter.has_since = false;
	filter.has_until = false;
	filter.limit = 1;
	ASSERT_EQ_INT(sessd_db_failed_list(db, &filter, &rows, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	sessd_db_faileds_free(rows);

	filter.limit = SIZE_MAX;
	ASSERT_EQ_INT(sessd_db_failed_list(db, &filter, &rows, &count), 0);
	ASSERT_EQ_INT((int)count, 3);
	sessd_db_faileds_free(rows);

	filter.limit = 0;
	filter.user = "missing";
	ASSERT_EQ_INT(sessd_db_failed_list(db, &filter, &rows, &count), 0);
	ASSERT_EQ_INT((int)count, 0);
	ASSERT_TRUE(rows == NULL);
	sessd_db_faileds_free(rows);

	filter = (struct sessd_session_filter){ 0 };
	for (int index = 0; index < 15; ++index) {
		char id[32];

		(void)snprintf(id, sizeof(id), "failed-default-%d", index);
		event = make_failed(id, "eve", 500 + index);
		ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	}
	ASSERT_EQ_INT(sessd_db_failed_list(db, &filter, &rows, &count), 0);
	ASSERT_EQ_INT((int)count, (int)SESSD_DB_DEFAULT_LIMIT);
	sessd_db_faileds_free(rows);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_session_limit_clamp_and_bounds(void)
{
	struct sessd_db            *db = NULL;
	struct sessd_event_t        event;
	struct sessd_session_filter filter = { 0 };
	struct sessd_session_t     *rows = NULL;
	size_t                      count = 0;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	for (int index = 0; index < 1005; ++index) {
		char id[32];

		(void)snprintf(id, sizeof(id), "limit-%d", index);
		event = make_login(id, "alice", 1000 + index, SESSD_EVENT_CONFIRMED);
		ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	}

	filter.limit = SIZE_MAX;
	ASSERT_EQ_INT(sessd_db_session_list(db, &filter, &rows, &count), 0);
	ASSERT_EQ_INT((int)count, (int)SESSD_DB_MAX_LIMIT);
	sessd_db_sessions_free(rows);

	filter.limit = 0;
	ASSERT_EQ_INT(sessd_db_session_list(db, &filter, &rows, &count), 0);
	ASSERT_EQ_INT((int)count, (int)SESSD_DB_DEFAULT_LIMIT);
	sessd_db_sessions_free(rows);

	filter.limit = SESSD_DB_MAX_LIMIT;
	filter.has_since = true;
	filter.since_us = INT64_MAX;
	ASSERT_EQ_INT(sessd_db_session_list(db, &filter, &rows, &count), 0);
	ASSERT_EQ_INT((int)count, 0);
	sessd_db_sessions_free(rows);

	filter.has_since = false;
	filter.has_until = true;
	filter.until_us = INT64_MIN;
	ASSERT_EQ_INT(sessd_db_session_list(db, &filter, &rows, &count), 0);
	ASSERT_EQ_INT((int)count, 0);
	sessd_db_sessions_free(rows);

	filter.has_since = true;
	filter.since_us = INT64_MIN;
	filter.has_until = true;
	filter.until_us = INT64_MAX;
	ASSERT_EQ_INT(sessd_db_session_list(db, &filter, &rows, &count), 0);
	ASSERT_EQ_INT((int)count, (int)SESSD_DB_MAX_LIMIT);
	sessd_db_sessions_free(rows);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_corrupt_row_text_is_cleared(void)
{
	struct sessd_db            *db = NULL;
	struct sessd_session_t     *rows = NULL;
	struct sessd_session_filter filter = { .limit = 10 };
	char                        long_user[300];
	char                        sql[512];
	size_t                      count = 0;

	ASSERT_EQ_INT(fill_bytes(long_user, sizeof(long_user), 'u'), 0);
	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	(void)snprintf(
		sql, sizeof(sql),
		"INSERT INTO events (event_id, session_id, timestamp_us, type, status, user, "
		"created_us) VALUES ('long-1', 'long-1', 1000, 1, 1, '%s', 1000)",
		long_user);
	ASSERT_EQ_INT(exec_raw(db, sql), SQLITE_OK);

	ASSERT_EQ_INT(sessd_db_session_list(db, &filter, &rows, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_TRUE(rows[0].user[0] == '\0');
	sessd_db_sessions_free(rows);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_migrate_failure_paths(void)
{
	char     path_existing[] = "/tmp/sessd-db-migrate-XXXXXX";
	char     path_tx[] = "/tmp/sessd-db-migrate-tx-XXXXXX";
	char     path_bad[] = "/tmp/sessd-db-migrate-bad-XXXXXX";
	sqlite3 *raw = NULL;
	int      fd;

	ASSERT_EQ_INT(sessd_db_migrate(NULL), -EINVAL);

	ASSERT_EQ_INT(make_temp_path(path_existing), 0);
	ASSERT_EQ_INT(sqlite3_open(path_existing, &raw), SQLITE_OK);
	ASSERT_EQ_INT(sqlite3_exec(raw, "CREATE TABLE events (id INTEGER)", NULL, NULL, NULL),
	              SQLITE_OK);
	ASSERT_EQ_INT(sessd_db_migrate(raw), -EIO);
	ASSERT_EQ_INT(sqlite3_close(raw), SQLITE_OK);
	ASSERT_EQ_INT(unlink(path_existing), 0);

	ASSERT_EQ_INT(make_temp_path(path_tx), 0);
	ASSERT_EQ_INT(sqlite3_open(path_tx, &raw), SQLITE_OK);
	ASSERT_EQ_INT(sqlite3_exec(raw, "BEGIN IMMEDIATE", NULL, NULL, NULL), SQLITE_OK);
	ASSERT_EQ_INT(sessd_db_migrate(raw), -EIO);
	ASSERT_EQ_INT(sqlite3_exec(raw, "ROLLBACK", NULL, NULL, NULL), SQLITE_OK);
	ASSERT_EQ_INT(sqlite3_close(raw), SQLITE_OK);
	ASSERT_EQ_INT(unlink(path_tx), 0);

	ASSERT_EQ_INT(make_temp_path(path_bad), 0);
	fd = open(path_bad, O_WRONLY | O_CREAT, 0600);
	ASSERT_TRUE(fd >= 0);
	ASSERT_TRUE(write(fd, "not a database", 14U) == 14);
	ASSERT_EQ_INT(close(fd), 0);
	ASSERT_EQ_INT(sqlite3_open(path_bad, &raw), SQLITE_OK);
	ASSERT_EQ_INT(sessd_db_migrate(raw), -EIO);
	ASSERT_EQ_INT(sqlite3_close(raw), SQLITE_OK);
	ASSERT_EQ_INT(unlink(path_bad), 0);
	return 0;
}

static int
test_injected_step_failures(void)
{
	struct sessd_db     *db = NULL;
	struct sessd_event_t event = make_login("step-1", "alice", 1000, SESSD_EVENT_CONFIRMED);
	struct sessd_db_event_counts counts;
	struct sessd_lastlog_t       lastlog;
	struct sessd_event_lookup_t  lookup;
	struct sessd_session_t      *sessions = NULL;
	struct sessd_open_session_t *open = NULL;
	struct sessd_failed_t       *faileds = NULL;
	struct sessd_lastlog_info_t *lastlogs = NULL;
	char                         boot[SESSD_MAX_BOOT_ID_LEN];
	int64_t                      oldest = 0;
	int64_t                      newest = 0;
	int64_t                      count = 0;
	int64_t                      value = 0;
	size_t                       rows = 0;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	event = make_failed("step-failed", "alice", 1100);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);

	g_step_fail_code = SQLITE_IOERR;
	ASSERT_EQ_INT(sessd_db_event_counts(db, &counts), -EIO);
	g_step_fail_code = SQLITE_IOERR;
	ASSERT_EQ_INT(sessd_db_event_time_bounds(db, &oldest, &newest), -EIO);
	g_step_fail_code = SQLITE_IOERR;
	ASSERT_EQ_INT(sessd_db_lastlog_count(db, &count), -EIO);
	g_step_fail_code = SQLITE_IOERR;
	ASSERT_EQ_INT(sessd_db_boot_ids(db, boot, sizeof(boot), boot, sizeof(boot)), -EIO);
	g_step_fail_code = SQLITE_IOERR;
	ASSERT_EQ_INT(sessd_db_schema_version(db), -EIO);
	g_step_fail_code = SQLITE_IOERR;
	ASSERT_EQ_INT(sessd_db_lastlog_get(db, "alice", &lastlog), -EIO);
	g_step_fail_code = SQLITE_IOERR;
	ASSERT_EQ_INT(sessd_db_event_find_by_event_id(db, "step-1", &lookup), -EIO);
	g_step_fail_code = SQLITE_IOERR;
	ASSERT_EQ_INT(sessd_db_session_login_time(db, "step-1", &value), -EIO);
	g_step_fail_code = SQLITE_IOERR;
	ASSERT_EQ_INT(sessd_db_session_list_active(db, &sessions, &rows), -EIO);
	g_step_fail_code = SQLITE_IOERR;
	ASSERT_EQ_INT(sessd_db_session_list_open(db, &open, &rows), -EIO);
	g_step_fail_code = SQLITE_IOERR;
	ASSERT_EQ_INT(sessd_db_session_list(db, NULL, &sessions, &rows), -EIO);
	g_step_fail_code = SQLITE_IOERR;
	ASSERT_EQ_INT(sessd_db_failed_list(db, NULL, &faileds, &rows), -EIO);
	g_step_fail_code = SQLITE_IOERR;
	ASSERT_EQ_INT(sessd_db_lastlog_list(db, NULL, &lastlogs, &rows), -EIO);
	g_step_fail_code = SQLITE_IOERR;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EIO);
	ASSERT_EQ_INT(sessd_db_take_last_error(db), SESSD_DB_DEGRADED_IO_ERROR);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_migrate_exec_failures(void)
{
	char     path_version[] = "/tmp/sessd-db-migrate-version-XXXXXX";
	char     path_commit[] = "/tmp/sessd-db-migrate-commit-XXXXXX";
	sqlite3 *raw = NULL;

	ASSERT_EQ_INT(make_temp_path(path_version), 0);
	ASSERT_EQ_INT(sqlite3_open(path_version, &raw), SQLITE_OK);
	g_exec_fail_after = 2;
	ASSERT_EQ_INT(sessd_db_migrate(raw), -EIO);
	g_exec_fail_after = -1;
	ASSERT_EQ_INT(sqlite3_close(raw), SQLITE_OK);
	ASSERT_EQ_INT(unlink(path_version), 0);

	ASSERT_EQ_INT(make_temp_path(path_commit), 0);
	ASSERT_EQ_INT(sqlite3_open(path_commit, &raw), SQLITE_OK);
	g_exec_fail_after = 3;
	ASSERT_EQ_INT(sessd_db_migrate(raw), -EIO);
	g_exec_fail_after = -1;
	ASSERT_EQ_INT(sqlite3_close(raw), SQLITE_OK);
	ASSERT_EQ_INT(unlink(path_commit), 0);
	return 0;
}

static int
test_all_bind_positions(void)
{
	struct sessd_db            *db = NULL;
	struct sessd_event_t        event;
	struct sessd_lastlog_info_t entry = { 0 };
	struct sessd_session_filter filter = {
		.user = "alice",
		.limit = 10,
		.has_since = true,
		.since_us = 0,
		.has_until = true,
		.until_us = INT64_MAX,
	};
	struct sessd_session_t      *sessions = NULL;
	struct sessd_failed_t       *faileds = NULL;
	struct sessd_lastlog_info_t *lastlogs = NULL;
	size_t                       rows = 0;
	int64_t                      count = 0;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);

	for (int position = 0; position < 16; ++position) {
		char id[32];

		(void)snprintf(id, sizeof(id), "bind-pos-%d", position);
		event = make_login(id, "alice", 1000 + position, SESSD_EVENT_CONFIRMED);
		g_bind_fail_after = position;
		ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EIO);
		g_bind_fail_after = -1;
	}

	entry.user[0] = 'a';
	entry.user[1] = '\0';
	entry.last_login_us = 1000;
	for (int position = 0; position < 5; ++position) {
		g_bind_fail_after = position;
		ASSERT_EQ_INT(sessd_db_lastlog_upsert(db, &entry), -EIO);
		g_bind_fail_after = -1;
	}
	ASSERT_EQ_INT(sessd_db_lastlog_upsert(db, &entry), 0);

	event = make_login("bind-pos-confirm", "alice", 1100, SESSD_EVENT_PENDING);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	for (int position = 0; position < 3; ++position) {
		g_bind_fail_after = position;
		ASSERT_EQ_INT(sessd_db_event_confirm(db, "bind-pos-confirm"), -EIO);
		g_bind_fail_after = -1;
	}
	ASSERT_EQ_INT(sessd_db_event_confirm(db, "bind-pos-confirm"), 0);

	event = make_login("bind-pos-close", "alice", 1200, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	for (int position = 0; position < 4; ++position) {
		g_bind_fail_after = position;
		ASSERT_EQ_INT(sessd_db_event_close(db, "bind-pos-close", 1300), -EIO);
		g_bind_fail_after = -1;
	}
	ASSERT_EQ_INT(sessd_db_event_close(db, "bind-pos-close", 1300), 0);

	event = make_login("bind-pos-pid", "alice", 1400, SESSD_EVENT_CONFIRMED);
	event.pid = 5555;
	event.pid_start_ticks = 1234;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	/* The legacy path binds only status and pid, so two bind positions can fail;
	 * injecting past that count would silently test nothing. */
	for (int position = 0; position < 2; ++position) {
		g_bind_fail_after = position;
		ASSERT_EQ_INT(sessd_db_session_close_by_pid(db, 5555, 0, false, &count), -EIO);
		g_bind_fail_after = -1;
	}
	ASSERT_EQ_INT(sessd_db_session_close_by_pid(db, 5555, 0, false, &count), 0);

	event = make_login("bind-pos-pid-match", "alice", 1450, SESSD_EVENT_CONFIRMED);
	event.pid = 5556;
	event.pid_start_ticks = 1234;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	/* The matching path also binds the start ticks, so one more bind position
	 * exist here than on the legacy path above. */
	for (int position = 0; position < 3; ++position) {
		g_bind_fail_after = position;
		ASSERT_EQ_INT(sessd_db_session_close_by_pid(db, 5556, 1234, true, &count), -EIO);
		g_bind_fail_after = -1;
	}
	ASSERT_EQ_INT(sessd_db_session_close_by_pid(db, 5556, 1234, true, &count), 0);

	event = make_login("bind-pos-boot", "alice", 1500, SESSD_EVENT_CONFIRMED);
	event.boot_id = "boot-pos";
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	for (int position = 0; position < 2; ++position) {
		g_bind_fail_after = position;
		ASSERT_EQ_INT(sessd_db_session_close_boot_mismatch(db, "other", &count), -EIO);
		g_bind_fail_after = -1;
	}
	ASSERT_EQ_INT(sessd_db_session_close_boot_mismatch(db, "other", &count), 0);

	for (int position = 0; position < 2; ++position) {
		g_bind_fail_after = position;
		ASSERT_EQ_INT(sessd_db_prune_before(db, 3000, &count), -EIO);
		g_bind_fail_after = -1;
	}
	ASSERT_EQ_INT(sessd_db_prune_before(db, 3000, &count), 0);

	for (int position = 0; position < 4; ++position) {
		g_bind_fail_after = position;
		ASSERT_EQ_INT(sessd_db_session_list(db, &filter, &sessions, &rows), -EIO);
		g_bind_fail_after = -1;
	}
	ASSERT_EQ_INT(sessd_db_session_list(db, &filter, &sessions, &rows), 0);
	sessd_db_sessions_free(sessions);

	event = make_failed("bind-pos-failed", "alice", 1600);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	for (int position = 0; position < 4; ++position) {
		g_bind_fail_after = position;
		ASSERT_EQ_INT(sessd_db_failed_list(db, &filter, &faileds, &rows), -EIO);
		g_bind_fail_after = -1;
	}
	ASSERT_EQ_INT(sessd_db_failed_list(db, &filter, &faileds, &rows), 0);
	sessd_db_faileds_free(faileds);

	g_bind_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_lastlog_list(db, "alice", &lastlogs, &rows), -EIO);
	g_bind_fail_after = -1;
	ASSERT_EQ_INT(sessd_db_lastlog_list(db, "alice", &lastlogs, &rows), 0);
	sessd_db_lastlogs_free(lastlogs);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_lastlog_field_validation(void)
{
	struct sessd_db            *db = NULL;
	struct sessd_lastlog_info_t entry = { 0 };

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);

	for (size_t index = 0; index < sizeof(entry.user); ++index) {
		entry.user[index] = 'u';
	}
	ASSERT_EQ_INT(sessd_db_lastlog_upsert(db, &entry), -EINVAL);

	entry = (struct sessd_lastlog_info_t){ 0 };
	entry.user[0] = 'a';
	for (size_t index = 0; index < sizeof(entry.tty); ++index) {
		entry.tty[index] = 't';
	}
	ASSERT_EQ_INT(sessd_db_lastlog_upsert(db, &entry), -EINVAL);

	entry = (struct sessd_lastlog_info_t){ 0 };
	entry.user[0] = 'a';
	for (size_t index = 0; index < sizeof(entry.host); ++index) {
		entry.host[index] = 'h';
	}
	ASSERT_EQ_INT(sessd_db_lastlog_upsert(db, &entry), -EINVAL);

	entry = (struct sessd_lastlog_info_t){ 0 };
	entry.user[0] = 'a';
	for (size_t index = 0; index < sizeof(entry.service); ++index) {
		entry.service[index] = 's';
	}
	ASSERT_EQ_INT(sessd_db_lastlog_upsert(db, &entry), -EINVAL);

	entry = (struct sessd_lastlog_info_t){ 0 };
	entry.user[0] = 'a';
	for (size_t index = 0; index < sizeof(entry.source_ip); ++index) {
		entry.source_ip[index] = 'i';
	}
	ASSERT_EQ_INT(sessd_db_lastlog_upsert(db, &entry), -EINVAL);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_open_pragma_stage_failures(void)
{
	struct sessd_db *db = NULL;

	for (int stage = 0; stage <= 5; ++stage) {
		g_exec_fail_after = stage;
		ASSERT_EQ_INT(sessd_db_open(":memory:", &db), -EIO);
		ASSERT_TRUE(db == NULL);
		g_exec_fail_after = -1;
	}
	return 0;
}

static int
test_bulk_rebuild_failure(void)
{
	struct sessd_db     *db = NULL;
	struct sessd_event_t event = make_login("bulk-fail", "alice", 1000, SESSD_EVENT_CONFIRMED);

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_db_begin_bulk_import(db), 0);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	g_exec_fail_after = 6;
	ASSERT_EQ_INT(sessd_db_end_bulk_import(db), -EIO);
	g_exec_fail_after = -1;
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_injected_prepare_failures(void)
{
	char             path_version[] = "/tmp/sessd-db-prepare-version-XXXXXX";
	char             path_column[] = "/tmp/sessd-db-prepare-column-XXXXXX";
	char             path_lastlog[] = "/tmp/sessd-db-prepare-lastlog-XXXXXX";
	struct sessd_db *db = NULL;
	sqlite3         *raw = NULL;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	g_prepare_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_schema_version(db), -EIO);
	g_prepare_fail_after = -1;
	g_prepare_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_quick_check(db, (char[8]){ 0 }, 8), -EIO);
	g_prepare_fail_after = -1;
	g_prepare_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_event_counts(db, &(struct sessd_db_event_counts){ 0 }), -EIO);
	g_prepare_fail_after = -1;
	ASSERT_EQ_INT(sessd_db_close(db), 0);

	ASSERT_EQ_INT(make_temp_path(path_version), 0);
	ASSERT_EQ_INT(sqlite3_open(path_version, &raw), SQLITE_OK);
	g_prepare_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_migrate(raw), -EIO);
	g_prepare_fail_after = -1;
	ASSERT_EQ_INT(sqlite3_close(raw), SQLITE_OK);
	ASSERT_EQ_INT(unlink(path_version), 0);

	ASSERT_EQ_INT(make_temp_path(path_column), 0);
	ASSERT_EQ_INT(sqlite3_open(path_column, &raw), SQLITE_OK);
	ASSERT_EQ_INT(sqlite3_exec(raw,
	                           "CREATE TABLE events (event_id TEXT); PRAGMA user_version = 1",
	                           NULL, NULL, NULL),
	              SQLITE_OK);
	g_prepare_fail_after = 1;
	ASSERT_EQ_INT(sessd_db_migrate(raw), -EIO);
	g_prepare_fail_after = -1;
	g_step_fail_code = SQLITE_IOERR;
	g_step_fail_after = 1;
	ASSERT_EQ_INT(sessd_db_migrate(raw), -EIO);
	g_step_fail_code = -1;
	g_step_fail_after = 0;
	ASSERT_EQ_INT(sqlite3_close(raw), SQLITE_OK);
	ASSERT_EQ_INT(unlink(path_column), 0);

	ASSERT_EQ_INT(make_temp_path(path_lastlog), 0);
	ASSERT_EQ_INT(sessd_db_open(path_lastlog, &db), 0);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	ASSERT_EQ_INT(sqlite3_open(path_lastlog, &raw), SQLITE_OK);
	g_prepare_fail_after = 2;
	ASSERT_EQ_INT(sessd_db_migrate(raw), -EIO);
	g_prepare_fail_after = -1;
	ASSERT_EQ_INT(sqlite3_close(raw), SQLITE_OK);
	ASSERT_EQ_INT(unlink(path_lastlog), 0);
	return 0;
}

static int
test_oversized_identifier_validation(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_filter  filter = { 0 };
	struct sessd_lastlog_t       lastlog;
	struct sessd_event_lookup_t  lookup;
	struct sessd_session_t      *sessions = NULL;
	struct sessd_failed_t       *faileds = NULL;
	struct sessd_lastlog_info_t *lastlogs = NULL;
	char                         long_user[SESSD_MAX_USER_LEN + 1U];
	char                         long_uuid[SESSD_UUID_STR_LEN + 2U];
	char                         long_boot[SESSD_MAX_BOOT_ID_LEN + 1U];
	int64_t                      value = 0;
	int64_t                      closed = 0;
	size_t                       count = 0;

	for (size_t index = 0; index < SESSD_MAX_USER_LEN; ++index) {
		long_user[index] = 'u';
	}
	long_user[SESSD_MAX_USER_LEN] = '\0';
	for (size_t index = 0; index <= SESSD_UUID_STR_LEN; ++index) {
		long_uuid[index] = 'x';
	}
	long_uuid[SESSD_UUID_STR_LEN + 1U] = '\0';
	for (size_t index = 0; index < SESSD_MAX_BOOT_ID_LEN; ++index) {
		long_boot[index] = 'b';
	}
	long_boot[SESSD_MAX_BOOT_ID_LEN] = '\0';

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	filter.user = long_user;
	ASSERT_EQ_INT(sessd_db_session_list(db, &filter, &sessions, &count), -EINVAL);
	ASSERT_EQ_INT(sessd_db_failed_list(db, &filter, &faileds, &count), -EINVAL);
	ASSERT_EQ_INT(sessd_db_lastlog_list(db, long_user, &lastlogs, &count), -EINVAL);
	ASSERT_EQ_INT(sessd_db_lastlog_get(db, long_user, &lastlog), -EINVAL);
	ASSERT_EQ_INT(sessd_db_event_find_by_event_id(db, long_uuid, &lookup), -EINVAL);
	ASSERT_EQ_INT(sessd_db_session_login_time(db, long_uuid, &value), -EINVAL);
	ASSERT_EQ_INT(sessd_db_event_confirm(db, long_uuid), -EINVAL);
	ASSERT_EQ_INT(sessd_db_event_close(db, long_uuid, 0), -EINVAL);
	ASSERT_EQ_INT(sessd_db_session_close_boot_mismatch(db, long_boot, &closed), -EINVAL);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_reject_incomplete_current_schema(void)
{
	char             path_lastlog[] = "/tmp/sessd-db-no-lastlog-XXXXXX";
	char             path_column[] = "/tmp/sessd-db-no-container-XXXXXX";
	char             path_type[] = "/tmp/sessd-db-wrong-type-XXXXXX";
	char             path_type_lower[] = "/tmp/sessd-db-lower-type-XXXXXX";
	struct sessd_db *db = NULL;
	sqlite3         *raw = NULL;

	ASSERT_EQ_INT(make_temp_path(path_lastlog), 0);
	ASSERT_EQ_INT(sessd_db_open(path_lastlog, &db), 0);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	ASSERT_EQ_INT(sqlite3_open(path_lastlog, &raw), SQLITE_OK);
	ASSERT_EQ_INT(sqlite3_exec(raw, "DROP TABLE lastlog", NULL, NULL, NULL), SQLITE_OK);
	ASSERT_EQ_INT(sqlite3_close(raw), SQLITE_OK);
	ASSERT_EQ_INT(sessd_db_open(path_lastlog, &db), -ENOTSUP);
	ASSERT_TRUE(db == NULL);
	ASSERT_EQ_INT(unlink(path_lastlog), 0);

	ASSERT_EQ_INT(make_temp_path(path_column), 0);
	ASSERT_EQ_INT(sessd_db_open(path_column, &db), 0);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	ASSERT_EQ_INT(sqlite3_open(path_column, &raw), SQLITE_OK);
	ASSERT_EQ_INT(sqlite3_exec(raw,
	                           "ALTER TABLE events RENAME COLUMN container TO container_old",
	                           NULL, NULL, NULL),
	              SQLITE_OK);
	ASSERT_EQ_INT(sqlite3_close(raw), SQLITE_OK);
	ASSERT_EQ_INT(sessd_db_open(path_column, &db), -ENOTSUP);
	ASSERT_TRUE(db == NULL);
	ASSERT_EQ_INT(unlink(path_column), 0);

	ASSERT_EQ_INT(make_temp_path(path_type), 0);
	ASSERT_EQ_INT(sessd_db_open(path_type, &db), 0);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	ASSERT_EQ_INT(sqlite3_open(path_type, &raw), SQLITE_OK);
	ASSERT_EQ_INT(
		sqlite3_exec(raw,
		             "ALTER TABLE lastlog RENAME COLUMN last_timestamp_us TO last_ts_old",
		             NULL, NULL, NULL),
		SQLITE_OK);
	ASSERT_EQ_INT(sqlite3_exec(raw, "ALTER TABLE lastlog ADD COLUMN last_timestamp_us TEXT",
	                           NULL, NULL, NULL),
	              SQLITE_OK);
	ASSERT_EQ_INT(sqlite3_close(raw), SQLITE_OK);
	ASSERT_EQ_INT(sessd_db_open(path_type, &db), -ENOTSUP);
	ASSERT_TRUE(db == NULL);
	ASSERT_EQ_INT(unlink(path_type), 0);

	ASSERT_EQ_INT(make_temp_path(path_type_lower), 0);
	ASSERT_EQ_INT(sessd_db_open(path_type_lower, &db), 0);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	ASSERT_EQ_INT(sqlite3_open(path_type_lower, &raw), SQLITE_OK);
	ASSERT_EQ_INT(
		sqlite3_exec(raw,
		             "ALTER TABLE lastlog RENAME COLUMN last_timestamp_us TO last_ts_old",
		             NULL, NULL, NULL),
		SQLITE_OK);
	ASSERT_EQ_INT(sqlite3_exec(raw, "ALTER TABLE lastlog ADD COLUMN last_timestamp_us integer",
	                           NULL, NULL, NULL),
	              SQLITE_OK);
	ASSERT_EQ_INT(sqlite3_close(raw), SQLITE_OK);
	ASSERT_EQ_INT(sessd_db_open(path_type_lower, &db), 0);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	ASSERT_EQ_INT(unlink(path_type_lower), 0);
	return 0;
}

static int
test_quick_check_multiple_errors(void)
{
	char             path[] = "/tmp/sessd-db-quick-multi-XXXXXX";
	struct sessd_db *db = NULL;
	sqlite3         *handle;
	sqlite3_stmt    *statement = NULL;
	unsigned char    junk[4096];
	char             message[256];
	int              rows = 0;
	int              fd;
	int              rc;

	ASSERT_EQ_INT(make_temp_path(path), 0);
	ASSERT_EQ_INT(sessd_db_open(path, &db), 0);
	ASSERT_EQ_INT(exec_raw(db, "PRAGMA journal_mode = DELETE"), SQLITE_OK);
	rc = exec_raw(
		db, "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 400) "
		    "INSERT INTO events (event_id, session_id, timestamp_us, type, status, user, "
		    "created_us) SELECT 'e' || x, 's' || x, x, 1, 1, 'alice', x FROM c");
	ASSERT_EQ_INT(rc, SQLITE_OK);
	ASSERT_EQ_INT(sessd_db_close(db), 0);

	for (size_t index = 0; index < sizeof(junk); ++index) {
		junk[index] = 0xffU;
	}
	fd = open(path, O_RDWR);
	ASSERT_TRUE(fd >= 0);
	off_t file_size = lseek(fd, 0, SEEK_END);
	ASSERT_TRUE(file_size > 8192);
	/* Corrupt every page after the header. Which pages hold live btree data
	 * depends on the SQLite version and page layout, so a fixed offset list
	 * can miss them entirely. */
	for (off_t offset = 4096; offset < file_size; offset += 4096) {
		ASSERT_TRUE(lseek(fd, offset, SEEK_SET) == offset);
		ASSERT_TRUE(write(fd, junk, sizeof(junk)) == (ssize_t)sizeof(junk));
	}
	ASSERT_EQ_INT(close(fd), 0);

	ASSERT_EQ_INT(sessd_db_open_readonly(path, &db), 0);
	handle = sessd_db_raw_handle(db);
	ASSERT_TRUE(handle != NULL);
	rc = sqlite3_prepare_v2(handle, "PRAGMA quick_check", -1, &statement, NULL);
	ASSERT_EQ_INT(rc, SQLITE_OK);
	while (sqlite3_step(statement) == SQLITE_ROW) {
		rows += 1;
	}
	(void)sqlite3_finalize(statement);
	ASSERT_TRUE(rows >= 1);
	ASSERT_EQ_INT(sessd_db_quick_check_limited(db, 0, 0, message, sizeof(message)), 1);
	g_step_fail_code = SQLITE_IOERR;
	g_step_fail_after = 1;
	ASSERT_EQ_INT(sessd_db_quick_check_limited(db, 0, 0, message, sizeof(message)), 1);
	g_step_fail_code = -1;
	g_step_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_optional_empty_strings_are_null(void)
{
	struct sessd_db     *db = NULL;
	struct sessd_event_t event;
	int                  all_null = 0;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	event = make_login("optional-empty", "alice", 1000, SESSD_EVENT_CONFIRMED);
	event.tty = "";
	event.host = "";
	event.service = "";
	event.source_ip = "";
	event.container = "";
	event.boot_id = "";
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	ASSERT_EQ_INT(
		raw_query_int(db,
		              "SELECT (tty IS NULL) AND (host IS NULL) AND (service IS NULL) AND "
		              "(source_ip IS NULL) AND (container IS NULL) AND (boot_id IS NULL) "
		              "FROM events WHERE session_id = 'optional-empty'",
		              &all_null),
		0);
	ASSERT_EQ_INT(all_null, 1);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_insert_rowid_with_trigger(void)
{
	char                        path[] = "/tmp/sessd-db-rowid-XXXXXX";
	struct sessd_db            *db = NULL;
	struct sessd_event_t        event;
	struct sessd_lastlog_info_t entry = { 0 };
	int64_t                     out_id = 0;
	int                         event_id = 0;

	ASSERT_EQ_INT(make_temp_path(path), 0);
	ASSERT_EQ_INT(sessd_db_open(path, &db), 0);
	entry.user[0] = 'b';
	entry.user[1] = '\0';
	entry.last_login_us = 1;
	ASSERT_EQ_INT(sessd_db_lastlog_upsert(db, &entry), 0);

	event = make_login("rowid-1", "alice", 1000, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, &out_id), 0);
	ASSERT_EQ_INT(
		raw_query_int(db, "SELECT id FROM events WHERE session_id = 'rowid-1'", &event_id),
		0);
	/* The lastlog trigger inserts a row; last_insert_rowid must still point at
	 * the events row. */
	ASSERT_TRUE(out_id == (int64_t)event_id);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_empty_path_rejected(void)
{
	struct sessd_db *db = NULL;

	ASSERT_EQ_INT(sessd_db_open("", &db), -EINVAL);
	ASSERT_TRUE(db == NULL);
	ASSERT_EQ_INT(sessd_db_open_readonly("", &db), -EINVAL);
	ASSERT_TRUE(db == NULL);
	return 0;
}

static int
test_session_read_model_consistency(void)
{
	struct sessd_db        *db = NULL;
	struct sessd_event_t    event;
	struct sessd_session_t *rows = NULL;
	size_t                  count = 0;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(
		exec_raw(db,
		         "INSERT INTO events (event_id, session_id, timestamp_us, type, status, "
		         "user, "
		         "created_us) VALUES ('external-closed', 'external-closed', 1000, 1, 2, "
		         "'alice', 1000)"),
		SQLITE_OK);
	event = make_login("reboot-1", "reboot", 2000, SESSD_EVENT_CONFIRMED);
	event.type = SESSD_EVENT_REBOOT;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);

	ASSERT_EQ_INT(sessd_db_session_list(db, NULL, &rows, &count), 0);
	ASSERT_EQ_INT((int)count, 2);
	ASSERT_TRUE(strcmp(rows[0].session_id, "reboot-1") == 0);
	ASSERT_TRUE(!rows[0].still_logged_in);
	ASSERT_TRUE(strcmp(rows[1].session_id, "external-closed") == 0);
	ASSERT_TRUE(!rows[1].still_logged_in);
	sessd_db_sessions_free(rows);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_session_state_transitions(void)
{
	struct sessd_db            *db = NULL;
	struct sessd_event_t        event;
	struct sessd_event_lookup_t lookup;
	int64_t                     aborted = 0;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);

	event = make_login("state-aborted", "alice", 1000, SESSD_EVENT_PENDING);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	ASSERT_EQ_INT(sessd_db_event_abort_expired(db, 2000, &aborted), 0);
	ASSERT_EQ_INT((int)aborted, 1);
	ASSERT_EQ_INT(sessd_db_event_confirm(db, "state-aborted"), -ENOENT);
	ASSERT_EQ_INT(sessd_db_event_close(db, "state-aborted", 1500), -ENOENT);
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(db, "state-aborted", &lookup), 0);
	ASSERT_EQ_INT(lookup.status, SESSD_EVENT_ABORTED);

	event = make_login("state-confirmed", "alice", 2000, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	ASSERT_EQ_INT(sessd_db_event_close(db, "state-confirmed", 2500), 0);
	ASSERT_EQ_INT(sessd_db_event_close(db, "state-confirmed", 2600), -ENOENT);
	ASSERT_EQ_INT(sessd_db_event_confirm(db, "state-confirmed"), -ENOENT);

	event = make_login("state-pending-close", "alice", 3000, SESSD_EVENT_PENDING);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	ASSERT_EQ_INT(sessd_db_event_close(db, "state-pending-close", 3500), -ENOENT);
	ASSERT_EQ_INT(sessd_db_event_confirm(db, "state-pending-close"), 0);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_close_by_pid_unknown_start(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_event_t         event;
	struct sessd_open_session_t *open = NULL;
	size_t                       open_count = 0;
	int64_t                      closed = 0;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);

	event = make_login("unknown-start", "alice", 1000, SESSD_EVENT_CONFIRMED);
	event.pid = 777;
	event.pid_start_ticks = 0;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	/* A recorded start time of 0 means "unknown" and never matches, even
	 * against a non-zero caller-supplied start time. */
	ASSERT_EQ_INT(sessd_db_session_close_by_pid(db, 777, 9999, true, &closed), 0);
	ASSERT_EQ_INT((int)closed, 0);

	event = make_login("known-start", "bob", 2000, SESSD_EVENT_CONFIRMED);
	event.pid = 888;
	event.pid_start_ticks = 4242;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	ASSERT_EQ_INT(sessd_db_session_close_by_pid(db, 888, 4243, true, &closed), 0);
	ASSERT_EQ_INT((int)closed, 0);
	ASSERT_EQ_INT(sessd_db_session_close_by_pid(db, 888, 4242, true, &closed), 0);
	ASSERT_EQ_INT((int)closed, 1);

	event = make_login("reused-pid-old", "carol", 3000, SESSD_EVENT_CONFIRMED);
	event.pid = 999;
	event.pid_start_ticks = 1111;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	event = make_login("reused-pid-new", "dave", 4000, SESSD_EVENT_CONFIRMED);
	event.pid = 999;
	event.pid_start_ticks = 2222;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);

	/* With a specific start time only that session is closed. The unknown-start
	 * row is left open: 0 is never a wildcard for match=true. */
	ASSERT_EQ_INT(sessd_db_session_close_by_pid(db, 999, 1111, true, &closed), 0);
	ASSERT_EQ_INT((int)closed, 1);
	ASSERT_EQ_INT(sessd_db_session_list_open(db, &open, &open_count), 0);
	ASSERT_EQ_INT((int)open_count, 2);
	sessd_db_open_sessions_free(open);

	/* Without a start time the remaining session for the PID is closed. */
	ASSERT_EQ_INT(sessd_db_session_close_by_pid(db, 999, 0, false, &closed), 0);
	ASSERT_EQ_INT((int)closed, 1);
	ASSERT_EQ_INT(sessd_db_session_list_open(db, &open, &open_count), 0);
	ASSERT_EQ_INT((int)open_count, 1);
	sessd_db_open_sessions_free(open);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_close_by_pid_start_ticks_fail_closed(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_event_t         event;
	struct sessd_open_session_t *open = NULL;
	size_t                       open_count = 0;
	int64_t                      closed = 0;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);

	event = make_login("pid-reuse", "alice", 1000, SESSD_EVENT_CONFIRMED);
	event.pid = 100;
	event.pid_start_ticks = 500;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);

	/* Unknown start time (0) with match=true must close nothing: 0 is not a
	 * wildcard, so a failed /proc read cannot close a reused PID's session. */
	ASSERT_EQ_INT(sessd_db_session_close_by_pid(db, 100, 0, true, &closed), 0);
	ASSERT_EQ_INT((int)closed, 0);
	ASSERT_EQ_INT(sessd_db_session_list_open(db, &open, &open_count), 0);
	ASSERT_EQ_INT((int)open_count, 1);
	sessd_db_open_sessions_free(open);

	/* A negative start time is still rejected when matching is requested, so a
	 * bogus /proc value cannot sneak through as a wildcard. */
	ASSERT_EQ_INT(sessd_db_session_close_by_pid(db, 100, -1, true, &closed), -EINVAL);
	ASSERT_EQ_INT((int)closed, 0);

	/* An exact start-time match closes the row, proving the ticks comparison is
	 * really applied and not just bound. */
	ASSERT_EQ_INT(sessd_db_session_close_by_pid(db, 100, 500, true, &closed), 0);
	ASSERT_EQ_INT((int)closed, 1);

	/* Legacy match=false path ignores the stored start time entirely. */
	event = make_login("pid-reuse-legacy", "bob", 2000, SESSD_EVENT_CONFIRMED);
	event.pid = 100;
	event.pid_start_ticks = 700;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	ASSERT_EQ_INT(sessd_db_session_close_by_pid(db, 100, 0, false, &closed), 0);
	ASSERT_EQ_INT((int)closed, 1);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_prune_keeps_pending(void)
{
	struct sessd_db            *db = NULL;
	struct sessd_event_t        event;
	struct sessd_event_lookup_t lookup;
	int64_t                     deleted = 0;
	int64_t                     aborted = 0;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	event = make_login("pending-old", "alice", 1000, SESSD_EVENT_PENDING);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	event = make_login("aborted-old", "bob", 1000, SESSD_EVENT_ABORTED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);

	ASSERT_EQ_INT(sessd_db_prune_before(db, 2000, &deleted), 0);
	ASSERT_EQ_INT((int)deleted, 1);
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(db, "pending-old", &lookup), 0);
	ASSERT_EQ_INT(lookup.status, SESSD_EVENT_PENDING);
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(db, "aborted-old", &lookup), -ENOENT);

	ASSERT_EQ_INT(sessd_db_event_abort_expired(db, 2000, &aborted), 0);
	ASSERT_EQ_INT((int)aborted, 1);
	ASSERT_EQ_INT(sessd_db_prune_before(db, 2000, &deleted), 0);
	ASSERT_EQ_INT((int)deleted, 1);
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(db, "pending-old", &lookup), -ENOENT);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_prune_keeps_confirmed(void)
{
	struct sessd_db            *db = NULL;
	struct sessd_event_t        event;
	struct sessd_event_lookup_t lookup;
	int64_t                     deleted = 0;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	event = make_login("confirmed-old", "alice", 1000, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	event = make_login("closed-old", "bob", 1000, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	ASSERT_EQ_INT(sessd_db_event_close(db, "closed-old", 1500), 0);

	ASSERT_EQ_INT(sessd_db_prune_before(db, 2000, &deleted), 0);
	ASSERT_EQ_INT((int)deleted, 1);
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(db, "confirmed-old", &lookup), 0);
	ASSERT_EQ_INT(lookup.status, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(db, "closed-old", &lookup), -ENOENT);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_event_type_status_matrix(void)
{
	struct sessd_db     *db = NULL;
	struct sessd_event_t event;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);

	event = make_login("matrix-reboot-pending", "reboot", 1000, SESSD_EVENT_PENDING);
	event.type = SESSD_EVENT_REBOOT;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	event = make_login("matrix-reboot-aborted", "reboot", 1000, SESSD_EVENT_ABORTED);
	event.type = SESSD_EVENT_REBOOT;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	event = make_login("matrix-reboot-open", "reboot", 1000, SESSD_EVENT_CONFIRMED);
	event.type = SESSD_EVENT_REBOOT;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	event = make_login("matrix-reboot-closed", "reboot", 1000, SESSD_EVENT_CLOSED);
	event.type = SESSD_EVENT_REBOOT;
	event.logout_us = 1000;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);

	event = make_login("matrix-failed-confirmed", "alice", 2000, SESSD_EVENT_CONFIRMED);
	event.type = SESSD_EVENT_FAILED;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	event = make_login("matrix-failed-time", "alice", 2000, SESSD_EVENT_CLOSED);
	event.type = SESSD_EVENT_FAILED;
	event.logout_us = 1999;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EINVAL);
	event = make_login("matrix-failed-ok", "alice", 2000, SESSD_EVENT_CLOSED);
	event.type = SESSD_EVENT_FAILED;
	event.logout_us = 2000;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_unbounded_row_limit(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_open_session_t *open = NULL;
	struct sessd_session_t      *sessions = NULL;
	struct sessd_lastlog_info_t *lastlogs = NULL;
	size_t                       count = 0;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(exec_raw(db, "DROP TRIGGER trg_lastlog_on_insert"), SQLITE_OK);
	ASSERT_EQ_INT(exec_raw(db, "DROP TRIGGER trg_lastlog_on_confirm"), SQLITE_OK);
	ASSERT_EQ_INT(
		exec_raw(db, "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE "
		             "x < 100001) "
		             "INSERT INTO events (event_id, session_id, timestamp_us, type, "
		             "status, user, "
		             "created_us) SELECT 'e' || x, 's' || x, x, 1, 1, 'u' || x, x FROM c"),
		SQLITE_OK);
	ASSERT_EQ_INT(
		exec_raw(db,
		         "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < "
		         "100001) "
		         "INSERT INTO lastlog (user, last_timestamp_us) SELECT 'u' || x, x FROM c"),
		SQLITE_OK);

	ASSERT_EQ_INT(sessd_db_session_list_open(db, &open, &count), -ENOMEM);
	ASSERT_TRUE(open == NULL);
	ASSERT_EQ_INT((int)count, 0);
	ASSERT_EQ_INT(sessd_db_session_list_active(db, &sessions, &count), -ENOMEM);
	ASSERT_TRUE(sessions == NULL);
	ASSERT_EQ_INT((int)count, 0);
	ASSERT_EQ_INT(sessd_db_lastlog_list(db, NULL, &lastlogs, &count), -ENOMEM);
	ASSERT_TRUE(lastlogs == NULL);
	ASSERT_EQ_INT((int)count, 0);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

/* A bare -EIO would be classified as io_error and lose the readonly/corruption
 * reason, so every prepare/bind path on a write must preserve that reason. */
static int
test_write_prepare_bind_maps_degraded_reason(void)
{
	struct sessd_db            *db = NULL;
	struct sessd_event_t        event;
	struct sessd_lastlog_info_t entry = { 0 };
	int64_t                     value = 0;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);

	event = make_login("map-insert", "alice", 1000, SESSD_EVENT_CONFIRMED);
	g_prepare_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EIO);
	ASSERT_EQ_INT(sessd_db_take_last_error(db), SESSD_DB_DEGRADED_IO_ERROR);
	g_bind_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EIO);
	ASSERT_EQ_INT(sessd_db_take_last_error(db), SESSD_DB_DEGRADED_IO_ERROR);
	g_bind_fail_after = -1;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);

	/* A constraint violation keeps its -EEXIST contract and does not set a
	 * degraded reason. */
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), -EEXIST);
	ASSERT_EQ_INT(sessd_db_take_last_error(db), SESSD_DB_DEGRADED_NONE);

	event = make_login("map-confirm", "alice", 1100, SESSD_EVENT_PENDING);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	g_prepare_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_event_confirm(db, "map-confirm"), -EIO);
	ASSERT_EQ_INT(sessd_db_take_last_error(db), SESSD_DB_DEGRADED_IO_ERROR);
	g_bind_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_event_confirm(db, "map-confirm"), -EIO);
	ASSERT_EQ_INT(sessd_db_take_last_error(db), SESSD_DB_DEGRADED_IO_ERROR);
	g_bind_fail_after = -1;
	ASSERT_EQ_INT(sessd_db_event_confirm(db, "map-confirm"), 0);

	g_prepare_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_event_close(db, "map-confirm", 1200), -EIO);
	ASSERT_EQ_INT(sessd_db_take_last_error(db), SESSD_DB_DEGRADED_IO_ERROR);
	g_bind_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_event_close(db, "map-confirm", 1200), -EIO);
	ASSERT_EQ_INT(sessd_db_take_last_error(db), SESSD_DB_DEGRADED_IO_ERROR);
	g_bind_fail_after = -1;

	event = make_login("map-abort", "alice", 1300, SESSD_EVENT_PENDING);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	g_prepare_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_event_abort_expired(db, 2000, &value), -EIO);
	ASSERT_EQ_INT(sessd_db_take_last_error(db), SESSD_DB_DEGRADED_IO_ERROR);
	g_bind_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_event_abort_expired(db, 2000, &value), -EIO);
	ASSERT_EQ_INT(sessd_db_take_last_error(db), SESSD_DB_DEGRADED_IO_ERROR);
	g_bind_fail_after = -1;

	event = make_login("map-pid", "alice", 1400, SESSD_EVENT_CONFIRMED);
	event.pid = 4321;
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	g_prepare_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_session_close_by_pid(db, 4321, 0, false, &value), -EIO);
	ASSERT_EQ_INT(sessd_db_take_last_error(db), SESSD_DB_DEGRADED_IO_ERROR);
	g_bind_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_session_close_by_pid(db, 4321, 0, false, &value), -EIO);
	ASSERT_EQ_INT(sessd_db_take_last_error(db), SESSD_DB_DEGRADED_IO_ERROR);
	g_bind_fail_after = -1;

	event = make_login("map-boot", "alice", 1500, SESSD_EVENT_CONFIRMED);
	event.boot_id = "boot-map";
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	g_prepare_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_session_close_boot_mismatch(db, "other-boot", &value), -EIO);
	ASSERT_EQ_INT(sessd_db_take_last_error(db), SESSD_DB_DEGRADED_IO_ERROR);
	g_bind_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_session_close_boot_mismatch(db, "other-boot", &value), -EIO);
	ASSERT_EQ_INT(sessd_db_take_last_error(db), SESSD_DB_DEGRADED_IO_ERROR);
	g_bind_fail_after = -1;

	entry.user[0] = 'a';
	entry.user[1] = 'l';
	entry.user[2] = 'i';
	entry.user[3] = 'c';
	entry.user[4] = 'e';
	entry.last_login_us = 1600;
	g_prepare_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_lastlog_upsert(db, &entry), -EIO);
	ASSERT_EQ_INT(sessd_db_take_last_error(db), SESSD_DB_DEGRADED_IO_ERROR);
	g_bind_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_lastlog_upsert(db, &entry), -EIO);
	ASSERT_EQ_INT(sessd_db_take_last_error(db), SESSD_DB_DEGRADED_IO_ERROR);
	g_bind_fail_after = -1;

	g_prepare_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_prune_before(db, 2000, &value), -EIO);
	ASSERT_EQ_INT(sessd_db_take_last_error(db), SESSD_DB_DEGRADED_IO_ERROR);
	g_bind_fail_after = 0;
	ASSERT_EQ_INT(sessd_db_prune_before(db, 2000, &value), -EIO);
	ASSERT_EQ_INT(sessd_db_take_last_error(db), SESSD_DB_DEGRADED_IO_ERROR);
	g_bind_fail_after = -1;
	g_prepare_fail_after = -1;

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

/* A zero (or negative) logout_us must be rejected before any SQL. */
static int
test_event_close_rejects_zero_logout(void)
{
	struct sessd_db            *db = NULL;
	struct sessd_event_t        event;
	struct sessd_event_lookup_t lookup;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	event = make_login("zero-logout", "alice", 1000, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	ASSERT_EQ_INT(sessd_db_event_close(db, "zero-logout", 0), -EINVAL);
	ASSERT_EQ_INT(sessd_db_event_close(db, "zero-logout", -1), -EINVAL);
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(db, "zero-logout", &lookup), 0);
	ASSERT_EQ_INT(lookup.status, SESSD_EVENT_CONFIRMED);
	ASSERT_EQ_INT(sessd_db_event_close(db, "zero-logout", 1500), 0);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

/* Only one read-write owner may hold a file-backed database. */
static int
test_single_owner_lock(void)
{
	char             path[] = "/tmp/sessd-db-lock-XXXXXX";
	char             lock_path[sizeof(path) + sizeof(".lock")];
	struct sessd_db *first = NULL;
	struct sessd_db *second = NULL;
	struct sessd_db *memory = NULL;

	ASSERT_EQ_INT(make_temp_path(path), 0);
	(void)snprintf(lock_path, sizeof(lock_path), "%s.lock", path);

	ASSERT_EQ_INT(sessd_db_open(path, &first), 0);
	ASSERT_TRUE(first != NULL);
	ASSERT_EQ_INT(sessd_db_open(path, &second), -EBUSY);
	ASSERT_TRUE(second == NULL);
	/* In-memory databases are independent and never lock each other. */
	ASSERT_EQ_INT(sessd_db_open(":memory:", &memory), 0);
	ASSERT_EQ_INT(sessd_db_close(memory), 0);

	ASSERT_EQ_INT(sessd_db_close(first), 0);
	ASSERT_EQ_INT(sessd_db_open(path, &second), 0);
	ASSERT_TRUE(second != NULL);
	ASSERT_EQ_INT(sessd_db_close(second), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	ASSERT_EQ_INT(unlink(lock_path), 0);
	return 0;
}

/* A truncated quick_check message keeps a prefix of the diagnostic
 * instead of clearing it when the value does not fit. */
static int
test_quick_check_truncated_diagnostic(void)
{
	char             path[64];
	struct sessd_db *db = NULL;
	char             full[512];
	char             short_message[12];

	ASSERT_EQ_INT(make_corrupt_db(path, sizeof(path)), 0);
	ASSERT_EQ_INT(sessd_db_open_readonly(path, &db), 0);
	ASSERT_EQ_INT(sessd_db_quick_check(db, full, sizeof(full)), 1);
	ASSERT_TRUE(full[0] != '\0');
	ASSERT_TRUE(strlen(full) > sizeof(short_message));

	for (size_t index = 0; index < sizeof(short_message); ++index) {
		short_message[index] = 'x';
	}
	ASSERT_EQ_INT(sessd_db_quick_check(db, short_message, sizeof(short_message)), 1);
	ASSERT_TRUE(short_message[0] != '\0');
	ASSERT_TRUE(short_message[sizeof(short_message) - 1U] == '\0');
	ASSERT_TRUE(strncmp(short_message, full, sizeof(short_message) - 1U) == 0);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

/* Auto_vacuum is intentionally not enabled (it was a no-op on an
 * already-created file and changed on-disk diagnostics when enabled). The
 * safer choice keeps the original page layout; space is reclaimed by the
 * explicit vacuum path. Pruning stays correct across batches. */
static int
test_prune_page_layout(void)
{
	char                 path[] = "/tmp/sessd-db-freelist-XXXXXX";
	struct sessd_db     *db = NULL;
	struct sessd_event_t event;
	char                 id[32];
	int                  before = 0;
	int                  after = 0;
	int64_t              deleted = 0;

	ASSERT_EQ_INT(make_temp_path(path), 0);
	ASSERT_EQ_INT(sessd_db_open(path, &db), 0);
	for (int index = 0; index < 200; ++index) {
		(void)snprintf(id, sizeof(id), "freelist-%d", index);
		event = make_login(id, "alice", 1000 + index, SESSD_EVENT_CLOSED);
		event.logout_us = 1000 + index;
		ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);
	}
	ASSERT_EQ_INT(exec_raw(db, "PRAGMA wal_checkpoint(TRUNCATE)"), SQLITE_OK);
	ASSERT_EQ_INT(raw_query_int(db, "PRAGMA freelist_count", &before), 0);
	ASSERT_EQ_INT(sessd_db_prune_before(db, 5000, &deleted), 0);
	ASSERT_TRUE(deleted > 0);
	ASSERT_EQ_INT(raw_query_int(db, "PRAGMA freelist_count", &after), 0);
	ASSERT_TRUE(after >= before);
	{
		int auto_vacuum = -1;

		ASSERT_EQ_INT(raw_query_int(db, "PRAGMA auto_vacuum", &auto_vacuum), 0);
		ASSERT_EQ_INT(auto_vacuum, 0);
	}
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	ASSERT_EQ_INT(unlink_at_path(path, ".lock"), 0);
	return 0;
}

/* Retention bounds clamp to safe values, and abort_expired failures must
 * degrade the session layer instead of being swallowed: both are part of the
 * session layer's contract. */
static int
test_session_retention_and_db_failure(void)
{
	char                         path[] = "/tmp/sessd-session-failure-XXXXXX";
	struct sessd_session_manager manager;
	struct sessd_db             *db = NULL;
	int64_t                      aborted = -1;

	ASSERT_EQ_INT(sessd_session_init(NULL, NULL, SESSD_SESSION_DEFAULT_TIMEOUT_US), -EINVAL);
	ASSERT_EQ_INT(make_temp_path(path), 0);
	ASSERT_EQ_INT(sessd_db_open(path, &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);

	sessd_session_set_retention_days(&manager, 0U);
	ASSERT_EQ_INT((int)manager.retention_days, (int)SESSD_SESSION_DEFAULT_RETENTION_DAYS);
	sessd_session_set_retention_days(&manager, 7U);
	ASSERT_EQ_INT((int)manager.retention_days, 7);
	ASSERT_EQ_INT((int)sessd_session_retention_window_us(&manager),
	              (int)(INT64_C(7) * SESSD_USEC_PER_DAY));
	sessd_session_set_retention_days(&manager, 40000U);
	ASSERT_EQ_INT((int)manager.retention_days, (int)SESSD_SESSION_MAX_RETENTION_DAYS);
	manager.retention_days = UINT_MAX;
	ASSERT_TRUE(sessd_session_retention_window_us(&manager) ==
	            (int64_t)SESSD_SESSION_MAX_RETENTION_DAYS * SESSD_USEC_PER_DAY);
	ASSERT_EQ_INT(sessd_session_retention_window_us(NULL), 0);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	db = NULL;
	ASSERT_EQ_INT(sessd_db_open(path, &db), 0);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	ASSERT_EQ_INT(sessd_db_open_readonly(path, &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	ASSERT_EQ_INT(sessd_session_abort_expired(&manager, 0, &aborted), -EIO);
	ASSERT_TRUE(manager.db_degraded);
	ASSERT_TRUE(!manager.db_ok);
	ASSERT_EQ_INT(manager.db_degraded_reason, SESSD_DB_DEGRADED_READONLY);

	/* The exported helper must apply the same sticky policy, otherwise callers
	 * that use it instead of the session manager would see a clean state. */
	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	ASSERT_EQ_INT(sessd_db_event_abort_expired(db, 0, &aborted), -EIO);
	ASSERT_EQ_INT(sessd_session_note_db_failure(&manager, -EIO), -EIO);
	ASSERT_TRUE(manager.db_degraded);
	ASSERT_EQ_INT(manager.db_degraded_reason, SESSD_DB_DEGRADED_READONLY);
	ASSERT_EQ_INT(sessd_session_note_db_failure(&manager, -EINVAL), -EINVAL);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	ASSERT_EQ_INT(unlink_at_path(path, ".lock"), 0);
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_schema_version),
	RUN_TEST(test_pending_confirm_updates_lastlog),
	RUN_TEST(test_confirmed_insert_updates_lastlog),
	RUN_TEST(test_lastlog_keeps_newer_timestamp),
	RUN_TEST(test_aborted_login_does_not_update_lastlog),
	RUN_TEST(test_close_session),
	RUN_TEST(test_duplicate_session_rejected),
	RUN_TEST(test_event_lookup_and_abort),
	RUN_TEST(test_reject_old_schemas),
	RUN_TEST(test_open_session_queries),
	RUN_TEST(test_who_active_sessions),
	RUN_TEST(test_container_read_model),
	RUN_TEST(test_last_session_model),
	RUN_TEST(test_lastlog_read_model),
	RUN_TEST(test_prune_keeps_lastlog),
	RUN_TEST(test_file_database_persists),
	RUN_TEST(test_open_and_prepare_failures),
	RUN_TEST(test_write_to_readonly_database),
	RUN_TEST(test_text_length_validation),
	RUN_TEST(test_inspection_helpers),
	RUN_TEST(test_readonly_open_guards),
	RUN_TEST(test_close_and_lookup_helpers),
	RUN_TEST(test_empty_and_limit_queries),
	RUN_TEST(test_validation_and_readonly_errors),
	RUN_TEST(test_session_list_golden),
	RUN_TEST(test_bulk_import),
	RUN_TEST(test_bulk_import_rollback),
	RUN_TEST(test_transactions),
	RUN_TEST(test_degraded_reason_names),
	RUN_TEST(test_take_last_error),
	RUN_TEST(test_quick_check_limited),
	RUN_TEST(test_quick_check_limited_timeout),
	RUN_TEST(test_reject_newer_schema),
	RUN_TEST(test_invalid_arguments),
	RUN_TEST(test_validation_with_database),
	RUN_TEST(test_empty_database_prepare_failures),
	RUN_TEST(test_not_a_database_paths),
	RUN_TEST(test_quick_check_message_buffer),
	RUN_TEST(test_injected_allocation_failures),
	RUN_TEST(test_injected_timeout_and_pragma_failures),
	RUN_TEST(test_injected_bind_failures),
	RUN_TEST(test_full_disk_write_failure),
	RUN_TEST(test_busy_write_and_quick_check),
	RUN_TEST(test_vacuum_busy),
	RUN_TEST(test_corrupt_write_failure),
	RUN_TEST(test_failed_list_query),
	RUN_TEST(test_session_limit_clamp_and_bounds),
	RUN_TEST(test_corrupt_row_text_is_cleared),
	RUN_TEST(test_migrate_failure_paths),
	RUN_TEST(test_injected_step_failures),
	RUN_TEST(test_migrate_exec_failures),
	RUN_TEST(test_all_bind_positions),
	RUN_TEST(test_lastlog_field_validation),
	RUN_TEST(test_open_pragma_stage_failures),
	RUN_TEST(test_bulk_rebuild_failure),
	RUN_TEST(test_injected_prepare_failures),
	RUN_TEST(test_oversized_identifier_validation),
	RUN_TEST(test_reject_incomplete_current_schema),
	RUN_TEST(test_quick_check_multiple_errors),
	RUN_TEST(test_session_state_transitions),
	RUN_TEST(test_session_read_model_consistency),
	RUN_TEST(test_empty_path_rejected),
	RUN_TEST(test_optional_empty_strings_are_null),
	RUN_TEST(test_insert_rowid_with_trigger),
	RUN_TEST(test_close_by_pid_unknown_start),
	RUN_TEST(test_close_by_pid_start_ticks_fail_closed),
	RUN_TEST(test_prune_keeps_pending),
	RUN_TEST(test_prune_keeps_confirmed),
	RUN_TEST(test_event_type_status_matrix),
	RUN_TEST(test_unbounded_row_limit),
	RUN_TEST(test_write_prepare_bind_maps_degraded_reason),
	RUN_TEST(test_event_close_rejects_zero_logout),
	RUN_TEST(test_single_owner_lock),
	RUN_TEST(test_quick_check_truncated_diagnostic),
	RUN_TEST(test_prune_page_layout),
	RUN_TEST(test_session_retention_and_db_failure),
};

TEST_MAIN(cases)
