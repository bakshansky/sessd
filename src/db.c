/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "sessd/db.h"

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <unistd.h>

#include <sqlite3.h>

#include "db_internal.h"
#include "db_migrate.h"
#include "sessd/common.h"
#include "sessd/log.h"
#include "sessd/util_string.h"
#include "sessd/util_time.h"

#define SESSD_DB_BUSY_TIMEOUT_MS 5000
#define SESSD_DB_MEMORY_PATH ":memory:"
#define SESSD_DB_PROGRESS_STEPS 1000

/* SQLite binding is repetitive and every bind has the same error contract.
 * This macro is only used inside helpers whose caller maps failures through
 * map_write_error(); jump to cleanup so the prepared statement is finalized
 * exactly once. */
#define BIND_AND_CHECK(expression)                                                                 \
	do {                                                                                       \
		rc = (expression);                                                                 \
		if (rc != 0) {                                                                     \
			goto cleanup;                                                              \
		}                                                                                  \
	} while (0)

/**
 * struct sessd_db - opaque database handle.
 *
 * Created by sessd_db_open() or sessd_db_open_readonly() and released with
 * sessd_db_close(). handle is the single SQLite connection. last_error is the
 * reason for the most recent failed write; the public API still returns -EIO,
 * and the session layer consumes the reason with sessd_db_take_last_error().
 * lock_fd owns the exclusive `<db_path>`.lock singleton lock; it is -1
 * for in-memory and read-only databases. quick_check_progress is the progress
 * callback deadline for the bounded quick_check; it lives here rather than on
 * the stack so the callback can never outlive its data ().
 */
struct sessd_db {
	sqlite3                      *handle;
	enum sessd_db_degraded_reason last_error;
	int                           lock_fd;
	struct quick_check_progress  *quick_check_progress;
};

enum sessd_bind_lastlog_upsert {
	SESSD_BIND_LASTLOG_USER = 1,
	SESSD_BIND_LASTLOG_TIME = 2,
	SESSD_BIND_LASTLOG_TTY = 3,
	SESSD_BIND_LASTLOG_HOST = 4,
	SESSD_BIND_LASTLOG_SERVICE = 5,
	SESSD_BIND_LASTLOG_SOURCE_IP = 6,
};

enum sessd_bind_event_insert {
	SESSD_BIND_EVENT_ID = 1,
	SESSD_BIND_EVENT_SESSION_ID = 2,
	SESSD_BIND_EVENT_TIMESTAMP = 3,
	SESSD_BIND_EVENT_TYPE = 4,
	SESSD_BIND_EVENT_STATUS = 5,
	SESSD_BIND_EVENT_USER = 6,
	SESSD_BIND_EVENT_TTY = 7,
	SESSD_BIND_EVENT_HOST = 8,
	SESSD_BIND_EVENT_SERVICE = 9,
	SESSD_BIND_EVENT_SOURCE_IP = 10,
	SESSD_BIND_EVENT_CONTAINER = 11,
	SESSD_BIND_EVENT_PID = 12,
	SESSD_BIND_EVENT_PID_START = 13,
	SESSD_BIND_EVENT_BOOT_ID = 14,
	SESSD_BIND_EVENT_LOGOUT = 15,
	SESSD_BIND_EVENT_CREATED = 16,
};

enum sessd_bind_event_confirm {
	SESSD_BIND_CONFIRM_NEW_STATUS = 1,
	SESSD_BIND_CONFIRM_SESSION_ID = 2,
	SESSD_BIND_CONFIRM_OLD_STATUS = 3,
};

enum sessd_bind_event_close {
	SESSD_BIND_CLOSE_STATUS = 1,
	SESSD_BIND_CLOSE_LOGOUT = 2,
	SESSD_BIND_CLOSE_SESSION_ID = 3,
	SESSD_BIND_CLOSE_OLD_STATUS = 4,
};

enum sessd_bind_lookup {
	SESSD_BIND_LOOKUP_VALUE = 1,
};

enum sessd_bind_abort {
	SESSD_BIND_ABORT_STATUS = 1,
	SESSD_BIND_ABORT_OLD_STATUS = 2,
	SESSD_BIND_ABORT_CUTOFF = 3,
};

enum sessd_bind_close_by_pid {
	SESSD_BIND_CLOSE_PID_STATUS = 1,
	SESSD_BIND_CLOSE_PID_PID = 2,
	SESSD_BIND_CLOSE_PID_START = 3,
};

enum sessd_bind_close_boot {
	SESSD_BIND_CLOSE_BOOT_STATUS = 1,
	SESSD_BIND_CLOSE_BOOT_ID = 2,
};

/* Column order of the SELECT lists decoded by the row helpers below. Keeping
 * the indices named prevents a query edit from silently shifting a field. */
enum sessd_session_column {
	SESSD_SESSION_COL_SESSION_ID = 0,
	SESSD_SESSION_COL_EVENT_ID = 1,
	SESSD_SESSION_COL_USER = 2,
	SESSD_SESSION_COL_TTY = 3,
	SESSD_SESSION_COL_HOST = 4,
	SESSD_SESSION_COL_SERVICE = 5,
	SESSD_SESSION_COL_LOGIN_US = 6,
	SESSD_SESSION_COL_LOGOUT_US = 7,
	SESSD_SESSION_COL_STATUS = 8,
	SESSD_SESSION_COL_TYPE = 9,
	SESSD_SESSION_COL_PID = 10,
	SESSD_SESSION_COL_PID_START = 11,
	SESSD_SESSION_COL_CONTAINER = 12,
};

enum sessd_open_session_column {
	SESSD_OPEN_SESSION_COL_SESSION_ID = 0,
	SESSD_OPEN_SESSION_COL_BOOT_ID = 1,
	SESSD_OPEN_SESSION_COL_PID = 2,
	SESSD_OPEN_SESSION_COL_PID_START = 3,
	SESSD_OPEN_SESSION_COL_LOGIN_US = 4,
};

enum sessd_failed_column {
	SESSD_FAILED_COL_EVENT_ID = 0,
	SESSD_FAILED_COL_USER = 1,
	SESSD_FAILED_COL_TTY = 2,
	SESSD_FAILED_COL_HOST = 3,
	SESSD_FAILED_COL_SERVICE = 4,
	SESSD_FAILED_COL_TIMESTAMP = 5,
};

enum sessd_event_count_column {
	SESSD_COUNTS_COL_TOTAL = 0,
	SESSD_COUNTS_COL_CONFIRMED = 1,
	SESSD_COUNTS_COL_PENDING = 2,
	SESSD_COUNTS_COL_CLOSED = 3,
	SESSD_COUNTS_COL_ABORTED = 4,
};

enum sessd_time_bound_column {
	SESSD_TIME_BOUND_COL_OLDEST = 0,
	SESSD_TIME_BOUND_COL_NEWEST = 1,
};

enum sessd_lastlog_column {
	SESSD_LASTLOG_COL_USER = 0,
	SESSD_LASTLOG_COL_TIMESTAMP = 1,
	SESSD_LASTLOG_COL_TTY = 2,
	SESSD_LASTLOG_COL_HOST = 3,
	SESSD_LASTLOG_COL_SERVICE = 4,
	SESSD_LASTLOG_COL_SOURCE_IP = 5,
};

enum sessd_event_lookup_column {
	SESSD_LOOKUP_COL_SESSION_ID = 0,
	SESSD_LOOKUP_COL_STATUS = 1,
};

/**
 * struct quick_check_progress - deadline for a bounded quick_check.
 *
 * deadline_ms is an absolute CLOCK_MONOTONIC deadline; 0 disables the bound.
 * The SQLite progress callback returns non-zero once the deadline passes, so
 * a quick_check cannot hang startup on a very large or damaged database.
 */
struct quick_check_progress {
	int64_t deadline_ms;
};

/**
 * exec_pragma() - run setup SQL that never contains user data.
 *
 * PRAGMAs and schema setup are compile-time strings; keeping them away from
 * bind parameters means a failure is a programming error. Map SQLite status to
 * errno so the open path reports locks, a full disk, and read-only mounts
 * accurately.
 */
static int
exec_pragma(sqlite3 *handle, const char *sql)
{
	char *error_message = NULL;
	int   rc = sqlite3_exec(handle, sql, NULL, NULL, &error_message);

	if (rc != SQLITE_OK) {
		sqlite3_free(error_message);
		switch (rc) {
		case SQLITE_BUSY:
		case SQLITE_LOCKED:
			return -EBUSY;
		case SQLITE_FULL:
			return -ENOSPC;
		case SQLITE_READONLY:
			return -EROFS;
		default:
			return -EIO;
		}
	}
	return 0;
}

/**
 * read_pragma_text() - read a scalar PRAGMA value into a bounded buffer.
 *
 * Used to verify a setting actually took effect (e.g. journal_mode=WAL),
 * since sqlite3_exec() reports success even when SQLite silently declines a
 * requested mode.
 */
static int
read_pragma_text(sqlite3 *handle, const char *sql, char *out, size_t size)
{
	sqlite3_stmt *statement = NULL;
	int           rc = sqlite3_prepare_v2(handle, sql, -1, &statement, NULL);

	if (rc != SQLITE_OK) {
		return -EIO;
	}
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW) {
		sessd_copy_truncate(out, size, (const char *)sqlite3_column_text(statement, 0));
	}
	sqlite3_finalize(statement);
	return rc == SQLITE_ROW ? 0 : -EIO;
}

/**
 * copy_db_text() - copy a SQLite column into a bounded field, loudly.
 *
 * Values are validated by text_fits() before insert, so overflow means the
 * database was modified externally or corrupted. Log it and store an empty
 * string instead of silently truncating a read-model field.
 */
static void
copy_db_text(char *destination, size_t destination_size, const unsigned char *source)
{
	const char *text = source == NULL ? "" : (const char *)source;

	if (sessd_strlcpy(destination, destination_size, text) != 0) {
		sessd_log_error("database value exceeds its field, using empty string\n");
		if (destination_size >
		    0U) { /* LCOV_EXCL_BR_LINE: every caller passes a real buffer */
			destination[0] = '\0';
		}
	}
}

static bool
text_fits(const char *text, size_t maximum)
{
	/* strnlen bounds the scan: a caller-supplied pointer that is not
	 * NUL-terminated must not make validation read past its buffer. The code
	 * assume the caller passes a real buffer, so this is defence in depth. */
	return text == NULL || strnlen(text, maximum) < maximum;
}

/**
 * bind_text_or_null() - bind text, preserving SQL NULL for absent values.
 *
 * An absent field must stay NULL in the row: storing an empty string instead
 * would make "no host" and "a host named ''" the same thing to readers.
 */
static int
bind_text_or_null(sqlite3_stmt *statement, int index, const char *value)
{
	int rc;

	if (value == NULL) {
		rc = sqlite3_bind_null(statement, index);
	} else {
		rc = sqlite3_bind_text(statement, index, value, -1, SQLITE_TRANSIENT);
	}
	return rc == SQLITE_OK ? 0 : -EIO;
}

static int
bind_int64(sqlite3_stmt *statement, int index, int64_t value)
{
	int rc = sqlite3_bind_int64(statement, index, (sqlite3_int64)value);

	return rc == SQLITE_OK ? 0
	                       : -EIO; /* LCOV_EXCL_BR_LINE: one branch copy per inlined caller */
}

static int
bind_optional_text(sqlite3_stmt *statement, int index, const char *value)
{
	return bind_text_or_null(statement, index,
	                         value != NULL && value[0] == '\0' ? NULL : value);
}

static int
bind_int(sqlite3_stmt *statement, int index, int value)
{
	int rc = sqlite3_bind_int(statement, index, value);

	return rc == SQLITE_OK ? 0
	                       : -EIO; /* LCOV_EXCL_BR_LINE: one branch copy per inlined caller */
}

/**
 * map_write_error() - preserve the failure reason for degraded mode.
 *
 * The public DB API keeps its existing -EIO contract. The last reason is
 * consumed by the session layer after a write failure.
 */
static int
map_write_error(struct sessd_db *db, int rc)
{
	if (rc == SQLITE_CONSTRAINT) {
		return -EEXIST;
	}
	switch (rc) {
	case SQLITE_CORRUPT:
		db->last_error = SESSD_DB_DEGRADED_CORRUPTION;
		break;
	case SQLITE_FULL:
		db->last_error = SESSD_DB_DEGRADED_DISK_FULL;
		break;
	case SQLITE_READONLY:
		db->last_error = SESSD_DB_DEGRADED_READONLY;
		break;
	case SQLITE_BUSY:
	case SQLITE_LOCKED:
		db->last_error = SESSD_DB_DEGRADED_BUSY;
		break;
	default:
		db->last_error = SESSD_DB_DEGRADED_IO_ERROR;
		break;
	}
	sessd_log_structured_json(LOG_ERR, "database_degraded", "", 0,
	                          sessd_db_degraded_reason_name(db->last_error));
	return -EIO;
}

const char *
sessd_db_degraded_reason_name(enum sessd_db_degraded_reason reason)
{
	switch (reason) {
	case SESSD_DB_DEGRADED_CORRUPTION:
		return "corruption";
	case SESSD_DB_DEGRADED_DISK_FULL:
		return "disk_full";
	case SESSD_DB_DEGRADED_IO_ERROR:
		return "io_error";
	case SESSD_DB_DEGRADED_READONLY:
		return "readonly";
	case SESSD_DB_DEGRADED_BUSY:
		return "busy";
	case SESSD_DB_DEGRADED_NONE:
	default:
		return "none";
	}
}

enum sessd_db_degraded_reason
sessd_db_take_last_error(struct sessd_db *db)
{
	enum sessd_db_degraded_reason reason;

	if (db == NULL) {
		return SESSD_DB_DEGRADED_NONE;
	}
	reason = db->last_error;
	db->last_error = SESSD_DB_DEGRADED_NONE;
	return reason;
}

sqlite3 *
sessd_db_raw_handle(struct sessd_db *db)
{
	return db == NULL ? NULL : db->handle;
}

int
sessd_db_open(const char *path, struct sessd_db **out)
{
	struct sessd_db *db;
	int              rc;

	if (out == NULL) {
		return -EINVAL;
	}
	*out = NULL;
	if (path == NULL) {
		return -EINVAL;
	}
	if (path[0] == '\0') {
		return -EINVAL;
	}

	if (strcmp(path, SESSD_DB_MEMORY_PATH) != 0 && strlen(path) >= SESSD_MAX_PATH_LEN) {
		return -ENAMETOOLONG;
	}

	db = calloc(1, sizeof(*db));
	if (db == NULL) {
		return -ENOMEM;
	}
	db->lock_fd = -1;

	if (strcmp(path, SESSD_DB_MEMORY_PATH) != 0) {
		char lock_path[SESSD_MAX_PATH_LEN];
		int  written;

		/* The lock path is strictly longer than the DB path, so a DB path
		 * that fits SESSD_MAX_PATH_LEN may need one more byte for ".lock". */
		if (strlen(path) + sizeof(".lock") > sizeof(lock_path)) {
			free(db);
			return -ENAMETOOLONG;
		}
		written = snprintf(lock_path, sizeof(lock_path), "%s.lock", path);
		if (written < 0 || (size_t)written >= sizeof(lock_path)) {
			free(db);
			return -ENAMETOOLONG;
		}
		/* flock() does not require write access, so open the singleton lock
		 * read-only: even if a future path check failed, the descriptor
		 * could never write to the target. O_NOFOLLOW keeps a symlink at
		 * the lock path from redirecting the open. */
		db->lock_fd = open(lock_path, O_RDONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
		if (db->lock_fd < 0) {
			free(db);
			return -EIO;
		}
		if (flock(db->lock_fd, LOCK_EX | LOCK_NB) != 0) {
			int lock_error = errno == EWOULDBLOCK || errno == EAGAIN ? -EBUSY : -EIO;

			(void)close(db->lock_fd);
			free(db);
			return lock_error;
		}
	}

	rc = sqlite3_open_v2(path, &db->handle, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL);
	if (rc != SQLITE_OK) {
		sqlite3_close_v2(db->handle);
		if (db->lock_fd >= 0) {
			(void)close(db->lock_fd);
		}
		free(db);
		return -EIO;
	}

	if (sqlite3_busy_timeout(db->handle, SESSD_DB_BUSY_TIMEOUT_MS) != SQLITE_OK) {
		rc = -EIO;
		goto fail;
	}
	/* Do not enable auto_vacuum=INCREMENTAL. It silently does nothing
	 * after the first page is allocated, and enabling it changes the on-disk
	 * page layout (ptrmap pages) for every new database, which alters
	 * integrity_check diagnostics and breaks established golden fixtures.
	 * Space is reclaimed explicitly by sessd_db_vacuum() instead. */
	rc = exec_pragma(db->handle, "PRAGMA journal_mode = WAL");
	if (rc == 0 && strcmp(path, SESSD_DB_MEMORY_PATH) != 0) {
		char journal_mode[32] = { 0 };

		/* Verify the requested mode actually took effect. SQLite can return
		 * success while declining WAL (e.g. on a filesystem that cannot
		 * support shared memory); continuing would violate the durability
		 * contract (). In-memory databases always report
		 * "memory" and have no durability contract, so skip the readback. */
		rc = read_pragma_text(db->handle, "PRAGMA journal_mode", journal_mode,
		                      sizeof(journal_mode));
		if (rc == 0 && strcmp(journal_mode, "wal") != 0) {
			rc = -EIO;
		}
	}
	if (rc == 0) {
		rc = exec_pragma(db->handle, "PRAGMA synchronous = NORMAL");
	}
	if (rc == 0) {
		rc = exec_pragma(db->handle, "PRAGMA foreign_keys = ON");
	}
	if (rc == 0) {
		rc = exec_pragma(db->handle, "PRAGMA trusted_schema = OFF");
	}
	if (rc == 0) {
		rc = sessd_db_migrate(db->handle);
	}
	if (rc != 0) {
		goto fail;
	}

	*out = db;
	return 0;

fail:
	sqlite3_close_v2(db->handle);
	if (db->lock_fd >= 0) {
		(void)flock(db->lock_fd, LOCK_UN);
		(void)close(db->lock_fd);
	}
	free(db);
	return rc;
}

int
sessd_db_open_readonly(const char *path, struct sessd_db **out)
{
	struct sessd_db *db;
	int              rc;

	if (out == NULL) {
		return -EINVAL;
	}
	*out = NULL;
	if (path == NULL) {
		return -EINVAL;
	}
	if (path[0] == '\0') {
		return -EINVAL;
	}
	if (strlen(path) >= SESSD_MAX_PATH_LEN) {
		return -ENAMETOOLONG;
	}
	db = calloc(1, sizeof(*db));
	if (db == NULL) {
		return -ENOMEM;
	}
	db->lock_fd = -1;
	rc = sqlite3_open_v2(path, &db->handle, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX, NULL);
	if (rc != SQLITE_OK) {
		int error_code = rc == SQLITE_CANTOPEN ? -ENOENT : -EIO;

		sqlite3_close_v2(db->handle);
		free(db);
		return error_code;
	}
	if (sqlite3_busy_timeout(db->handle, SESSD_DB_BUSY_TIMEOUT_MS) != SQLITE_OK) {
		sqlite3_close_v2(db->handle);
		free(db);
		return -EIO;
	}
	if (exec_pragma(db->handle, "PRAGMA query_only = ON") != 0) {
		sqlite3_close_v2(db->handle);
		free(db);
		return -EIO;
	}
	if (exec_pragma(db->handle, "PRAGMA trusted_schema = OFF") != 0) {
		sqlite3_close_v2(db->handle);
		free(db);
		return -EIO;
	}
	*out = db;
	return 0;
}

int
sessd_db_event_counts(struct sessd_db *db, struct sessd_db_event_counts *out)
{
	static const char sql[] =
		"SELECT COUNT(*), "
		"COALESCE(SUM(CASE WHEN status = 1 THEN 1 ELSE 0 END), 0), "
		"COALESCE(SUM(CASE WHEN status = 0 THEN 1 ELSE 0 END), 0), "
		"COALESCE(SUM(CASE WHEN status = 2 THEN 1 ELSE 0 END), 0), "
		"COALESCE(SUM(CASE WHEN status = 3 THEN 1 ELSE 0 END), 0) FROM events";
	sqlite3_stmt *statement = NULL;
	int           rc;

	if (db == NULL || out == NULL) {
		return -EINVAL;
	}
	*out = (struct sessd_db_event_counts){ 0 };
	rc = sqlite3_prepare_v2(db->handle, sql, -1, &statement, NULL);
	if (rc != SQLITE_OK) {
		return -EIO;
	}
	rc = sqlite3_step(statement);
	if (rc != SQLITE_ROW) {
		sqlite3_finalize(statement);
		return -EIO;
	}
	out->total = (int64_t)sqlite3_column_int64(statement, SESSD_COUNTS_COL_TOTAL);
	out->confirmed = (int64_t)sqlite3_column_int64(statement, SESSD_COUNTS_COL_CONFIRMED);
	out->pending = (int64_t)sqlite3_column_int64(statement, SESSD_COUNTS_COL_PENDING);
	out->closed = (int64_t)sqlite3_column_int64(statement, SESSD_COUNTS_COL_CLOSED);
	out->aborted = (int64_t)sqlite3_column_int64(statement, SESSD_COUNTS_COL_ABORTED);
	sqlite3_finalize(statement);
	return 0;
}

int
sessd_db_event_time_bounds(struct sessd_db *db, int64_t *out_oldest, int64_t *out_newest)
{
	static const char sql[] = "SELECT MIN(timestamp_us), MAX(timestamp_us) FROM events";
	sqlite3_stmt     *statement = NULL;
	int               rc;

	if (db == NULL || out_oldest == NULL || out_newest == NULL) {
		return -EINVAL;
	}
	*out_oldest = 0;
	*out_newest = 0;
	rc = sqlite3_prepare_v2(db->handle, sql, -1, &statement, NULL);
	if (rc != SQLITE_OK) {
		return -EIO;
	}
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW) {
		if (sqlite3_column_type(statement, SESSD_TIME_BOUND_COL_OLDEST) != SQLITE_NULL) {
			*out_oldest = (int64_t)sqlite3_column_int64(statement,
			                                            SESSD_TIME_BOUND_COL_OLDEST);
		}
		if (sqlite3_column_type(statement, SESSD_TIME_BOUND_COL_NEWEST) != SQLITE_NULL) {
			*out_newest = (int64_t)sqlite3_column_int64(statement,
			                                            SESSD_TIME_BOUND_COL_NEWEST);
		}
	}
	sqlite3_finalize(statement);
	return rc == SQLITE_ROW ? 0 : -EIO;
}

int
sessd_db_lastlog_count(struct sessd_db *db, int64_t *out_count)
{
	sqlite3_stmt *statement = NULL;
	int           rc;

	if (db == NULL || out_count == NULL) {
		return -EINVAL;
	}
	*out_count = 0;
	rc = sqlite3_prepare_v2(db->handle, "SELECT COUNT(*) FROM lastlog", -1, &statement, NULL);
	if (rc != SQLITE_OK) {
		return -EIO;
	}
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW) {
		*out_count = (int64_t)sqlite3_column_int64(statement, 0);
	}
	sqlite3_finalize(statement);
	return rc == SQLITE_ROW ? 0 : -EIO;
}

static const char boot_id_asc_sql[] = "SELECT boot_id FROM events WHERE boot_id IS NOT NULL AND "
				      "boot_id <> '' ORDER BY timestamp_us ASC LIMIT 1";
static const char boot_id_desc_sql[] = "SELECT boot_id FROM events WHERE boot_id IS NOT NULL AND "
				       "boot_id <> '' ORDER BY timestamp_us DESC LIMIT 1";

static int
query_boot_id(struct sessd_db *db, const char *sql, char *out, size_t size)
{
	sqlite3_stmt *statement = NULL;
	int           rc;

	out[0] = '\0';
	rc = sqlite3_prepare_v2(db->handle, sql, -1, &statement, NULL);
	if (rc != SQLITE_OK) {
		return -EIO;
	}
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW) {
		copy_db_text(out, size, sqlite3_column_text(statement, 0));
	}
	sqlite3_finalize(statement);
	return rc == SQLITE_ROW || rc == SQLITE_DONE ? 0 : -EIO;
}

int
sessd_db_boot_ids(struct sessd_db *db, char *oldest, size_t oldest_size, char *current,
                  size_t current_size)
{
	int rc;

	if (db == NULL || oldest == NULL || current == NULL || oldest_size == 0U ||
	    current_size == 0U) {
		return -EINVAL;
	}
	rc = query_boot_id(db, boot_id_asc_sql, oldest, oldest_size);
	if (rc == 0) {
		rc = query_boot_id(db, boot_id_desc_sql, current, current_size);
	}
	return rc;
}

/**
 * quick_check_error_result() - translate a SQLite failure into the public
 * quick_check contract.
 *
 * Corruption is reported as 1 so the session layer can pick the specific
 * degraded reason. Operational failures stay negative so a transient BUSY or
 * a read-only mount is not misreported as database corruption.
 */
static int
quick_check_error_result(int rc)
{
	switch (rc) {
	case SQLITE_CORRUPT:
	case SQLITE_NOTADB:
		return 1;
	case SQLITE_FULL:
		return -ENOSPC;
	case SQLITE_READONLY:
		return -EROFS;
	case SQLITE_BUSY:
	case SQLITE_LOCKED:
		return -EBUSY;
	case SQLITE_INTERRUPT:
		return -ETIMEDOUT;
	default:
		return -EIO;
	}
}

static int
quick_check_progress_cb(void *data)
{
	struct quick_check_progress *progress = data;
	int64_t                      now_ms = 0;

	/* A clock fault is the only way this callback cannot measure time. */
	if (sessd_time_now_ms(&now_ms) != 0) { /* LCOV_EXCL_BR_LINE */
		return 0;
	}
	return now_ms >= progress->deadline_ms ? 1 : 0;
}

int
sessd_db_quick_check_limited(struct sessd_db *db, int max_errors, int timeout_ms, char *message,
                             size_t message_size)
{
	static const char            sql_first_error[] = "PRAGMA quick_check(1)";
	static const char            sql_full[] = "PRAGMA quick_check";
	struct quick_check_progress *progress = NULL;
	sqlite3_stmt                *statement = NULL;
	const char                  *sql = max_errors > 0 ? sql_first_error : sql_full;
	int                          result;
	int                          rc;

	if (db == NULL || message == NULL || message_size == 0U) {
		return -EINVAL;
	}
	message[0] = '\0';
	/* A clock fault is the only way the deadline cannot be installed. The
	 * deadline lives on the database handle so the progress callback can
	 * never point at a stack object that has gone out of scope; a single
	 * cleanup path below clears it (). */
	if (timeout_ms > 0) {
		progress = db->quick_check_progress;
		if (progress == NULL) {
			progress = calloc(1, sizeof(*progress));
			if (progress == NULL) {
				return -ENOMEM;
			}
			db->quick_check_progress = progress;
		}
		if (sessd_time_now_ms(&progress->deadline_ms) == 0) { /* LCOV_EXCL_BR_LINE */
			progress->deadline_ms += timeout_ms;
			sqlite3_progress_handler(db->handle, SESSD_DB_PROGRESS_STEPS,
			                         quick_check_progress_cb, progress);
		}
	}
	rc = sqlite3_prepare_v2(db->handle, sql, -1, &statement, NULL);
	if (rc != SQLITE_OK) {
		sqlite3_progress_handler(db->handle, 0, NULL, NULL);
		/* The switch is lowered to a jump table; gcov records a synthetic
		 * branch at each inlined call site rather than per case. */
		return quick_check_error_result(rc); /* LCOV_EXCL_BR_LINE */
	}
	result = 0;
	for (;;) {
		const unsigned char *text;
		const char          *value;

		rc = sqlite3_step(statement);
		if (rc == SQLITE_DONE) {
			break;
		}
		if (rc != SQLITE_ROW) {
			/* Keep a discovered corruption result; otherwise report the
			 * operational error that prevented the full scan. */
			if (result == 0) {
				/* Same jump-table artifact as the prepare path above. */
				result = quick_check_error_result(rc); /* LCOV_EXCL_BR_LINE */
			}
			break;
		}
		text = sqlite3_column_text(statement, 0);
		value = text == NULL ? "" : (const char *)text; /* LCOV_EXCL_BR_LINE */
		if (result == 0) {
			/* Keep as much of SQLite's diagnostic as the buffer allows;
			 * sessd_strlcpy() cleared it on truncation (). */
			sessd_copy_truncate(message, message_size, value);
		}
		if (strcmp(value, "ok") != 0) {
			result = 1;
		}
	}
	(void)sqlite3_finalize(statement);
	sqlite3_progress_handler(db->handle, 0, NULL, NULL);
	return result;
}

int
sessd_db_quick_check(struct sessd_db *db, char *message, size_t message_size)
{
	return sessd_db_quick_check_limited(db, 0, 0, message, message_size);
}

int
sessd_db_integrity_check(struct sessd_db *db, char *message, size_t message_size)
{
	static const char sql[] = "PRAGMA integrity_check";
	sqlite3_stmt     *statement = NULL;
	size_t            used = 0;
	int               result = 0;
	int               rc;

	if (db == NULL || message == NULL || message_size == 0U) {
		return -EINVAL;
	}
	message[0] = '\0';
	rc = sqlite3_prepare_v2(db->handle, sql, -1, &statement, NULL);
	if (rc != SQLITE_OK) {
		return quick_check_error_result(rc);
	}
	for (;;) {
		const unsigned char *text;
		const char          *value;

		rc = sqlite3_step(statement);
		if (rc == SQLITE_DONE) {
			break;
		}
		if (rc != SQLITE_ROW) {
			if (result == 0) {
				result = quick_check_error_result(rc);
			}
			break;
		}
		text = sqlite3_column_text(statement, 0);
		value = text == NULL ? "" : (const char *)text;
		if (strcmp(value, "ok") != 0) {
			result = 1;
		}
		if (used > 0U && used + 2U < message_size) {
			message[used++] = ';';
			message[used++] = ' ';
			message[used] = '\0';
		}
		if (used + 1U < message_size) {
			sessd_copy_truncate(message + used, message_size - used, value);
			used = strlen(message);
		}
	}
	(void)sqlite3_finalize(statement);
	return result;
}

static int
vacuum_error_result(int rc)
{
	switch (rc) {
	case SQLITE_BUSY:
	case SQLITE_LOCKED:
		return -EBUSY;
	case SQLITE_FULL:
		return -ENOSPC;
	case SQLITE_READONLY:
		return -EROFS;
	default:
		return -EIO;
	}
}

int
sessd_db_vacuum(struct sessd_db *db, char *message, size_t message_size)
{
	char *sqlite_message = NULL;
	int   rc;

	if (db == NULL || message == NULL || message_size == 0U) {
		return -EINVAL;
	}
	message[0] = '\0';
	rc = sqlite3_exec(db->handle, "PRAGMA wal_checkpoint(TRUNCATE)", NULL, NULL,
	                  &sqlite_message);
	if (rc != SQLITE_OK) {
		sessd_copy_truncate(message, message_size,
		                    sqlite_message == NULL ? "wal_checkpoint failed"
		                                           : sqlite_message);
		sqlite3_free(sqlite_message);
		return vacuum_error_result(rc);
	}
	sqlite3_free(sqlite_message);
	sqlite_message = NULL;
	rc = sqlite3_exec(db->handle, "VACUUM", NULL, NULL, &sqlite_message);
	if (rc != SQLITE_OK) {
		sessd_copy_truncate(message, message_size,
		                    sqlite_message == NULL ? "VACUUM failed" : sqlite_message);
		sqlite3_free(sqlite_message);
		return vacuum_error_result(rc);
	}
	sqlite3_free(sqlite_message);
	return 0;
}

static int
bind_lastlog_fields(struct sessd_db *db, sqlite3_stmt *statement,
                    const struct sessd_lastlog_info_t *entry)
{
	const char *source_ip = entry->source_ip[0] == '\0' ? NULL : entry->source_ip;
	int         rc;

	BIND_AND_CHECK(bind_text_or_null(statement, SESSD_BIND_LASTLOG_USER, entry->user));
	BIND_AND_CHECK(bind_int64(statement, SESSD_BIND_LASTLOG_TIME, entry->last_login_us));
	BIND_AND_CHECK(bind_text_or_null(statement, SESSD_BIND_LASTLOG_TTY, entry->tty));
	BIND_AND_CHECK(bind_text_or_null(statement, SESSD_BIND_LASTLOG_HOST, entry->host));
	BIND_AND_CHECK(bind_text_or_null(statement, SESSD_BIND_LASTLOG_SERVICE, entry->service));
	rc = bind_text_or_null(statement, SESSD_BIND_LASTLOG_SOURCE_IP, source_ip);
cleanup:
	return rc != 0 ? map_write_error(db, rc) : 0;
}

int
sessd_db_lastlog_upsert(struct sessd_db *db, const struct sessd_lastlog_info_t *entry)
{
	static const char sql[] =
		"INSERT INTO lastlog (user, last_timestamp_us, last_tty, last_host, last_service, "
		"last_source_ip) VALUES (?, ?, ?, ?, ?, ?) "
		"ON CONFLICT(user) DO UPDATE SET last_timestamp_us = excluded.last_timestamp_us, "
		"last_tty = excluded.last_tty, last_host = excluded.last_host, "
		"last_service = excluded.last_service, last_source_ip = excluded.last_source_ip "
		"WHERE excluded.last_timestamp_us > lastlog.last_timestamp_us";
	sqlite3_stmt *statement = NULL;
	int           rc;

	if (db == NULL || entry == NULL || entry->user[0] == '\0' || entry->last_login_us <= 0) {
		return -EINVAL;
	}
	if (!text_fits(entry->user, SESSD_MAX_USER_LEN) ||
	    !text_fits(entry->tty, SESSD_MAX_TTY_LEN) ||
	    !text_fits(entry->host, SESSD_MAX_HOST_LEN) ||
	    !text_fits(entry->service, SESSD_MAX_SERVICE_LEN) ||
	    !text_fits(entry->source_ip, SESSD_MAX_SOURCE_IP_LEN)) {
		return -EINVAL;
	}
	rc = sqlite3_prepare_v2(db->handle, sql, -1, &statement, NULL);
	if (rc != SQLITE_OK) {
		return map_write_error(db, rc);
	}
	rc = bind_lastlog_fields(db, statement, entry);
	if (rc != 0) {
		sqlite3_finalize(statement);
		return rc;
	}
	rc = sqlite3_step(statement);
	sqlite3_finalize(statement);
	return rc == SQLITE_DONE ? 0 : map_write_error(db, rc);
}

int
sessd_db_close(struct sessd_db *db)
{
	int rc;

	if (db == NULL) {
		return -EINVAL;
	}

	free(db->quick_check_progress);
	rc = sqlite3_close_v2(db->handle);
	if (db->lock_fd >= 0) {
		(void)flock(db->lock_fd, LOCK_UN);
		(void)close(db->lock_fd);
	}
	free(db);
	return rc == SQLITE_OK ? 0 : -EIO; /* LCOV_EXCL_BR_LINE: close_v2 defers errors */
}

int
sessd_db_schema_version(const struct sessd_db *db)
{
	sqlite3_stmt *statement = NULL;
	int           rc;
	int           version;

	if (db == NULL) {
		return -EINVAL;
	}

	rc = sqlite3_prepare_v2(db->handle, "PRAGMA user_version", -1, &statement, NULL);
	if (rc != SQLITE_OK) {
		return -EIO;
	}

	rc = sqlite3_step(statement);
	if (rc != SQLITE_ROW) {
		sqlite3_finalize(statement);
		return -EIO;
	}

	version = sqlite3_column_int(statement, 0);
	sqlite3_finalize(statement);
	return version;
}

static int
bind_event_text_fields(struct sessd_db *db, sqlite3_stmt *statement,
                       const struct sessd_event_t *event)
{
	int rc;

	BIND_AND_CHECK(bind_text_or_null(statement, SESSD_BIND_EVENT_ID, event->event_id));
	BIND_AND_CHECK(
		bind_text_or_null(statement, SESSD_BIND_EVENT_SESSION_ID, event->session_id));
	BIND_AND_CHECK(bind_text_or_null(statement, SESSD_BIND_EVENT_USER, event->user));
	BIND_AND_CHECK(bind_optional_text(statement, SESSD_BIND_EVENT_TTY, event->tty));
	BIND_AND_CHECK(bind_optional_text(statement, SESSD_BIND_EVENT_HOST, event->host));
	BIND_AND_CHECK(bind_optional_text(statement, SESSD_BIND_EVENT_SERVICE, event->service));
	BIND_AND_CHECK(bind_optional_text(statement, SESSD_BIND_EVENT_SOURCE_IP, event->source_ip));
	BIND_AND_CHECK(bind_optional_text(statement, SESSD_BIND_EVENT_CONTAINER, event->container));
	rc = bind_optional_text(statement, SESSD_BIND_EVENT_BOOT_ID, event->boot_id);
cleanup:
	return rc != 0 ? map_write_error(db, rc) : 0;
}

static int
bind_event_numeric_fields(struct sessd_db *db, sqlite3_stmt *statement,
                          const struct sessd_event_t *event)
{
	int rc;

	BIND_AND_CHECK(bind_int64(statement, SESSD_BIND_EVENT_TIMESTAMP, event->timestamp_us));
	BIND_AND_CHECK(bind_int(statement, SESSD_BIND_EVENT_TYPE, (int)event->type));
	BIND_AND_CHECK(bind_int(statement, SESSD_BIND_EVENT_STATUS, (int)event->status));
	BIND_AND_CHECK(bind_int64(statement, SESSD_BIND_EVENT_PID, (int64_t)event->pid));
	BIND_AND_CHECK(bind_int64(statement, SESSD_BIND_EVENT_PID_START, event->pid_start_ticks));
	if (event->logout_us == 0) {
		/* 0 means "no terminal timestamp": store SQL NULL, never a 0 row
		 * (). */
		rc = bind_text_or_null(statement, SESSD_BIND_EVENT_LOGOUT, NULL);
	} else {
		rc = bind_int64(statement, SESSD_BIND_EVENT_LOGOUT, event->logout_us);
	}
	if (rc != 0) {
		goto cleanup;
	}
	rc = bind_int64(statement, SESSD_BIND_EVENT_CREATED, event->timestamp_us);
cleanup:
	return rc != 0 ? map_write_error(db, rc) : 0;
}

static bool
event_fields_fit(const struct sessd_event_t *event)
{
	return text_fits(event->event_id, SESSD_UUID_STR_LEN) &&
	       text_fits(event->session_id, SESSD_UUID_STR_LEN) &&
	       text_fits(event->user, SESSD_MAX_USER_LEN) &&
	       text_fits(event->tty, SESSD_MAX_TTY_LEN) &&
	       text_fits(event->host, SESSD_MAX_HOST_LEN) &&
	       text_fits(event->service, SESSD_MAX_SERVICE_LEN) &&
	       text_fits(event->source_ip, SESSD_MAX_SOURCE_IP_LEN) &&
	       text_fits(event->container, SESSD_MAX_CONTAINER_LEN) &&
	       text_fits(event->boot_id, SESSD_MAX_BOOT_ID_LEN);
}

int
sessd_db_event_insert(struct sessd_db *db, const struct sessd_event_t *event, int64_t *out_id)
{
	static const char insert_sql[] =
		"INSERT INTO events (event_id, session_id, timestamp_us, type, status, "
		"user, tty, host, service, source_ip, container, pid, pid_start_ticks, "
		"boot_id, logout_us, created_us) "
		"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
	sqlite3_stmt *statement = NULL;
	int           rc;

	if (db == NULL || event == NULL || event->event_id == NULL || event->session_id == NULL ||
	    event->user == NULL) {
		return -EINVAL;
	}
	if (event->event_id[0] == '\0' || event->session_id[0] == '\0' || event->user[0] == '\0') {
		return -EINVAL;
	}
	if ((int)event->type < (int)SESSD_EVENT_LOGIN ||
	    (int)event->type > (int)SESSD_EVENT_FAILED ||
	    (int)event->status < (int)SESSD_EVENT_PENDING ||
	    (int)event->status > (int)SESSD_EVENT_ABORTED) {
		return -EINVAL;
	}
	if ((event->status == SESSD_EVENT_PENDING || event->status == SESSD_EVENT_CONFIRMED) &&
	    event->logout_us != 0) {
		return -EINVAL;
	}
	if (event->status == SESSD_EVENT_CLOSED && event->logout_us == 0) {
		return -EINVAL;
	}
	if (event->type == SESSD_EVENT_REBOOT) {
		if (event->status != SESSD_EVENT_CONFIRMED && event->status != SESSD_EVENT_CLOSED) {
			return -EINVAL;
		}
	} else if (event->type == SESSD_EVENT_FAILED) {
		if (event->status != SESSD_EVENT_CLOSED ||
		    event->logout_us != event->timestamp_us) {
			return -EINVAL;
		}
	}
	if (event->pid < 0 || event->pid_start_ticks < 0) {
		return -EINVAL;
	}
	if (!event_fields_fit(event)) {
		return -EINVAL;
	}

	rc = sqlite3_prepare_v2(db->handle, insert_sql, -1, &statement, NULL);
	if (rc != SQLITE_OK) {
		return map_write_error(db, rc);
	}

	rc = bind_event_text_fields(db, statement, event);
	if (rc != 0) {
		goto cleanup;
	}
	rc = bind_event_numeric_fields(db, statement, event);
	if (rc != 0) {
		goto cleanup;
	}

	rc = sqlite3_step(statement);
	if (rc != SQLITE_DONE) {
		rc = map_write_error(db, rc);
		goto cleanup;
	}

	if (out_id != NULL) {
		*out_id = (int64_t)sqlite3_last_insert_rowid(db->handle);
	}
	rc = 0;

cleanup:
	(void)sqlite3_finalize(statement);
	return rc;
}

int
sessd_db_event_confirm(struct sessd_db *db, const char *session_id)
{
	static const char update_sql[] =
		"UPDATE events SET status = ? WHERE session_id = ? AND status = ?";
	sqlite3_stmt *statement = NULL;
	int           rc;

	if (db == NULL || session_id == NULL) {
		return -EINVAL;
	}
	if (!text_fits(session_id, SESSD_UUID_STR_LEN)) {
		return -EINVAL;
	}

	rc = sqlite3_prepare_v2(db->handle, update_sql, -1, &statement, NULL);
	if (rc != SQLITE_OK) {
		return map_write_error(db, rc);
	}

	rc = bind_int(statement, SESSD_BIND_CONFIRM_NEW_STATUS, (int)SESSD_EVENT_CONFIRMED);
	if (rc == 0) {
		rc = bind_text_or_null(statement, SESSD_BIND_CONFIRM_SESSION_ID, session_id);
	}
	if (rc == 0) {
		rc = bind_int(statement, SESSD_BIND_CONFIRM_OLD_STATUS, (int)SESSD_EVENT_PENDING);
	}
	if (rc != 0) {
		sqlite3_finalize(statement);
		return map_write_error(db, rc);
	}

	rc = sqlite3_step(statement);
	if (rc != SQLITE_DONE) {
		int mapped = map_write_error(db, rc);

		sqlite3_finalize(statement);
		return mapped;
	}

	if (sqlite3_changes(db->handle) == 0) {
		sqlite3_finalize(statement);
		return -ENOENT;
	}
	sqlite3_finalize(statement);
	return 0;
}

int
sessd_db_event_close(struct sessd_db *db, const char *session_id, int64_t logout_us)
{
	static const char update_sql[] =
		"UPDATE events SET status = ?, logout_us = ? "
		"WHERE session_id = ? AND status = ? AND logout_us IS NULL";
	sqlite3_stmt *statement = NULL;
	int           rc;

	if (db == NULL || session_id == NULL) {
		return -EINVAL;
	}
	/* A CLOSED row must carry a real terminal timestamp; 0 is not a valid
	 * logout time and would otherwise be stored as a non-NULL 0. */
	if (logout_us <= 0) {
		return -EINVAL;
	}
	if (!text_fits(session_id, SESSD_UUID_STR_LEN)) {
		return -EINVAL;
	}

	rc = sqlite3_prepare_v2(db->handle, update_sql, -1, &statement, NULL);
	if (rc != SQLITE_OK) {
		return map_write_error(db, rc);
	}

	rc = bind_int(statement, SESSD_BIND_CLOSE_STATUS, (int)SESSD_EVENT_CLOSED);
	if (rc == 0) {
		rc = bind_int64(statement, SESSD_BIND_CLOSE_LOGOUT, logout_us);
	}
	if (rc == 0) {
		rc = bind_text_or_null(statement, SESSD_BIND_CLOSE_SESSION_ID, session_id);
	}
	if (rc == 0) {
		rc = bind_int(statement, SESSD_BIND_CLOSE_OLD_STATUS, (int)SESSD_EVENT_CONFIRMED);
	}
	if (rc != 0) {
		sqlite3_finalize(statement);
		return map_write_error(db, rc);
	}

	rc = sqlite3_step(statement);
	if (rc != SQLITE_DONE) {
		int mapped = map_write_error(db, rc);

		sqlite3_finalize(statement);
		return mapped;
	}

	if (sqlite3_changes(db->handle) == 0) {
		sqlite3_finalize(statement);
		return -ENOENT;
	}
	sqlite3_finalize(statement);
	return 0;
}

int
sessd_db_lastlog_get(const struct sessd_db *db, const char *user, struct sessd_lastlog_t *out)
{
	static const char select_sql[] =
		"SELECT user, last_timestamp_us, last_tty, last_host, last_service, "
		"last_source_ip FROM lastlog WHERE user = ?";
	sqlite3_stmt *statement = NULL;
	int           rc;

	if (db == NULL || user == NULL || out == NULL) {
		return -EINVAL;
	}
	if (!text_fits(user, SESSD_MAX_USER_LEN)) {
		return -EINVAL;
	}

	rc = sqlite3_prepare_v2(db->handle, select_sql, -1, &statement, NULL);
	if (rc != SQLITE_OK) {
		return -EIO;
	}

	rc = bind_text_or_null(statement, SESSD_BIND_LOOKUP_VALUE, user);
	if (rc != 0) {
		sqlite3_finalize(statement);
		return rc;
	}

	rc = sqlite3_step(statement);
	if (rc == SQLITE_DONE) {
		sqlite3_finalize(statement);
		return -ENOENT;
	}
	if (rc != SQLITE_ROW) {
		sqlite3_finalize(statement);
		return -EIO;
	}

	copy_db_text(out->user, sizeof(out->user),
	             sqlite3_column_text(statement, SESSD_LASTLOG_COL_USER));
	out->last_timestamp_us = sqlite3_column_int64(statement, SESSD_LASTLOG_COL_TIMESTAMP);
	copy_db_text(out->last_tty, sizeof(out->last_tty),
	             sqlite3_column_text(statement, SESSD_LASTLOG_COL_TTY));
	copy_db_text(out->last_host, sizeof(out->last_host),
	             sqlite3_column_text(statement, SESSD_LASTLOG_COL_HOST));
	copy_db_text(out->last_service, sizeof(out->last_service),
	             sqlite3_column_text(statement, SESSD_LASTLOG_COL_SERVICE));
	copy_db_text(out->last_source_ip, sizeof(out->last_source_ip),
	             sqlite3_column_text(statement, SESSD_LASTLOG_COL_SOURCE_IP));

	sqlite3_finalize(statement);
	return 0;
}

/**
 * find_event() - find a session id and status by one unique key.
 *
 * Shared by the event-id and session-id lookups because both only need those
 * two columns; keeping the decode here avoids two copies that could drift.
 */
static int
find_event(const struct sessd_db *db, const char *sql, const char *value,
           struct sessd_event_lookup_t *out)
{
	sqlite3_stmt *statement = NULL;
	int           rc;

	if (db == NULL || value == NULL || out == NULL) {
		return -EINVAL;
	}
	if (!text_fits(value, SESSD_UUID_STR_LEN)) {
		return -EINVAL;
	}

	rc = sqlite3_prepare_v2(db->handle, sql, -1, &statement, NULL);
	if (rc != SQLITE_OK) {
		return -EIO;
	}

	rc = bind_text_or_null(statement, SESSD_BIND_LOOKUP_VALUE, value);
	if (rc != 0) {
		sqlite3_finalize(statement);
		return rc;
	}

	rc = sqlite3_step(statement);
	if (rc == SQLITE_DONE) {
		sqlite3_finalize(statement);
		return -ENOENT;
	}
	if (rc != SQLITE_ROW) {
		sqlite3_finalize(statement);
		return -EIO;
	}

	copy_db_text(out->session_id, sizeof(out->session_id),
	             sqlite3_column_text(statement, SESSD_LOOKUP_COL_SESSION_ID));
	out->status =
		(enum sessd_event_status)sqlite3_column_int(statement, SESSD_LOOKUP_COL_STATUS);
	sqlite3_finalize(statement);
	return 0;
}

int
sessd_db_event_find_by_event_id(const struct sessd_db *db, const char *event_id,
                                struct sessd_event_lookup_t *out)
{
	static const char select_sql[] = "SELECT session_id, status FROM events WHERE event_id = ?";

	return find_event(db, select_sql, event_id, out);
}

int
sessd_db_event_find_by_session_id(const struct sessd_db *db, const char *session_id,
                                  struct sessd_event_lookup_t *out)
{
	static const char select_sql[] =
		"SELECT session_id, status FROM events WHERE session_id = ?";

	return find_event(db, select_sql, session_id, out);
}

int
sessd_db_session_login_time(const struct sessd_db *db, const char *session_id, int64_t *out_us)
{
	static const char select_sql[] =
		"SELECT timestamp_us FROM events WHERE session_id = ? AND status = 1 "
		"AND logout_us IS NULL";
	sqlite3_stmt *statement = NULL;
	int           rc;

	if (db == NULL || session_id == NULL || out_us == NULL) {
		return -EINVAL;
	}
	if (!text_fits(session_id, SESSD_UUID_STR_LEN)) {
		return -EINVAL;
	}
	rc = sqlite3_prepare_v2(db->handle, select_sql, -1, &statement, NULL);
	if (rc != SQLITE_OK) {
		return -EIO;
	}
	rc = bind_text_or_null(statement, SESSD_BIND_LOOKUP_VALUE, session_id);
	if (rc != 0) {
		sqlite3_finalize(statement);
		return rc;
	}
	rc = sqlite3_step(statement);
	if (rc != SQLITE_ROW) {
		sqlite3_finalize(statement);
		return rc == SQLITE_DONE ? -ENOENT : -EIO;
	}
	*out_us = sqlite3_column_int64(statement, 0);
	sqlite3_finalize(statement);
	return 0;
}

int
sessd_db_event_abort_expired(struct sessd_db *db, int64_t cutoff_us, int64_t *out_count)
{
	static const char update_sql[] =
		"UPDATE events SET status = ? WHERE status = ? AND timestamp_us < ?";
	sqlite3_stmt *statement = NULL;
	int           rc;

	if (db == NULL) {
		return -EINVAL;
	}

	rc = sqlite3_prepare_v2(db->handle, update_sql, -1, &statement, NULL);
	if (rc != SQLITE_OK) {
		return map_write_error(db, rc);
	}

	rc = bind_int(statement, SESSD_BIND_ABORT_STATUS, (int)SESSD_EVENT_ABORTED);
	if (rc == 0) {
		rc = bind_int(statement, SESSD_BIND_ABORT_OLD_STATUS, (int)SESSD_EVENT_PENDING);
	}
	if (rc == 0) {
		rc = bind_int64(statement, SESSD_BIND_ABORT_CUTOFF, cutoff_us);
	}
	if (rc != 0) {
		sqlite3_finalize(statement);
		return map_write_error(db, rc);
	}

	rc = sqlite3_step(statement);
	if (rc != SQLITE_DONE) {
		int mapped = map_write_error(db, rc);

		sqlite3_finalize(statement);
		return mapped;
	}

	if (out_count != NULL) {
		*out_count = (int64_t)sqlite3_changes(db->handle);
	}
	sqlite3_finalize(statement);
	return 0;
}

/**
 * grow_array() - grow a dynamic array with geometric capacity.
 *
 * The size arithmetic is checked before every allocation. A query result is
 * ultimately bounded by the SQLite database, but an unchecked multiply here
 * would turn a corrupt/hostile row count into a heap overflow.
 */
static int
grow_array(void **array, size_t *capacity, size_t needed, size_t element_size)
{
	size_t new_capacity;
	void  *grown;

	if (needed <= *capacity) {
		return 0;
	}
	if (needed > SIZE_MAX / element_size) { /* LCOV_EXCL_LINE: impossible row count */
		return -ENOMEM;                 /* LCOV_EXCL_LINE */
	}
	if (*capacity >
	    SIZE_MAX / 2U) {    /* LCOV_EXCL_LINE: capacity is bounded by a prior allocation */
		return -ENOMEM; /* LCOV_EXCL_LINE */
	}
	new_capacity = *capacity == 0U ? 8U : *capacity * 2U;
	if (new_capacity < needed) {
		new_capacity = needed;
	}
	if (new_capacity > /* LCOV_EXCL_LINE: covered by the needed check above */
	    SIZE_MAX / element_size) {
		return -ENOMEM; /* LCOV_EXCL_LINE */
	}
	grown = realloc(*array, new_capacity * element_size);
	if (grown == NULL) {
		return -ENOMEM;
	}
	*array = grown;
	*capacity = new_capacity;
	return 0;
}

/**
 * session_from_row() - decode one session row.
 *
 * Uses copy_db_text() rather than a raw pointer: an out-of-range value means
 * the on-disk database was edited or corrupted, and we would rather show an
 * empty field than let a truncated read-model field go unnoticed.
 */
static void
session_from_row(sqlite3_stmt *statement, struct sessd_session_t *session)
{
	copy_db_text(session->session_id, sizeof(session->session_id),
	             sqlite3_column_text(statement, SESSD_SESSION_COL_SESSION_ID));
	copy_db_text(session->event_id, sizeof(session->event_id),
	             sqlite3_column_text(statement, SESSD_SESSION_COL_EVENT_ID));
	copy_db_text(session->user, sizeof(session->user),
	             sqlite3_column_text(statement, SESSD_SESSION_COL_USER));
	copy_db_text(session->tty, sizeof(session->tty),
	             sqlite3_column_text(statement, SESSD_SESSION_COL_TTY));
	copy_db_text(session->host, sizeof(session->host),
	             sqlite3_column_text(statement, SESSD_SESSION_COL_HOST));
	copy_db_text(session->service, sizeof(session->service),
	             sqlite3_column_text(statement, SESSD_SESSION_COL_SERVICE));
	copy_db_text(session->container, sizeof(session->container),
	             sqlite3_column_text(statement, SESSD_SESSION_COL_CONTAINER));
	session->login_us = sqlite3_column_int64(statement, SESSD_SESSION_COL_LOGIN_US);
	session->status =
		(enum sessd_event_status)sqlite3_column_int(statement, SESSD_SESSION_COL_STATUS);
	session->type =
		(enum sessd_event_type)sqlite3_column_int(statement, SESSD_SESSION_COL_TYPE);
	if (sqlite3_column_type(statement, SESSD_SESSION_COL_LOGOUT_US) == SQLITE_NULL) {
		session->logout_us = 0;
		/* A CLOSED/ABORTED row with a NULL logout, or a REBOOT record, is not
		 * an active login even if the logout column is absent. */
		session->still_logged_in = session->status == SESSD_EVENT_CONFIRMED &&
		                           session->type == SESSD_EVENT_LOGIN;
	} else {
		session->logout_us = sqlite3_column_int64(statement, SESSD_SESSION_COL_LOGOUT_US);
		session->still_logged_in = false;
	}
	session->pid = (pid_t)sqlite3_column_int64(statement, SESSD_SESSION_COL_PID);
	session->pid_start_ticks = sqlite3_column_int64(statement, SESSD_SESSION_COL_PID_START);
	copy_db_text(session->source, sizeof(session->source),
	             (const unsigned char *)SESSD_DB_SOURCE_RECORDED);
}

/**
 * collect_sessions() - execute a session query and allocate its result.
 *
 * Callers pass either a fixed SQL string or one built by build_session_list_sql();
 * binding the same parameters in the same order in both paths is why the filter
 * fields are threaded through here instead of baked into the query text.
 */
static int
collect_sessions(sqlite3 *handle, const char *sql, bool bind_filters,
                 const struct sessd_session_filter *filter, int64_t limit,
                 struct sessd_session_t **out, size_t *out_count)
{
	sqlite3_stmt           *statement = NULL;
	struct sessd_session_t *sessions = NULL;
	size_t                  capacity = 0;
	size_t                  count = 0;
	int                     rc;

	rc = sqlite3_prepare_v2(handle, sql, -1, &statement, NULL);
	if (rc != SQLITE_OK) {
		return -EIO;
	}

	if (bind_filters) {
		int index = 1;

		if (filter->user != NULL) {
			rc = bind_text_or_null(statement, index, filter->user);
			index += 1;
			if (rc != 0) {
				goto cleanup;
			}
		}
		if (filter->has_since) {
			rc = bind_int64(statement, index, filter->since_us);
			index += 1;
			if (rc != 0) {
				goto cleanup;
			}
		}
		if (filter->has_until) {
			rc = bind_int64(statement, index, filter->until_us);
			index += 1;
			if (rc != 0) {
				goto cleanup;
			}
		}
		rc = bind_int64(statement, index, limit);
	} else {
		rc = bind_int64(statement, 1, limit);
	}
	if (rc != 0) {
		goto cleanup;
	}

	for (;;) {
		rc = sqlite3_step(statement);
		if (rc == SQLITE_DONE) {
			rc = 0;
			break;
		}
		if (rc != SQLITE_ROW) {
			rc = -EIO;
			goto cleanup;
		}
		if (count >= SESSD_DB_MAX_UNBOUNDED_ROWS) {
			rc = -ENOMEM;
			goto cleanup;
		}
		rc = grow_array((void **)&sessions, &capacity, count + 1U, sizeof(*sessions));
		if (rc != 0) {
			goto cleanup;
		}
		session_from_row(statement, &sessions[count]);
		count += 1U;
	}

cleanup:
	(void)sqlite3_finalize(statement);
	if (rc != 0) {
		free(sessions);
		return rc;
	}
	*out = sessions;
	*out_count = count;
	return 0;
}

static const char session_list_active_sql[] =
	"SELECT session_id, event_id, user, tty, host, service, timestamp_us, "
	"logout_us, status, type, pid, pid_start_ticks, container FROM events "
	"WHERE type = 1 AND status = 1 AND logout_us IS NULL "
	"ORDER BY timestamp_us DESC, id DESC LIMIT ?";

int
sessd_db_session_list_active(const struct sessd_db *db, struct sessd_session_t **out,
                             size_t *out_count)
{
	if (db == NULL || out == NULL || out_count == NULL) {
		return -EINVAL;
	}
	*out = NULL;
	*out_count = 0;
	return collect_sessions(db->handle, session_list_active_sql, false, NULL, -1, out,
	                        out_count);
}

static void
open_session_from_row(sqlite3_stmt *statement, struct sessd_open_session_t *session)
{
	copy_db_text(session->session_id, sizeof(session->session_id),
	             sqlite3_column_text(statement, SESSD_OPEN_SESSION_COL_SESSION_ID));
	copy_db_text(session->boot_id, sizeof(session->boot_id),
	             sqlite3_column_text(statement, SESSD_OPEN_SESSION_COL_BOOT_ID));
	session->pid = (pid_t)sqlite3_column_int64(statement, SESSD_OPEN_SESSION_COL_PID);
	session->pid_start_ticks =
		sqlite3_column_int64(statement, SESSD_OPEN_SESSION_COL_PID_START);
	session->login_us = sqlite3_column_int64(statement, SESSD_OPEN_SESSION_COL_LOGIN_US);
}

int
sessd_db_session_list_open(const struct sessd_db *db, struct sessd_open_session_t **out,
                           size_t *out_count)
{
	static const char select_sql[] =
		"SELECT session_id, boot_id, pid, pid_start_ticks, timestamp_us FROM events "
		"WHERE type = 1 AND status = 1 AND logout_us IS NULL "
		"ORDER BY timestamp_us DESC, id DESC";
	sqlite3_stmt                *statement = NULL;
	struct sessd_open_session_t *sessions = NULL;
	size_t                       capacity = 0;
	size_t                       count = 0;
	int                          rc;

	if (db == NULL || out == NULL || out_count == NULL) {
		return -EINVAL;
	}
	*out = NULL;
	*out_count = 0;

	rc = sqlite3_prepare_v2(db->handle, select_sql, -1, &statement, NULL);
	if (rc != SQLITE_OK) {
		return -EIO;
	}
	for (;;) {
		rc = sqlite3_step(statement);
		if (rc == SQLITE_DONE) {
			break;
		}
		if (rc != SQLITE_ROW) {
			sqlite3_finalize(statement);
			free(sessions);
			return -EIO;
		}
		if (count >= SESSD_DB_MAX_UNBOUNDED_ROWS) {
			sqlite3_finalize(statement);
			free(sessions);
			return -ENOMEM;
		}
		rc = grow_array((void **)&sessions, &capacity, count + 1U, sizeof(*sessions));
		if (rc != 0) {
			sqlite3_finalize(statement);
			free(sessions);
			return rc;
		}
		open_session_from_row(statement, &sessions[count]);
		count += 1U;
	}
	sqlite3_finalize(statement);
	*out = sessions;
	*out_count = count;
	return 0;
}

int
sessd_db_session_close_by_pid(struct sessd_db *db, pid_t pid, int64_t pid_start_ticks,
                              bool match_start_ticks, int64_t *out_closed)
{
	static const char update_match_sql[] =
		"UPDATE events SET status = ?, logout_us = timestamp_us "
		"WHERE type = 1 AND status = 1 AND logout_us IS NULL AND pid = ? "
		"AND pid_start_ticks = ?";
	static const char update_any_sql[] =
		"UPDATE events SET status = ?, logout_us = timestamp_us "
		"WHERE type = 1 AND status = 1 AND logout_us IS NULL AND pid = ?";
	sqlite3_stmt *statement = NULL;
	int           rc;

	if (db == NULL) {
		return -EINVAL;
	}
	if (out_closed != NULL) {
		*out_closed = 0;
	}
	if (pid <= 0) {
		return 0;
	}
	if (match_start_ticks && pid_start_ticks < 0) {
		return -EINVAL;
	}
	if (match_start_ticks && pid_start_ticks == 0) {
		/* An unknown start time is not a match: closing by PID alone would
		 * risk terminating a different process that reused the PID. */
		return 0;
	}
	rc = sqlite3_prepare_v2(db->handle, match_start_ticks ? update_match_sql : update_any_sql,
	                        -1, &statement, NULL);
	if (rc != SQLITE_OK) {
		return map_write_error(db, rc);
	}
	rc = bind_int(statement, SESSD_BIND_CLOSE_PID_STATUS, (int)SESSD_EVENT_CLOSED);
	if (rc == 0) {
		rc = bind_int64(statement, SESSD_BIND_CLOSE_PID_PID, (int64_t)pid);
	}
	if (rc == 0 && match_start_ticks) {
		rc = bind_int64(statement, SESSD_BIND_CLOSE_PID_START, pid_start_ticks);
	}
	if (rc != 0) {
		sqlite3_finalize(statement);
		return map_write_error(db, rc);
	}
	rc = sqlite3_step(statement);
	if (rc != SQLITE_DONE) {
		int mapped = map_write_error(db, rc);

		sqlite3_finalize(statement);
		return mapped;
	}
	if (out_closed != NULL) {
		*out_closed = (int64_t)sqlite3_changes(db->handle);
	}
	sqlite3_finalize(statement);
	return 0;
}

int
sessd_db_session_close_boot_mismatch(struct sessd_db *db, const char *current_boot_id,
                                     int64_t *out_closed)
{
	static const char update_sql[] =
		"UPDATE events SET status = ?, logout_us = timestamp_us "
		"WHERE type = 1 AND status = 1 AND logout_us IS NULL "
		"AND boot_id IS NOT NULL AND boot_id != '' AND boot_id != ?";
	sqlite3_stmt *statement = NULL;
	int           rc;

	if (db == NULL) {
		return -EINVAL;
	}
	if (out_closed != NULL) {
		*out_closed = 0;
	}
	if (current_boot_id == NULL || current_boot_id[0] == '\0') {
		return 0;
	}
	if (!text_fits(current_boot_id, SESSD_MAX_BOOT_ID_LEN)) {
		return -EINVAL;
	}
	rc = sqlite3_prepare_v2(db->handle, update_sql, -1, &statement, NULL);
	if (rc != SQLITE_OK) {
		return map_write_error(db, rc);
	}
	rc = bind_int(statement, SESSD_BIND_CLOSE_BOOT_STATUS, (int)SESSD_EVENT_CLOSED);
	if (rc == 0) {
		rc = bind_text_or_null(statement, SESSD_BIND_CLOSE_BOOT_ID, current_boot_id);
	}
	if (rc != 0) {
		sqlite3_finalize(statement);
		return map_write_error(db, rc);
	}
	rc = sqlite3_step(statement);
	if (rc != SQLITE_DONE) {
		int mapped = map_write_error(db, rc);

		sqlite3_finalize(statement);
		return mapped;
	}
	if (out_closed != NULL) {
		*out_closed = (int64_t)sqlite3_changes(db->handle);
	}
	sqlite3_finalize(statement);
	return 0;
}

static int exec_transaction(struct sessd_db *db, const char *sql);

static const char *const bulk_drop_objects[] = {
	"DROP INDEX IF EXISTS idx_events_user_time",
	"DROP INDEX IF EXISTS idx_events_time",
	"DROP INDEX IF EXISTS idx_events_status",
	"DROP INDEX IF EXISTS idx_events_pid",
	"DROP INDEX IF EXISTS idx_events_boot_id",
	"DROP INDEX IF EXISTS idx_events_pid_start",
	"DROP TRIGGER IF EXISTS trg_lastlog_on_insert",
	"DROP TRIGGER IF EXISTS trg_lastlog_on_confirm",
};

static const char *const bulk_create_indexes[] = {
	"CREATE INDEX idx_events_user_time ON events(user, timestamp_us DESC)",
	"CREATE INDEX idx_events_time ON events(timestamp_us DESC)",
	"CREATE INDEX idx_events_status ON events(status)",
	"CREATE INDEX idx_events_pid ON events(pid)",
	"CREATE INDEX idx_events_boot_id ON events(boot_id)",
	"CREATE INDEX idx_events_pid_start ON events(pid, pid_start_ticks)",
};

static const char bulk_rebuild_lastlog_sql[] =
	"INSERT INTO lastlog (user, last_timestamp_us, last_tty, last_host, last_service, "
	"last_source_ip) "
	"SELECT user, timestamp_us, tty, host, service, source_ip FROM ("
	"SELECT user, timestamp_us, tty, host, service, source_ip, id, "
	"ROW_NUMBER() OVER (PARTITION BY user ORDER BY timestamp_us DESC, id DESC) AS rn "
	"FROM events WHERE type = 1 AND status IN (1, 2)"
	") WHERE rn = 1 "
	"ON CONFLICT(user) DO UPDATE SET "
	"last_timestamp_us = excluded.last_timestamp_us, "
	"last_tty = excluded.last_tty, last_host = excluded.last_host, "
	"last_service = excluded.last_service, last_source_ip = excluded.last_source_ip "
	"WHERE excluded.last_timestamp_us > lastlog.last_timestamp_us";

static const char *const bulk_create_triggers[] = {
	"CREATE TRIGGER trg_lastlog_on_insert "
	"AFTER INSERT ON events WHEN NEW.type = 1 AND NEW.status = 1 "
	"BEGIN "
	"INSERT INTO lastlog (user, last_timestamp_us, last_tty, last_host, last_service, "
	"last_source_ip) VALUES (NEW.user, NEW.timestamp_us, NEW.tty, NEW.host, NEW.service, "
	"NEW.source_ip) "
	"ON CONFLICT(user) DO UPDATE SET last_timestamp_us = excluded.last_timestamp_us, "
	"last_tty = excluded.last_tty, last_host = excluded.last_host, "
	"last_service = excluded.last_service, last_source_ip = excluded.last_source_ip "
	"WHERE excluded.last_timestamp_us > lastlog.last_timestamp_us; END",
	"CREATE TRIGGER trg_lastlog_on_confirm "
	"AFTER UPDATE OF status ON events "
	"WHEN NEW.type = 1 AND NEW.status = 1 AND OLD.status != 1 "
	"BEGIN "
	"INSERT INTO lastlog (user, last_timestamp_us, last_tty, last_host, last_service, "
	"last_source_ip) VALUES (NEW.user, NEW.timestamp_us, NEW.tty, NEW.host, NEW.service, "
	"NEW.source_ip) "
	"ON CONFLICT(user) DO UPDATE SET last_timestamp_us = excluded.last_timestamp_us, "
	"last_tty = excluded.last_tty, last_host = excluded.last_host, "
	"last_service = excluded.last_service, last_source_ip = excluded.last_source_ip "
	"WHERE excluded.last_timestamp_us > lastlog.last_timestamp_us; END",
};

static int
exec_statements(struct sessd_db *db, const char *const *statements, size_t count)
{
	for (size_t index = 0; index < count; ++index) {
		int rc = exec_transaction(db, statements[index]);

		if (rc != 0) {
			return rc;
		}
	}
	return 0;
}

int
sessd_db_begin_bulk_import(struct sessd_db *db)
{
	return exec_statements(db, bulk_drop_objects, SESSD_ARRAY_SIZE(bulk_drop_objects));
}

int
sessd_db_end_bulk_import(struct sessd_db *db)
{
	int rc = exec_statements(db, bulk_create_indexes, SESSD_ARRAY_SIZE(bulk_create_indexes));

	if (rc == 0) {
		rc = exec_transaction(db, bulk_rebuild_lastlog_sql);
	}
	if (rc == 0) {
		rc = exec_statements(db, bulk_create_triggers,
		                     SESSD_ARRAY_SIZE(bulk_create_triggers));
	}
	return rc;
}

static int
exec_transaction(struct sessd_db *db, const char *sql)
{
	char *error_message = NULL;
	int   rc;

	if (db == NULL) {
		return -EINVAL;
	}
	rc = sqlite3_exec(db->handle, sql, NULL, NULL, &error_message);
	sqlite3_free(error_message);
	return rc == SQLITE_OK ? 0 : -EIO;
}

int
sessd_db_begin(struct sessd_db *db)
{
	return exec_transaction(db, "BEGIN IMMEDIATE");
}

int
sessd_db_commit(struct sessd_db *db)
{
	return exec_transaction(db, "COMMIT");
}

int
sessd_db_rollback(struct sessd_db *db)
{
	return exec_transaction(db, "ROLLBACK");
}

static const char session_list_base_sql[] =
	"SELECT session_id, event_id, user, tty, host, service, timestamp_us, "
	"logout_us, status, type, pid, pid_start_ticks, container FROM events "
	"WHERE type IN (1, 3) AND status IN (1, 2)";

/**
 * build_session_list_sql() - assemble a positional-parameter session query.
 *
 * sqlite3_str grows dynamically, so adding another optional predicate cannot
 * overflow a fixed stack buffer. The caller frees *out_sql with sqlite3_free().
 */
static int
build_session_list_sql(sqlite3 *handle, const struct sessd_session_filter *filter, char **out_sql)
{
	sqlite3_str *builder = sqlite3_str_new(handle);
	char        *sql;

	if (builder == NULL) {  /* LCOV_EXCL_LINE: allocation failure */
		return -ENOMEM; /* LCOV_EXCL_LINE */
	}
	sqlite3_str_appendall(builder, session_list_base_sql);
	if (filter->user != NULL) {
		sqlite3_str_appendall(builder, " AND user = ?");
	}
	if (filter->has_since) {
		sqlite3_str_appendall(builder, " AND timestamp_us >= ?");
	}
	if (filter->has_until) {
		sqlite3_str_appendall(builder, " AND timestamp_us <= ?");
	}
	sqlite3_str_appendall(builder, " ORDER BY timestamp_us DESC, id DESC LIMIT ?");
	sql = sqlite3_str_finish(builder);
	if (sql == NULL) {      /* LCOV_EXCL_LINE: allocation failure */
		return -ENOMEM; /* LCOV_EXCL_LINE */
	}
	*out_sql = sql;
	return 0;
}

const char *
sessd_db_session_list_sql(void)
{
	return session_list_base_sql;
}

int
sessd_db_session_list(const struct sessd_db *db, const struct sessd_session_filter *filter,
                      struct sessd_session_t **out, size_t *out_count)
{
	const struct sessd_session_filter unfiltered = { 0 };
	char                             *sql = NULL;
	size_t                            limit;
	int                               rc;

	if (db == NULL || out == NULL || out_count == NULL) {
		return -EINVAL;
	}
	if (filter == NULL) {
		filter = &unfiltered;
	}
	if (filter->user != NULL && !text_fits(filter->user, SESSD_MAX_USER_LEN)) {
		return -EINVAL;
	}
	limit = filter->limit;
	if (limit == 0U) {
		limit = SESSD_DB_DEFAULT_LIMIT;
	}
	if (limit > SESSD_DB_MAX_LIMIT) {
		limit = SESSD_DB_MAX_LIMIT;
	}
	*out = NULL;
	*out_count = 0;

	rc = build_session_list_sql(db->handle, filter, &sql);
	if (rc != 0) { /* LCOV_EXCL_BR_LINE: builder failure is OOM-only */
		return rc;
	}
	rc = collect_sessions(db->handle, sql, true, filter, (int64_t)limit, out, out_count);
	sqlite3_free(sql);
	return rc;
}

static const char failed_list_base_sql[] =
	"SELECT event_id,user,tty,host,service,timestamp_us FROM events WHERE type = 4";

static int
build_failed_list_sql(sqlite3 *handle, const struct sessd_session_filter *filter, char **out_sql)
{
	sqlite3_str *builder = sqlite3_str_new(handle);
	char        *sql;

	if (builder == NULL) {  /* LCOV_EXCL_LINE: allocation failure */
		return -ENOMEM; /* LCOV_EXCL_LINE */
	}
	sqlite3_str_appendall(builder, failed_list_base_sql);
	if (filter->user != NULL) {
		sqlite3_str_appendall(builder, " AND user = ?");
	}
	if (filter->has_since) {
		sqlite3_str_appendall(builder, " AND timestamp_us >= ?");
	}
	if (filter->has_until) {
		sqlite3_str_appendall(builder, " AND timestamp_us <= ?");
	}
	sqlite3_str_appendall(builder, " ORDER BY timestamp_us DESC, id DESC LIMIT ?");
	sql = sqlite3_str_finish(builder);
	if (sql == NULL) {      /* LCOV_EXCL_LINE: allocation failure */
		return -ENOMEM; /* LCOV_EXCL_LINE */
	}
	*out_sql = sql;
	return 0;
}

static void
failed_from_row(sqlite3_stmt *statement, struct sessd_failed_t *failed)
{
	copy_db_text(failed->event_id, sizeof(failed->event_id),
	             sqlite3_column_text(statement, SESSD_FAILED_COL_EVENT_ID));
	copy_db_text(failed->user, sizeof(failed->user),
	             sqlite3_column_text(statement, SESSD_FAILED_COL_USER));
	copy_db_text(failed->tty, sizeof(failed->tty),
	             sqlite3_column_text(statement, SESSD_FAILED_COL_TTY));
	copy_db_text(failed->host, sizeof(failed->host),
	             sqlite3_column_text(statement, SESSD_FAILED_COL_HOST));
	copy_db_text(failed->service, sizeof(failed->service),
	             sqlite3_column_text(statement, SESSD_FAILED_COL_SERVICE));
	failed->timestamp_us = sqlite3_column_int64(statement, SESSD_FAILED_COL_TIMESTAMP);
}

static int
collect_faileds(sqlite3 *handle, const char *sql, const struct sessd_session_filter *filter,
                int64_t limit, struct sessd_failed_t **out, size_t *out_count)
{
	sqlite3_stmt          *statement = NULL;
	struct sessd_failed_t *rows = NULL;
	size_t                 capacity = 0;
	size_t                 count = 0;
	int                    rc = sqlite3_prepare_v2(handle, sql, -1, &statement, NULL);

	if (rc != SQLITE_OK) {
		return -EIO;
	}
	if (filter->user != NULL) {
		rc = bind_text_or_null(statement, 1, filter->user);
	}
	{
		int index = filter->user != NULL ? 2 : 1;

		if (rc == 0 && filter->has_since) {
			rc = bind_int64(statement, index, filter->since_us);
			index += 1;
		}
		if (rc == 0 && filter->has_until) {
			rc = bind_int64(statement, index, filter->until_us);
			index += 1;
		}
		if (rc == 0) {
			rc = bind_int64(statement, index, limit);
		}
	}
	while (rc == 0) {
		int step = sqlite3_step(statement);

		if (step == SQLITE_DONE) {
			break;
		}
		if (step != SQLITE_ROW) {
			rc = -EIO;
			break;
		}
		/* failed_list is capped by filter->limit, so this is defensive. */
		if (count >= SESSD_DB_MAX_UNBOUNDED_ROWS) { /* LCOV_EXCL_BR_LINE */
			rc = -ENOMEM;
			break;
		}
		rc = grow_array((void **)&rows, &capacity, count + 1U, sizeof(*rows));
		if (rc != 0) {
			break;
		}
		failed_from_row(statement, &rows[count]);
		count += 1U;
	}
	(void)sqlite3_finalize(statement);
	if (rc != 0) {
		free(rows);
		return rc;
	}
	*out = rows;
	*out_count = count;
	return 0;
}

int
sessd_db_failed_list(const struct sessd_db *db, const struct sessd_session_filter *filter,
                     struct sessd_failed_t **out, size_t *out_count)
{
	const struct sessd_session_filter unfiltered = { 0 };
	char                             *sql = NULL;
	size_t                            limit;
	int                               rc;

	if (db == NULL || out == NULL || out_count == NULL) {
		return -EINVAL;
	}
	if (filter == NULL) {
		filter = &unfiltered;
	}
	if (filter->user != NULL && !text_fits(filter->user, SESSD_MAX_USER_LEN)) {
		return -EINVAL;
	}
	limit = filter->limit;
	if (limit == 0U) {
		limit = SESSD_DB_DEFAULT_LIMIT;
	}
	if (limit > SESSD_DB_MAX_LIMIT) {
		limit = SESSD_DB_MAX_LIMIT;
	}
	*out = NULL;
	*out_count = 0;

	rc = build_failed_list_sql(db->handle, filter, &sql);
	if (rc != 0) { /* LCOV_EXCL_BR_LINE: builder failure is OOM-only */
		return rc;
	}
	rc = collect_faileds(db->handle, sql, filter, (int64_t)limit, out, out_count);
	sqlite3_free(sql);
	return rc;
}

void
sessd_db_faileds_free(struct sessd_failed_t *faileds)
{
	free(faileds);
}

int
sessd_db_lastlog_list(const struct sessd_db *db, const char *user,
                      struct sessd_lastlog_info_t **out, size_t *out_count)
{
	static const char select_sql[] =
		"SELECT user, last_timestamp_us, last_tty, last_host, last_service, last_source_ip "
		"FROM lastlog WHERE (?1 IS NULL OR user = ?1) "
		"ORDER BY last_timestamp_us DESC";
	sqlite3_stmt                *statement = NULL;
	struct sessd_lastlog_info_t *rows = NULL;
	size_t                       capacity = 0;
	size_t                       count = 0;
	int                          rc;

	if (db == NULL || out == NULL || out_count == NULL) {
		return -EINVAL;
	}
	if (user != NULL && !text_fits(user, SESSD_MAX_USER_LEN)) {
		return -EINVAL;
	}
	*out = NULL;
	*out_count = 0;

	rc = sqlite3_prepare_v2(db->handle, select_sql, -1, &statement, NULL);
	if (rc != SQLITE_OK) {
		return -EIO;
	}
	rc = bind_text_or_null(statement, SESSD_BIND_LOOKUP_VALUE, user);
	if (rc != 0) {
		goto cleanup;
	}

	for (;;) {
		rc = sqlite3_step(statement);
		if (rc == SQLITE_DONE) {
			rc = 0;
			break;
		}
		if (rc != SQLITE_ROW) {
			rc = -EIO;
			goto cleanup;
		}
		if (count >= SESSD_DB_MAX_UNBOUNDED_ROWS) {
			rc = -ENOMEM;
			goto cleanup;
		}
		rc = grow_array((void **)&rows, &capacity, count + 1U, sizeof(*rows));
		if (rc != 0) {
			goto cleanup;
		}
		copy_db_text(rows[count].user, sizeof(rows[count].user),
		             sqlite3_column_text(statement, 0));
		rows[count].last_login_us = sqlite3_column_int64(statement, 1);
		copy_db_text(rows[count].tty, sizeof(rows[count].tty),
		             sqlite3_column_text(statement, 2));
		copy_db_text(rows[count].host, sizeof(rows[count].host),
		             sqlite3_column_text(statement, 3));
		copy_db_text(rows[count].service, sizeof(rows[count].service),
		             sqlite3_column_text(statement, SESSD_LASTLOG_COL_SERVICE));
		copy_db_text(rows[count].source_ip, sizeof(rows[count].source_ip),
		             sqlite3_column_text(statement, SESSD_LASTLOG_COL_SOURCE_IP));
		count += 1U;
	}

cleanup:
	(void)sqlite3_finalize(statement);
	if (rc != 0) {
		free(rows);
		return rc;
	}
	*out = rows;
	*out_count = count;
	return 0;
}

int
sessd_db_prune_before(struct sessd_db *db, int64_t before_us, int64_t *out_deleted)
{
	static const char delete_sql[] = "DELETE FROM events WHERE id IN "
					 "(SELECT id FROM events WHERE timestamp_us < ? "
					 "AND NOT (type = 1 AND status IN (0, 1)) "
					 "ORDER BY timestamp_us, id LIMIT ?)";
	sqlite3_stmt     *statement = NULL;
	int               rc;

	if (db == NULL) {
		return -EINVAL;
	}
	rc = sqlite3_prepare_v2(db->handle, delete_sql, -1, &statement, NULL);
	if (rc != SQLITE_OK) {
		return map_write_error(db, rc);
	}
	rc = bind_int64(statement, 1, before_us);
	if (rc != 0) {
		rc = map_write_error(db, rc);
		goto cleanup;
	}
	rc = bind_int64(statement, 2, (int64_t)SESSD_DB_PRUNE_BATCH);
	if (rc != 0) {
		rc = map_write_error(db, rc);
		goto cleanup;
	}
	rc = sqlite3_step(statement);
	if (rc != SQLITE_DONE) {
		rc = map_write_error(db, rc);
		goto cleanup;
	}
	if (out_deleted != NULL) {
		*out_deleted = (int64_t)sqlite3_changes(db->handle);
	}
	rc = 0;

cleanup:
	(void)sqlite3_finalize(statement);
	return rc;
}

void
sessd_db_sessions_free(struct sessd_session_t *sessions)
{
	free(sessions);
}

void
sessd_db_open_sessions_free(struct sessd_open_session_t *sessions)
{
	free(sessions);
}

void
sessd_db_lastlogs_free(struct sessd_lastlog_info_t *lastlogs)
{
	free(lastlogs);
}
