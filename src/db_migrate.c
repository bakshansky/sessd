/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "db_migrate.h"

#include <errno.h>
#include <sqlite3.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#include "sessd/common.h"
#include "sessd/db.h"
#include "sessd/log.h"

/* Bound the per-table "seen" bitmap at compile time: schema_is_current() below
 * is the only caller and its widest table has 16 columns (COMMENT
 * db_migrate.c:158). */
#define SESSD_MIGRATE_MAX_COLUMNS 32U

static const char schema_v1[] =
	"CREATE TABLE events ("
	"id INTEGER PRIMARY KEY,"
	"session_id TEXT NOT NULL UNIQUE,"
	"timestamp_us INTEGER NOT NULL,"
	"type INTEGER NOT NULL,"
	"status INTEGER NOT NULL DEFAULT 0,"
	"user TEXT NOT NULL,"
	"tty TEXT,"
	"host TEXT,"
	"service TEXT,"
	"source_ip TEXT,"
	"container TEXT,"
	"pid INTEGER,"
	"boot_id TEXT,"
	"event_id TEXT,"
	"logout_us INTEGER DEFAULT NULL,\n"
	"created_us INTEGER NOT NULL\n"
	");\n"
	"CREATE TABLE lastlog (\n"
	"user TEXT PRIMARY KEY,\n"
	"last_timestamp_us INTEGER NOT NULL,\n"
	"last_tty TEXT,\n"
	"last_host TEXT,\n"
	"last_service TEXT,\n"
	"last_source_ip TEXT\n"
	");\n"
	"CREATE INDEX idx_events_user_time ON events(user, timestamp_us DESC);\n"
	"CREATE INDEX idx_events_time ON events(timestamp_us DESC);\n"
	"CREATE INDEX idx_events_status ON events(status);\n"
	"CREATE INDEX idx_events_pid ON events(pid);\n"
	"CREATE UNIQUE INDEX idx_events_event_id ON events(event_id);\n"
	"CREATE INDEX idx_events_boot_id ON events(boot_id);\n"
	"CREATE TRIGGER trg_lastlog_on_insert "
	"AFTER INSERT ON events "
	"WHEN NEW.type = 1 AND NEW.status = 1 "
	"BEGIN "
	"INSERT INTO lastlog (user, last_timestamp_us, last_tty, last_host, "
	"last_service, last_source_ip) "
	"VALUES (NEW.user, NEW.timestamp_us, NEW.tty, NEW.host, NEW.service, "
	"NEW.source_ip) "
	"ON CONFLICT(user) DO UPDATE SET "
	"last_timestamp_us = excluded.last_timestamp_us, "
	"last_tty = excluded.last_tty, "
	"last_host = excluded.last_host, "
	"last_service = excluded.last_service, "
	"last_source_ip = excluded.last_source_ip "
	"WHERE excluded.last_timestamp_us > lastlog.last_timestamp_us;"
	"END;"
	"CREATE TRIGGER trg_lastlog_on_confirm "
	"AFTER UPDATE OF status ON events "
	"WHEN NEW.type = 1 AND NEW.status = 1 AND OLD.status != 1 "
	"BEGIN "
	"INSERT INTO lastlog (user, last_timestamp_us, last_tty, last_host, "
	"last_service, last_source_ip) "
	"VALUES (NEW.user, NEW.timestamp_us, NEW.tty, NEW.host, NEW.service, "
	"NEW.source_ip) "
	"ON CONFLICT(user) DO UPDATE SET "
	"last_timestamp_us = excluded.last_timestamp_us, "
	"last_tty = excluded.last_tty, "
	"last_host = excluded.last_host, "
	"last_service = excluded.last_service, "
	"last_source_ip = excluded.last_source_ip "
	"WHERE excluded.last_timestamp_us > lastlog.last_timestamp_us;"
	"END;";

/**
 * exec_sql() - execute one static SQL script.
 *
 * The script is built from compile-time strings only; user data never reaches
 * sqlite3_exec().
 *
 * @return 0 on success, -EIO on failure.
 */
static int
exec_sql(sqlite3 *handle, const char *sql)
{
	char *error_message = NULL;
	int   rc = sqlite3_exec(handle, sql, NULL, NULL, &error_message);

	if (rc != SQLITE_OK) {
		sessd_log_error("database migration failed: %s\n",
		                error_message != NULL ? error_message : sqlite3_errstr(rc));
		sqlite3_free(error_message);
		return -EIO;
	}
	return 0;
}

/**
 * read_user_version() - read the stored schema version before migrating.
 *
 * The migration path must know whether to create, upgrade, or refuse the
 * database; a failed read aborts open instead of guessing a version.
 */
static int
read_user_version(sqlite3 *handle, int *version)
{
	sqlite3_stmt *statement = NULL;
	int           rc;

	rc = sqlite3_prepare_v2(handle, "PRAGMA user_version", -1, &statement, NULL);
	if (rc != SQLITE_OK) {
		return -EIO;
	}

	rc = sqlite3_step(statement);
	if (rc != SQLITE_ROW) {
		sqlite3_finalize(statement);
		return -EIO;
	}

	*version = sqlite3_column_int(statement, 0);
	sqlite3_finalize(statement);
	return 0;
}

/**
 * type_matches() - compare a declared SQLite type with the expected one.
 *
 * SQLite preserves the declared type spelling, so compare ASCII case-insensitively
 * against our canonical TEXT/INTEGER schema. A different type (e.g. TEXT where
 * INTEGER is expected) is still rejected.
 */
static bool
type_matches(const char *declared, const char *expected)
{
	return strcasecmp(declared, expected) == 0;
}

/**
 * table_has_columns() - verify a table has exactly the expected columns/types.
 *
 * Version 1 is strict: an extra column (such as pid_start_ticks from an earlier
 * version 1 database) is rejected as well as a missing or mismatched one.
 * Returns 0 and sets *out_complete when PRAGMA table_info ran successfully;
 * *out_complete is false unless the total column count equals count and every
 * declared type matches. A SQLITE_BUSY/IOERR while reading the schema is an
 * operational failure (-EIO), not evidence that the database is old.
 */
static int
table_has_columns(sqlite3 *handle, const char *table, const char *const *columns,
                  const char *const *types, size_t count, bool *out_complete)
{
	char          sql[64];
	sqlite3_stmt *statement = NULL;
	bool          seen[SESSD_MIGRATE_MAX_COLUMNS] = { false };
	bool          mismatch = false;
	size_t        found = 0;
	size_t        column_count = 0;
	int           written;
	int           rc;

	*out_complete = false;
	written =
		snprintf(sql, sizeof(sql), "PRAGMA table_info(%s)", table); /* LCOV_EXCL_BR_LINE */
	if (written < 0 || (size_t)written >= sizeof(sql)) {                /* LCOV_EXCL_BR_LINE */
		return -EIO;                                                /* LCOV_EXCL_LINE */
	}
	rc = sqlite3_prepare_v2(handle, sql, -1, &statement, NULL);
	if (rc != SQLITE_OK) {
		return -EIO;
	}
	for (;;) {
		const unsigned char *name;
		const unsigned char *declared_type;

		rc = sqlite3_step(statement);
		if (rc == SQLITE_DONE) {
			break;
		}
		if (rc != SQLITE_ROW) {
			(void)sqlite3_finalize(statement);
			return -EIO;
		}
		column_count += 1U;
		name = sqlite3_column_text(statement, 1);
		declared_type = sqlite3_column_text(statement, 2);
		if (name != NULL) { /* LCOV_EXCL_BR_LINE: table_info name is never NULL */
			const char *type = declared_type == NULL ? "" : (const char *)declared_type;

			for (size_t index = 0; index < count; ++index) {
				if (!seen[index] &&
				    strcmp((const char *)name, columns[index]) == 0) {
					seen[index] = true;
					found += 1U;
					if (!type_matches(type, types[index]) &&
					    strcasecmp(type, types[index]) != 0) {
						mismatch = true;
					}
					break;
				}
			}
		}
	}
	/* Strict v1: reject extra, missing, or mismatched columns. */
	(void)sqlite3_finalize(statement);
	*out_complete = column_count == count && found == count && !mismatch;
	return 0;
}

/**
 * schema_is_current() - validate the complete structure for the current version.
 *
 * Returns 0 with *out_current set, or -EIO when SQLite cannot read the schema.
 */
static int
schema_is_current(sqlite3 *handle, bool *out_current)
{
	static const char *const event_columns[] = {
		"id",   "event_id", "session_id", "timestamp_us", "type",      "status",
		"user", "tty",      "host",       "service",      "source_ip", "container",
		"pid",  "boot_id",  "logout_us",  "created_us",
	};
	static const char *const event_types[] = {
		"INTEGER", "TEXT", "TEXT", "INTEGER", "INTEGER", "INTEGER", "TEXT",    "TEXT",
		"TEXT",    "TEXT", "TEXT", "TEXT",    "INTEGER", "TEXT",    "INTEGER", "INTEGER",
	};
	static const char *const lastlog_columns[] = {
		"user",      "last_timestamp_us", "last_tty",
		"last_host", "last_service",      "last_source_ip",
	};
	static const char *const lastlog_types[] = {
		"TEXT", "INTEGER", "TEXT", "TEXT", "TEXT", "TEXT",
	};
	bool complete = false;
	int  rc;

	_Static_assert(SESSD_ARRAY_SIZE(event_columns) <= SESSD_MIGRATE_MAX_COLUMNS,
	               "seen bitmap is too small for the events schema");
	_Static_assert(SESSD_ARRAY_SIZE(lastlog_columns) <= SESSD_MIGRATE_MAX_COLUMNS,
	               "seen bitmap is too small for the lastlog schema");

	*out_current = false;
	rc = table_has_columns(handle, "events", event_columns, event_types,
	                       SESSD_ARRAY_SIZE(event_columns), &complete);
	if (rc != 0) {
		return rc;
	}
	if (!complete) {
		return 0;
	}
	rc = table_has_columns(handle, "lastlog", lastlog_columns, lastlog_types,
	                       SESSD_ARRAY_SIZE(lastlog_columns), &complete);
	if (rc != 0) {
		return rc;
	}
	*out_current = complete;
	return 0;
}

static void
rollback_if_active(sqlite3 *handle)
{
	/* A failed COMMIT may already have closed the transaction; rolling back
	 * unconditionally would mask the original error with a spurious one. */
	if (sqlite3_get_autocommit(handle) == 0) {
		(void)exec_sql(handle, "ROLLBACK");
	}
}

/**
 * apply_migration() - apply one schema step in a transaction.
 *
 * Wrapping the DDL and the user_version bump together is the whole point: if
 * the process dies between them, the next open sees version 0 and re-runs the
 * same script rather than believing a half-built schema is current.
 */
static int
apply_migration(sqlite3 *handle, const char *schema, const char *version_sql)
{
	int rc;

	rc = exec_sql(handle, "BEGIN IMMEDIATE");
	if (rc != 0) {
		return rc;
	}

	rc = exec_sql(handle, schema);
	if (rc == 0) {
		rc = exec_sql(handle, version_sql);
	}
	if (rc != 0) {
		rollback_if_active(handle);
		return rc;
	}

	rc = exec_sql(handle, "COMMIT");
	if (rc != 0) {
		rollback_if_active(handle);
		return rc;
	}
	return 0;
}

int
sessd_db_migrate(sqlite3 *handle)
{
	int  version = 0;
	bool current = false;
	int  rc;

	if (handle == NULL) {
		return -EINVAL;
	}

	rc = read_user_version(handle, &version);
	if (rc != 0) {
		return rc;
	}

	if (version > SESSD_DB_SCHEMA_VERSION) {
		sessd_log_error(
			"database schema version %d is newer than supported %d; upgrade sessd\n",
			version, SESSD_DB_SCHEMA_VERSION);
		return -ENOTSUP;
	}

	if (version == 0) {
		rc = apply_migration(handle, schema_v1, "PRAGMA user_version = 1");
		if (rc != 0) {
			return rc;
		}
		version = SESSD_DB_SCHEMA_VERSION;
	} else if (version != SESSD_DB_SCHEMA_VERSION) {
		return -ENOTSUP;
	}
	rc = schema_is_current(handle, &current);
	if (rc != 0) {
		return rc;
	}
	if (!current) {
		sessd_log_error("database schema version %d does not match this build's strict v1 "
		                "schema; back up/remove the DB so sessd recreates it\n",
		                version);
		return -ENOTSUP;
	}
	return 0;
}
