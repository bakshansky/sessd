/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "tool_common.h"

#include <errno.h>
#include <pwd.h>
#include <sqlite3.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/types.h>
#include <unistd.h>

#include "sessd-version.h"
#include "sessd/common.h"
#include "sessd/db.h"
#include "sessd/util_string.h"
#include "sessd/util_uuid.h"
#include "sessd/util_wtmp.h"

#define LEGACY_LASTLOG_SIZE 292U
#define ESTIMATED_EVENT_BYTES 512
#define ESTIMATED_LASTLOG_BYTES 256

/**
 * struct legacy_lastlog - on-disk 292-byte lastlog record, decoded from raw
 * little-endian bytes.
 *
 * Indexed by UID in the sparse lastlog file. The C struct on libc can be 292
 * or 296 bytes (musl pads to 296), so never read the file through struct
 * lastlog: decode fixed offsets 0 (time), 4 (line[32]), and 36 (host[256])
 * explicitly. The time field is an unsigned 32-bit Unix timestamp; treating
 * it as signed would render 0x80000000 as 1901 instead of 2038.
 */
struct legacy_lastlog {
	uint32_t ll_time;
	char     ll_line[32];
	char     ll_host[256];
};

_Static_assert(sizeof(struct legacy_lastlog) == LEGACY_LASTLOG_SIZE, "legacy lastlog size");

/** Decode a little-endian uint32_t by hand: the file is fixed-endian, so a
 * host-endian read would break on a big-endian machine. */
static uint32_t
read_le32(const unsigned char *bytes)
{
	return (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8U) | ((uint32_t)bytes[2] << 16U) |
	       ((uint32_t)bytes[3] << 24U);
}

/**
 * decode_lastlog() - parse one 292-byte raw record into @p record.
 *
 * @param raw exactly LEGACY_LASTLOG_SIZE bytes of file data; the fixed offsets
 *  follow the on-disk layout, not the padded libc struct.
 * @param record destination for the decoded fields.
 */
static void
decode_lastlog(const unsigned char raw[LEGACY_LASTLOG_SIZE], struct legacy_lastlog *record)
{
	record->ll_time = read_le32(raw);
	memcpy(record->ll_line, raw + 4U, sizeof(record->ll_line));
	memcpy(record->ll_host, raw + 36U, sizeof(record->ll_host));
}

/* Keep the field unsigned by contract: a signed 32-bit time makes 0x80000000
 * look like 1901, which turns every post-2038 login into a pre-1970 one. */
_Static_assert(_Generic(((struct legacy_lastlog *)0)->ll_time, uint32_t: 1, default: 0),
               "lastlog ll_time must be uint32_t (unsigned)");

/**
 * struct migrate_options - parsed command-line paths and flags.
 *
 * All path pointers are borrowed from argv and must not be freed. resolve_uid
 * defaults to true; --no-resolve skips the lastlog import entirely.
 */
struct migrate_options {
	const char *db_path;
	const char *wtmp_path;
	const char *btmp_path;
	const char *lastlog_path;
	const char *from_wtmpdb;
	const char *from_lastlog2;
	bool        dry_run;
	bool        resolve_uid;
	bool        wtmp_explicit;
	bool        btmp_explicit;
	bool        lastlog_explicit;
};

/**
 * struct migrate_stats - counters printed by sessd-migrate.
 *
 * records_read counts wtmp/btmp records; sessions_paired counts matched
 * logins. The counters are deliberately coarse: orphan_logins, orphan_logouts
 * and clock_regressions flag pairing anomalies so a bad source file is visible
 * without a full trace; unknown_uids and corrupted_records count input that
 * was skipped rather than failing the whole import. failed_records counts btmp
 * failures, and estimated_db_growth is a byte estimate used by --dry-run to
 * warn about disk use before anything is written.
 */
struct migrate_stats {
	int64_t records_read;
	int64_t sessions_paired;
	int64_t orphan_logins;
	int64_t orphan_logouts;
	int64_t unknown_uids;
	int64_t corrupted_records;
	int64_t lastlog_entries;
	int64_t failed_records;
	int64_t clock_regressions;
	int64_t wtmpdb_records;
	int64_t wtmpdb_sessions;
	int64_t wtmpdb_reboots;
	int64_t wtmpdb_skipped;
	int64_t lastlog2_entries;
	int64_t lastlog2_skipped;
	int64_t estimated_db_growth;
};

static const char *program_name = "sessd-migrate";

static void
usage(FILE *stream)
{
	sessd_tool_printf(stream, "Usage: %s [options]\n", program_name);
	sessd_tool_printf(stream, "\n");
	sessd_tool_printf(stream,
	                  "Import legacy binary and SQLite wtmpdb/lastlog2 history into sessd.\n");
	sessd_tool_printf(stream, "\n");
	sessd_tool_printf(
		stream,
		"  --db PATH        history database (default /var/lib/sessd/history.db)\n");
	sessd_tool_printf(stream, "  --wtmp PATH      wtmp file (default /var/log/wtmp)\n");
	sessd_tool_printf(stream, "  --btmp PATH      btmp file (default /var/log/btmp)\n");
	sessd_tool_printf(stream, "  --lastlog PATH   lastlog file (default /var/log/lastlog)\n");
	sessd_tool_printf(
		stream, "  --from-wtmpdb PATH  import a wtmpdb SQLite database (explicit path)\n");
	sessd_tool_printf(
		stream,
		"  --from-lastlog2 PATH import a lastlog2 SQLite database (explicit path)\n");
	sessd_tool_printf(stream,
	                  "  --dry-run        parse and report without writing the database\n");
	sessd_tool_printf(stream,
	                  "  --resolve-uid    resolve lastlog UIDs with getpwuid (default)\n");
	sessd_tool_printf(stream, "  --no-resolve     skip lastlog UID resolution\n");
	sessd_tool_printf(stream, "  --help           show this help\n");
	sessd_tool_printf(stream, "  --version        show the version\n");
}

static int
usage_error(const char *message)
{
	sessd_tool_errf("%s: %s\n", program_name, message);
	usage(stderr);
	return 2;
}

static void
migration_warning(void *userdata, const struct sessd_wtmp_warning *warning)
{
	char text[SESSD_MAX_PATH_LEN + 256U];

	(void)userdata;
	sessd_wtmp_warning_format(warning, text, sizeof(text));
	sessd_tool_errf("%s: %s\n", program_name, text);
}

static int
ensure_event(struct sessd_db *db, const struct sessd_event_t *event,
             char session_id[SESSD_UUID_STR_LEN])
{
	struct sessd_event_lookup_t lookup;
	int                         rc = sessd_db_event_insert(db, event, NULL);

	if (rc == 0) {
		return sessd_wtmp_copy_field(session_id, SESSD_UUID_STR_LEN, event->session_id,
		                             strlen(event->session_id));
	}
	if (rc != -EEXIST) {
		return rc;
	}
	rc = sessd_db_event_find_by_event_id(db, event->event_id, &lookup);
	if (rc != 0) {
		return rc;
	}
	return sessd_wtmp_copy_field(session_id, SESSD_UUID_STR_LEN, lookup.session_id,
	                             strlen(lookup.session_id));
}

static int
import_wtmp_session(struct sessd_db *db, bool dry_run, const struct sessd_wtmp_session *session)
{
	char                 name[512];
	char                 event_id[SESSD_UUID_STR_LEN];
	char                 session_id[SESSD_UUID_STR_LEN];
	struct sessd_event_t event = { 0 };
	int64_t              logout_us;
	int                  rc;

	rc = sessd_wtmp_make_name("wtmp:", session->user, session->login_us, session->tty,
	                          session->pid, name, sizeof(name));
	if (rc != 0) {
		return rc;
	}
	rc = sessd_uuid_v5(name, event_id);
	if (rc != 0) {
		return rc;
	}
	rc = sessd_wtmp_make_name("session:", event_id, 0, "", 0, name, sizeof(name));
	if (rc != 0) {
		return rc;
	}
	rc = sessd_uuid_v5(name, session_id);
	if (rc != 0) {
		return rc;
	}
	if (dry_run || db == NULL) {
		return 0;
	}

	event.event_id = event_id;
	event.session_id = session_id;
	event.timestamp_us = session->login_us;
	event.type = SESSD_EVENT_LOGIN;
	event.status = SESSD_EVENT_CONFIRMED;
	event.user = session->user;
	event.tty = session->tty;
	event.host = session->host;
	event.service = "imported";
	event.pid = session->pid;
	rc = ensure_event(db, &event, session_id);
	if (rc != 0) {
		return rc;
	}
	/* Close a still-open session at its own login time, not at "now": this
	 * matches the pre-ADR-0010 migration behavior, so re-running the import
	 * does not produce a different end time for the same record. */
	logout_us = session->still_logged_in ? session->login_us : session->logout_us;
	rc = sessd_db_event_close(db, session_id, logout_us);
	return rc == -ENOENT ? 0 : rc;
}

static int
handle_failed_login(struct sessd_db *db, bool dry_run, const struct sessd_legacy_utmp *record,
                    struct migrate_stats *stats)
{
	char    user[SESSD_MAX_USER_LEN];
	char    tty[SESSD_MAX_TTY_LEN];
	char    host[SESSD_MAX_HOST_LEN];
	char    name[512];
	char    event_id[SESSD_UUID_STR_LEN];
	char    session_id[SESSD_UUID_STR_LEN];
	int64_t timestamp_us =
		(int64_t)(uint32_t)record->tv_sec * INT64_C(1000000) + (int64_t)record->tv_usec;
	struct sessd_event_t event = { 0 };
	int                  rc;

	if (sessd_wtmp_copy_field(user, sizeof(user), record->ut_user, sizeof(record->ut_user)) !=
	            0 ||
	    sessd_wtmp_copy_field(tty, sizeof(tty), record->ut_line, sizeof(record->ut_line)) !=
	            0 ||
	    sessd_wtmp_copy_field(host, sizeof(host), record->ut_host, sizeof(record->ut_host)) !=
	            0) {
		stats->corrupted_records += 1;
		sessd_tool_errf("%s: oversized failed-login field skipped\n", program_name);
		return 0;
	}
	if (user[0] == '\0') {
		stats->corrupted_records += 1;
		sessd_tool_errf("%s: userless failed-login record skipped\n", program_name);
		return 0;
	}
	if (timestamp_us <= 0) {
		stats->corrupted_records += 1;
		sessd_tool_errf("%s: failed-login record with invalid time skipped\n",
		                program_name);
		return 0;
	}
	stats->failed_records += 1;
	rc = sessd_wtmp_make_name("btmp:", user, timestamp_us, tty, (pid_t)record->ut_pid, name,
	                          sizeof(name));
	if (rc == 0) {
		rc = sessd_uuid_v5(name, event_id);
	}
	if (rc == 0) {
		rc = sessd_wtmp_make_name("session:", event_id, 0, "", 0, name, sizeof(name));
	}
	if (rc == 0) {
		rc = sessd_uuid_v5(name, session_id);
	}
	if (rc != 0) {
		return rc;
	}
	if (!dry_run && db != NULL) {
		event.event_id = event_id;
		event.session_id = session_id;
		event.timestamp_us = timestamp_us;
		event.type = SESSD_EVENT_FAILED;
		event.status = SESSD_EVENT_CLOSED;
		event.user = user;
		event.tty = tty;
		event.host = host;
		event.service = "imported";
		event.pid = (pid_t)record->ut_pid;
		event.logout_us = timestamp_us;
		rc = ensure_event(db, &event, session_id);
		if (rc != 0) {
			return rc;
		}
	}
	return 0;
}

static int
process_wtmp_file(const char *path, struct sessd_db *db, bool dry_run, struct migrate_stats *stats,
                  bool required)
{
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    wtmp_stats;
	size_t                     count = 0;
	int                        rc =
		sessd_wtmp_read_file(path, migration_warning, NULL, &sessions, &count, &wtmp_stats);

	if (rc != 0) {
		if (!required) {
			return 0;
		}
		if (rc == -EIO) {
			sessd_tool_errf("%s: cannot read %s: %s\n", program_name, path,
			                strerror(EIO));
			return rc;
		}
		sessd_tool_errf("%s: cannot open %s: %s\n", program_name, path, strerror(-rc));
		return -ENOENT;
	}
	stats->records_read += wtmp_stats.records_read;
	stats->sessions_paired += wtmp_stats.sessions_paired;
	stats->orphan_logins += wtmp_stats.orphan_logins;
	stats->orphan_logouts += wtmp_stats.orphan_logouts;
	stats->corrupted_records += wtmp_stats.corrupted_records;
	stats->clock_regressions += wtmp_stats.clock_regressions;
	for (size_t index = 0; index < count; ++index) {
		rc = import_wtmp_session(db, dry_run, &sessions[index]);
		if (rc != 0) {
			break;
		}
	}
	free(sessions);
	return rc;
}

static int
process_btmp_file(const char *path, struct sessd_db *db, bool dry_run, struct migrate_stats *stats,
                  bool required)
{
	FILE                    *file = fopen(path, "rb");
	struct sessd_legacy_utmp record;

	if (file == NULL) {
		if (!required) {
			return 0;
		}
		sessd_tool_errf("%s: cannot open %s: %s\n", program_name, path, strerror(errno));
		return -ENOENT;
	}
	for (;;) {
		size_t count = fread(&record, 1U, sizeof(record), file);

		if (count == 0U) {
			if (ferror(file) != 0) {
				(void)fclose(file);
				return -EIO;
			}
			break;
		}
		if (count != sizeof(record)) {
			stats->corrupted_records += 1;
			sessd_tool_errf("%s: truncated record at end of %s\n", program_name, path);
			break;
		}
		stats->records_read += 1;
		{
			int rc = handle_failed_login(db, dry_run, &record, stats);

			if (rc != 0) {
				(void)fclose(file);
				return rc;
			}
		}
	}
	(void)fclose(file);
	return 0;
}

static int
import_lastlog_record(const struct migrate_options *options, struct sessd_db *db,
                      const struct legacy_lastlog *record, uid_t uid, struct migrate_stats *stats)
{
	struct passwd              *password;
	struct sessd_lastlog_info_t entry = { 0 };

	if (record->ll_time == 0) {
		return 0;
	}
	password = getpwuid(uid);
	if (password == NULL || password->pw_name == NULL || password->pw_name[0] == '\0') {
		/* Warn once per UID: the file is indexed by UID, so the same
		 * missing account cannot legitimately appear twice here. */
		sessd_tool_errf("%s: unknown uid %u for lastlog entry, skipped "
		                "(use --no-resolve to silence)\n",
		                program_name, (unsigned int)uid);
		stats->unknown_uids += 1;
		return 0;
	}
	if (sessd_wtmp_copy_field(entry.user, sizeof(entry.user), password->pw_name,
	                          strlen(password->pw_name)) != 0 ||
	    sessd_wtmp_copy_field(entry.tty, sizeof(entry.tty), record->ll_line,
	                          sizeof(record->ll_line)) != 0 ||
	    sessd_wtmp_copy_field(entry.host, sizeof(entry.host), record->ll_host,
	                          sizeof(record->ll_host)) != 0 ||
	    sessd_strlcpy(entry.service, sizeof(entry.service), "imported") != 0) {
		stats->corrupted_records += 1;
		sessd_tool_errf("%s: oversized lastlog field skipped\n", program_name);
		return 0;
	}
	/* Widen the unsigned field first so a post-2038 value stays positive. */
	entry.last_login_us = (int64_t)(uint32_t)record->ll_time * INT64_C(1000000);
	if (!options->dry_run && db != NULL) {
		int rc = sessd_db_lastlog_upsert(db, &entry);

		if (rc != 0) {
			return rc;
		}
	}
	stats->lastlog_entries += 1;
	return 0;
}

static int
process_lastlog(const struct migrate_options *options, struct sessd_db *db,
                struct migrate_stats *stats)
{
	FILE                 *file = fopen(options->lastlog_path, "rb");
	unsigned char         raw[LEGACY_LASTLOG_SIZE];
	struct legacy_lastlog record;
	uid_t                 uid = 0;
	off_t                 size;
	off_t                 offset;

	if (file == NULL) {
		if (!options->lastlog_explicit) {
			return 0;
		}
		sessd_tool_errf("%s: cannot open %s: %s\n", program_name, options->lastlog_path,
		                strerror(errno));
		return -ENOENT;
	}
	if (!options->resolve_uid) {
		sessd_tool_errf("%s: --no-resolve selected; lastlog import skipped\n",
		                program_name);
		(void)fclose(file);
		return 0;
	}
	/* Check the whole file length first: a short tail would be read as a
	 * full 292-byte record by the loop below and yield a bogus uid. */
	if (fseeko(file, 0, SEEK_END) != 0) {
		(void)fclose(file);
		return -EIO;
	}
	size = ftello(file);
	if (size < 0 || size % (off_t)LEGACY_LASTLOG_SIZE != 0) {
		stats->corrupted_records += 1;
		sessd_tool_errf("%s: truncated lastlog record at end of %s\n", program_name,
		                options->lastlog_path);
		(void)fclose(file);
		return 0;
	}
	if (fseeko(file, 0, SEEK_SET) != 0) {
		(void)fclose(file);
		return -EIO;
	}
	for (offset = 0; offset < size; offset += (off_t)LEGACY_LASTLOG_SIZE) {
		int rc;

		if (fread(raw, 1U, sizeof(raw), file) != sizeof(raw)) {
			(void)fclose(file);
			return -EIO;
		}
		decode_lastlog(raw, &record);
		rc = import_lastlog_record(options, db, &record, uid, stats);
		if (rc != 0) {
			(void)fclose(file);
			return rc;
		}
		uid += 1U;
	}
	if (ferror(file) != 0) {
		(void)fclose(file);
		return -EIO;
	}
	(void)fclose(file);
	return 0;
}

enum wtmpdb_record_type {
	WTMPDB_TYPE_EMPTY = 0,
	WTMPDB_TYPE_BOOT_TIME = 1,
	WTMPDB_TYPE_RUNLEVEL = 2,
	WTMPDB_TYPE_USER_PROCESS = 3,
};

enum wtmpdb_column {
	WTMPDB_COL_ID = 0,
	WTMPDB_COL_TYPE,
	WTMPDB_COL_USER,
	WTMPDB_COL_LOGIN,
	WTMPDB_COL_LOGOUT,
	WTMPDB_COL_TTY,
	WTMPDB_COL_HOST,
	WTMPDB_COL_SERVICE,
	WTMPDB_COL_COUNT,
};

/**
 * sqlite_text_or_empty() - read a nullable TEXT column as a C string.
 *
 * A NULL column reads as "" so callers can use plain string checks. The
 * returned pointer is owned by the SQLite statement and is valid only until
 * the next sqlite3_step(), so it must be copied before stepping again.
 */
static const char *
sqlite_text_or_empty(sqlite3_stmt *statement, int column)
{
	const unsigned char *text = sqlite3_column_text(statement, column);

	return text == NULL ? "" : (const char *)text;
}

static bool
field_fits(const char *value, size_t limit)
{
	return value != NULL && strlen(value) < limit;
}

static int
open_sqlite_readonly(const char *path, sqlite3 **out)
{
	int rc;

	*out = NULL;
	if (access(path, R_OK) != 0) {
		sessd_tool_errf("%s: cannot open %s: %s\n", program_name, path, strerror(errno));
		return -ENOENT;
	}
	rc = sqlite3_open_v2(path, out, SQLITE_OPEN_READONLY, NULL);
	if (rc != SQLITE_OK) {
		sessd_tool_errf("%s: cannot open %s: %s\n", program_name, path,
		                *out == NULL ? sqlite3_errstr(rc) : sqlite3_errmsg(*out));
		sqlite3_close(*out);
		*out = NULL;
		return -EIO;
	}
	(void)sqlite3_busy_timeout(*out, 5000);
	return 0;
}

static const char *const wtmpdb_required_columns[] = {
	"ID", "Type", "User", "Login", "Logout", "TTY", "RemoteHost", "Service",
};

_Static_assert(SESSD_ARRAY_SIZE(wtmpdb_required_columns) == WTMPDB_COL_COUNT,
               "wtmpdb schema check and SELECT column list must agree");

static int
wtmpdb_check_schema(sqlite3 *source)
{
	sqlite3_stmt *statement = NULL;
	bool          found[SESSD_ARRAY_SIZE(wtmpdb_required_columns)] = { false };
	int           rows = 0;
	int rc = sqlite3_prepare_v2(source, "PRAGMA table_info(wtmp)", -1, &statement, NULL);

	if (rc != SQLITE_OK) {
		sessd_tool_errf("%s: wtmpdb read failed: %s\n", program_name,
		                sqlite3_errmsg(source));
		return -EIO;
	}
	while ((rc = sqlite3_step(statement)) == SQLITE_ROW) {
		const char *name = sqlite_text_or_empty(statement, 1);

		rows += 1;
		for (size_t index = 0; index < SESSD_ARRAY_SIZE(wtmpdb_required_columns); ++index) {
			if (strcasecmp(name, wtmpdb_required_columns[index]) == 0) {
				found[index] = true;
				break;
			}
		}
	}
	sqlite3_finalize(statement);
	if (rc != SQLITE_DONE) {
		sessd_tool_errf("%s: wtmpdb read failed: %s\n", program_name,
		                sqlite3_errmsg(source));
		return -EIO;
	}
	if (rows == 0) {
		sessd_tool_errf("%s: wtmpdb schema mismatch: no wtmp table\n", program_name);
		return -ENOENT;
	}
	for (size_t index = 0; index < SESSD_ARRAY_SIZE(wtmpdb_required_columns); ++index) {
		if (!found[index]) {
			sessd_tool_errf("%s: wtmpdb schema mismatch: missing column %s\n",
			                program_name, wtmpdb_required_columns[index]);
			return -ENOENT;
		}
	}
	return 0;
}

static int
make_wtmpdb_ids(int64_t id, char event_id[SESSD_UUID_STR_LEN], char session_id[SESSD_UUID_STR_LEN])
{
	char name[96];
	char session_name[96];
	int  written;
	int  rc;

	written = snprintf(name, sizeof(name), "wtmpdb:%lld", (long long)id);
	if (written < 0 || (size_t)written >= sizeof(name)) {
		return -ENAMETOOLONG;
	}
	rc = sessd_uuid_v5(name, event_id);
	if (rc != 0) {
		return rc;
	}
	rc = sessd_wtmp_make_name("session:", event_id, 0, "", 0, session_name,
	                          sizeof(session_name));
	if (rc != 0) {
		return rc;
	}
	return sessd_uuid_v5(session_name, session_id);
}

struct wtmpdb_row {
	int64_t     id;
	int         type;
	const char *user;
	bool        has_login;
	int64_t     login;
	bool        has_logout;
	int64_t     logout;
	const char *tty;
	const char *host;
	const char *service;
};

static void
read_wtmpdb_row(sqlite3_stmt *statement, struct wtmpdb_row *row)
{
	row->id = sqlite3_column_int64(statement, WTMPDB_COL_ID);
	row->type = sqlite3_column_int(statement, WTMPDB_COL_TYPE);
	row->user = sqlite_text_or_empty(statement, WTMPDB_COL_USER);
	row->has_login = sqlite3_column_type(statement, WTMPDB_COL_LOGIN) != SQLITE_NULL;
	row->login = row->has_login ? sqlite3_column_int64(statement, WTMPDB_COL_LOGIN) : 0;
	row->has_logout = sqlite3_column_type(statement, WTMPDB_COL_LOGOUT) != SQLITE_NULL;
	row->logout = row->has_logout ? sqlite3_column_int64(statement, WTMPDB_COL_LOGOUT) : 0;
	row->tty = sqlite_text_or_empty(statement, WTMPDB_COL_TTY);
	row->host = sqlite_text_or_empty(statement, WTMPDB_COL_HOST);
	row->service = sqlite_text_or_empty(statement, WTMPDB_COL_SERVICE);
}

static int
map_wtmpdb_type(int type, enum sessd_event_type *event_type, const char **kind,
                bool *is_user_process)
{
	switch (type) {
	case WTMPDB_TYPE_USER_PROCESS:
		*event_type = SESSD_EVENT_LOGIN;
		*kind = "USER_PROCESS";
		*is_user_process = true;
		return 0;
	case WTMPDB_TYPE_BOOT_TIME:
		*event_type = SESSD_EVENT_REBOOT;
		*kind = "BOOT_TIME";
		*is_user_process = false;
		return 0;
	default:
		return -ENOTSUP;
	}
}

static bool
validate_wtmpdb_identity(struct wtmpdb_row *row, bool is_user_process, const char *kind,
                         struct migrate_stats *stats)
{
	if (is_user_process) {
		if (row->user[0] == '\0') {
			sessd_tool_errf(
				"%s: wtmpdb USER_PROCESS record %lld has no user; skipped\n",
				program_name, (long long)row->id);
			stats->wtmpdb_skipped += 1;
			return false;
		}
	} else {
		if (row->user[0] == '\0') {
			row->user = "reboot";
		}
		if (row->tty[0] == '\0') {
			row->tty = "~";
		}
	}
	if (!field_fits(row->user, SESSD_MAX_USER_LEN) ||
	    !field_fits(row->tty, SESSD_MAX_TTY_LEN) ||
	    !field_fits(row->host, SESSD_MAX_HOST_LEN) ||
	    !field_fits(row->service, SESSD_MAX_SERVICE_LEN)) {
		sessd_tool_errf("%s: wtmpdb %s record %lld has an oversized field; skipped\n",
		                program_name, kind, (long long)row->id);
		stats->wtmpdb_skipped += 1;
		return false;
	}
	if (row->service[0] == '\0') {
		row->service = "wtmpdb";
	}
	return true;
}

static bool
validate_wtmpdb_times(struct wtmpdb_row *row, const char *kind, struct migrate_stats *stats)
{
	if (!row->has_login || row->login <= 0) {
		sessd_tool_errf("%s: wtmpdb record %lld has no valid login time; skipped\n",
		                program_name, (long long)row->id);
		stats->wtmpdb_skipped += 1;
		return false;
	}
	if (row->has_logout && row->logout <= 0) {
		sessd_tool_errf("%s: wtmpdb %s record %lld has an invalid logout time; left open\n",
		                program_name, kind, (long long)row->id);
		row->has_logout = false;
	}
	if (row->has_logout && row->logout < row->login) {
		sessd_tool_errf(
			"%s: wtmpdb %s record %lld has logout before login; using login time\n",
			program_name, kind, (long long)row->id);
		stats->clock_regressions += 1;
		row->logout = row->login;
	}
	return true;
}

static int
insert_wtmpdb_event(struct sessd_db *db, bool dry_run, const struct wtmpdb_row *row,
                    enum sessd_event_type event_type, bool is_user_process,
                    struct migrate_stats *stats)
{
	char                 event_id[SESSD_UUID_STR_LEN];
	char                 session_id[SESSD_UUID_STR_LEN];
	struct sessd_event_t event = { 0 };
	int                  rc = make_wtmpdb_ids(row->id, event_id, session_id);

	if (rc != 0) {
		return rc;
	}
	event.event_id = event_id;
	event.session_id = session_id;
	event.timestamp_us = row->login;
	event.type = event_type;
	event.status = SESSD_EVENT_CONFIRMED;
	event.user = row->user;
	event.tty = row->tty;
	event.host = row->host;
	event.service = row->service;
	if (!dry_run && db != NULL) {
		rc = ensure_event(db, &event, session_id);
		if (rc != 0) {
			return rc;
		}
		if (row->has_logout) {
			rc = sessd_db_event_close(db, session_id, row->logout);
			if (rc != 0 && rc != -ENOENT) {
				return rc;
			}
		}
	}
	if (is_user_process) {
		stats->wtmpdb_sessions += 1;
	} else {
		stats->wtmpdb_reboots += 1;
	}
	return 0;
}

static int
import_wtmpdb_row(struct sessd_db *db, bool dry_run, sqlite3_stmt *statement,
                  struct migrate_stats *stats)
{
	struct wtmpdb_row     row;
	enum sessd_event_type event_type;
	const char           *kind = "";
	bool                  is_user_process = false;
	int                   rc;

	stats->wtmpdb_records += 1;
	read_wtmpdb_row(statement, &row);
	if (row.id <= 0) {
		sessd_tool_errf("%s: wtmpdb record with invalid ID skipped\n", program_name);
		stats->wtmpdb_skipped += 1;
		return 0;
	}
	rc = map_wtmpdb_type(row.type, &event_type, &kind, &is_user_process);
	if (rc != 0) {
		if (row.type == WTMPDB_TYPE_RUNLEVEL) {
			sessd_tool_errf(
				"%s: wtmpdb RUNLEVEL record %lld skipped (no session identity)\n",
				program_name, (long long)row.id);
		} else if (row.type == WTMPDB_TYPE_EMPTY) {
			sessd_tool_errf("%s: wtmpdb EMPTY record %lld skipped\n", program_name,
			                (long long)row.id);
		} else {
			sessd_tool_errf("%s: unsupported wtmpdb record type %d skipped (ID %lld)\n",
			                program_name, row.type, (long long)row.id);
		}
		stats->wtmpdb_skipped += 1;
		return 0;
	}
	if (!validate_wtmpdb_identity(&row, is_user_process, kind, stats) ||
	    !validate_wtmpdb_times(&row, kind, stats)) {
		return 0;
	}
	return insert_wtmpdb_event(db, dry_run, &row, event_type, is_user_process, stats);
}

static int
migrate_wtmpdb(const struct migrate_options *options, struct sessd_db *db,
               struct migrate_stats *stats)
{
	sqlite3      *source = NULL;
	sqlite3_stmt *statement = NULL;
	int           result = open_sqlite_readonly(options->from_wtmpdb, &source);

	if (result != 0) {
		return result;
	}
	result = wtmpdb_check_schema(source);
	if (result == 0) {
		int rc = sqlite3_prepare_v2(
			source,
			"SELECT ID,Type,User,Login,Logout,TTY,RemoteHost,Service FROM wtmp ORDER "
			"BY ID",
			-1, &statement, NULL);

		if (rc != SQLITE_OK) {
			sessd_tool_errf("%s: wtmpdb read failed: %s\n", program_name,
			                sqlite3_errmsg(source));
			result = -EIO;
		}
	}
	while (result == 0) {
		int rc = sqlite3_step(statement);

		if (rc == SQLITE_DONE) {
			break;
		}
		if (rc != SQLITE_ROW) {
			sessd_tool_errf("%s: wtmpdb read failed: %s\n", program_name,
			                sqlite3_errmsg(source));
			result = -EIO;
			break;
		}
		result = import_wtmpdb_row(db, options->dry_run, statement, stats);
	}
	sqlite3_finalize(statement);
	sqlite3_close(source);
	return result;
}

static int
lastlog2_check_schema(sqlite3 *source)
{
	sqlite3_stmt *statement = NULL;
	bool          has_name = false;
	bool          has_time = false;
	bool          has_tty = false;
	bool          has_host = false;
	bool          has_service = false;
	int           rows = 0;
	int rc = sqlite3_prepare_v2(source, "PRAGMA table_info(Lastlog2)", -1, &statement, NULL);

	if (rc != SQLITE_OK) {
		sessd_tool_errf("%s: lastlog2 read failed: %s\n", program_name,
		                sqlite3_errmsg(source));
		return -EIO;
	}
	while ((rc = sqlite3_step(statement)) == SQLITE_ROW) {
		const char *name = sqlite_text_or_empty(statement, 1);

		rows += 1;
		if (strcasecmp(name, "Name") == 0) {
			has_name = true;
		} else if (strcasecmp(name, "Time") == 0) {
			has_time = true;
		} else if (strcasecmp(name, "TTY") == 0) {
			has_tty = true;
		} else if (strcasecmp(name, "RemoteHost") == 0) {
			has_host = true;
		} else if (strcasecmp(name, "Service") == 0) {
			has_service = true;
		}
	}
	sqlite3_finalize(statement);
	if (rc != SQLITE_DONE) {
		sessd_tool_errf("%s: lastlog2 read failed: %s\n", program_name,
		                sqlite3_errmsg(source));
		return -EIO;
	}
	if (rows == 0) {
		sessd_tool_errf("%s: lastlog2 schema mismatch: no Lastlog2 table\n", program_name);
		return -ENOENT;
	}
	if (!has_name || !has_time || !has_tty || !has_host || !has_service) {
		const char *missing = !has_name   ? "Name"
		                      : !has_time ? "Time"
		                      : !has_tty  ? "TTY"
		                      : !has_host ? "RemoteHost"
		                                  : "Service";

		sessd_tool_errf("%s: lastlog2 schema mismatch: missing column %s\n", program_name,
		                missing);
		return -ENOENT;
	}
	return 0;
}

static int
import_lastlog2_row(struct sessd_db *db, bool dry_run, sqlite3_stmt *statement,
                    struct migrate_stats *stats)
{
	const char                 *name = sqlite_text_or_empty(statement, 0);
	bool                        has_time = sqlite3_column_type(statement, 1) != SQLITE_NULL;
	int64_t                     seconds = has_time ? sqlite3_column_int64(statement, 1) : 0;
	const char                 *tty = sqlite_text_or_empty(statement, 2);
	const char                 *host = sqlite_text_or_empty(statement, 3);
	const char                 *service = sqlite_text_or_empty(statement, 4);
	struct sessd_lastlog_info_t entry = { 0 };
	int                         rc;

	if (name[0] == '\0') {
		sessd_tool_errf("%s: lastlog2 entry without a user; skipped\n", program_name);
		stats->lastlog2_skipped += 1;
		return 0;
	}
	if (!has_time || seconds <= 0) {
		sessd_tool_errf("%s: lastlog2 entry for %s has no login time; skipped\n",
		                program_name, name);
		stats->lastlog2_skipped += 1;
		return 0;
	}
	if (seconds > INT64_MAX / INT64_C(1000000)) {
		sessd_tool_errf("%s: lastlog2 entry for %s has an out-of-range time; skipped\n",
		                program_name, name);
		stats->lastlog2_skipped += 1;
		return 0;
	}
	if (!field_fits(name, SESSD_MAX_USER_LEN) || !field_fits(tty, SESSD_MAX_TTY_LEN) ||
	    !field_fits(host, SESSD_MAX_HOST_LEN) || !field_fits(service, SESSD_MAX_SERVICE_LEN)) {
		sessd_tool_errf("%s: lastlog2 entry for %s has an oversized field; skipped\n",
		                program_name, name);
		stats->lastlog2_skipped += 1;
		return 0;
	}
	if (service[0] == '\0') {
		service = "lastlog2";
	}
	if (sessd_strlcpy(entry.user, sizeof(entry.user), name) != 0 ||
	    sessd_strlcpy(entry.tty, sizeof(entry.tty), tty) != 0 ||
	    sessd_strlcpy(entry.host, sizeof(entry.host), host) != 0 ||
	    sessd_strlcpy(entry.service, sizeof(entry.service), service) != 0) {
		stats->lastlog2_skipped += 1;
		return 0;
	}
	entry.last_login_us = seconds * INT64_C(1000000);
	if (!dry_run && db != NULL) {
		struct sessd_lastlog_t existing;

		rc = sessd_db_lastlog_get(db, entry.user, &existing);
		if (rc == 0 && existing.last_timestamp_us >= entry.last_login_us) {
			stats->lastlog2_skipped += 1;
			return 0;
		}
		if (rc != 0 && rc != -ENOENT) {
			return rc;
		}
		rc = sessd_db_lastlog_upsert(db, &entry);
		if (rc != 0) {
			return rc;
		}
	}
	stats->lastlog2_entries += 1;
	return 0;
}

static int
migrate_lastlog2(const struct migrate_options *options, struct sessd_db *db,
                 struct migrate_stats *stats)
{
	sqlite3      *source = NULL;
	sqlite3_stmt *statement = NULL;
	int           result = open_sqlite_readonly(options->from_lastlog2, &source);

	if (result != 0) {
		return result;
	}
	result = lastlog2_check_schema(source);
	if (result == 0) {
		int rc = sqlite3_prepare_v2(source,
		                            "SELECT Name,Time,TTY,RemoteHost,Service FROM Lastlog2 "
		                            "ORDER BY Name",
		                            -1, &statement, NULL);

		if (rc != SQLITE_OK) {
			sessd_tool_errf("%s: lastlog2 read failed: %s\n", program_name,
			                sqlite3_errmsg(source));
			result = -EIO;
		}
	}
	while (result == 0) {
		int rc = sqlite3_step(statement);

		if (rc == SQLITE_DONE) {
			break;
		}
		if (rc != SQLITE_ROW) {
			sessd_tool_errf("%s: lastlog2 read failed: %s\n", program_name,
			                sqlite3_errmsg(source));
			result = -EIO;
			break;
		}
		result = import_lastlog2_row(db, options->dry_run, statement, stats);
	}
	sqlite3_finalize(statement);
	sqlite3_close(source);
	return result;
}

enum path_field {
	PATH_DB,
	PATH_WTMP,
	PATH_BTMP,
	PATH_LASTLOG,
	PATH_FROM_WTMPDB,
	PATH_FROM_LASTLOG2,
};

struct path_rule {
	const char     *name;
	enum path_field field;
};

static const struct path_rule path_rules[] = {
	{ "--db", PATH_DB },
	{ "--wtmp", PATH_WTMP },
	{ "--btmp", PATH_BTMP },
	{ "--lastlog", PATH_LASTLOG },
	{ "--from-wtmpdb", PATH_FROM_WTMPDB },
	{ "--from-lastlog2", PATH_FROM_LASTLOG2 },
};

static void
set_path_option(struct migrate_options *options, enum path_field field, const char *value)
{
	switch (field) {
	case PATH_DB:
		options->db_path = value;
		break;
	case PATH_WTMP:
		options->wtmp_path = value;
		options->wtmp_explicit = true;
		break;
	case PATH_BTMP:
		options->btmp_path = value;
		options->btmp_explicit = true;
		break;
	case PATH_LASTLOG:
		options->lastlog_path = value;
		options->lastlog_explicit = true;
		break;
	case PATH_FROM_WTMPDB:
		options->from_wtmpdb = value;
		break;
	case PATH_FROM_LASTLOG2:
		options->from_lastlog2 = value;
		break;
	}
}

static bool
handle_flag_option(const char *argument, struct migrate_options *options)
{
	if (strcmp(argument, "--dry-run") == 0) {
		options->dry_run = true;
		return true;
	}
	if (strcmp(argument, "--resolve-uid") == 0) {
		options->resolve_uid = true;
		return true;
	}
	if (strcmp(argument, "--no-resolve") == 0) {
		options->resolve_uid = false;
		return true;
	}
	return false;
}

static bool
is_known_flag(const char *argument)
{
	for (size_t rule_index = 0; rule_index < sizeof(path_rules) / sizeof(path_rules[0]);
	     ++rule_index) {
		if (strcmp(argument, path_rules[rule_index].name) == 0) {
			return true;
		}
	}
	return strcmp(argument, "--dry-run") == 0 || strcmp(argument, "--resolve-uid") == 0 ||
	       strcmp(argument, "--no-resolve") == 0 || strcmp(argument, "--help") == 0 ||
	       strcmp(argument, "--version") == 0;
}

static bool
handle_path_option(int argc, char **argv, int *index, struct migrate_options *options,
                   int *exit_code)
{
	const char *argument = argv[*index];
	size_t      rule_index;
	bool        matched = false;

	for (rule_index = 0; rule_index < sizeof(path_rules) / sizeof(path_rules[0]);
	     ++rule_index) {
		if (strcmp(argument, path_rules[rule_index].name) == 0) {
			matched = true;
			break;
		}
	}
	if (!matched) {
		return false;
	}
	if (*index + 1 >= argc) {
		char message[512];

		(void)snprintf(message, sizeof(message),
		               "%s requires a PATH (use %s PATH; try --help)", argument, argument);
		*exit_code = usage_error(message);
		return false;
	}
	*index += 1;
	set_path_option(options, path_rules[rule_index].field, argv[*index]);
	return true;
}

static bool
parse_args(int argc, char **argv, struct migrate_options *options, int *exit_code)
{
	for (int index = 1; index < argc; ++index) {
		const char *argument = argv[index];
		char        message[512];

		if (strcmp(argument, "--help") == 0) {
			usage(stdout);
			*exit_code = 0;
			return false;
		}
		if (strcmp(argument, "--version") == 0) {
			sessd_tool_outf("%s (sessd) %s\n", program_name, SESSD_VERSION_STRING);
			*exit_code = 0;
			return false;
		}
		if (handle_flag_option(argument, options)) {
			continue;
		}
		if (handle_path_option(argc, argv, &index, options, exit_code)) {
			continue;
		}
		/* handle_path_option() reports and returns false when a known path
		 * option has no following value; any other false means "not a path
		 * option", so fall through to the actionable unknown-token error. */
		if (is_known_flag(argument)) {
			return false;
		}
		if (strcmp(argument, "--") == 0) {
			*exit_code = usage_error(
				"positional arguments are not accepted: '--' (use --help)");
		} else if (argument[0] == '\0') {
			*exit_code = usage_error("positional arguments are not accepted: empty "
			                         "argument (use --help)");
		} else if (strchr(argument, '=') != NULL) {
			(void)snprintf(message, sizeof(message),
			               "unknown option '%s': --option=VALUE is not supported; "
			               "use --db PATH (try --help)",
			               argument);
			*exit_code = usage_error(message);
		} else if (argument[0] == '-' && argument[1] == '-' && is_known_flag(argument)) {
			(void)snprintf(message, sizeof(message),
			               "unknown option '%s': not supported by this command "
			               "(try --help; --db PATH is required for a value)",
			               argument);
			*exit_code = usage_error(message);
		} else if (argument[0] == '-') {
			(void)snprintf(message, sizeof(message),
			               "unknown option '%s': short options are not supported; "
			               "use --help",
			               argument);
			*exit_code = usage_error(message);
		} else {
			(void)snprintf(message, sizeof(message),
			               "positional arguments are not accepted: '%s' (use --help)",
			               argument);
			*exit_code = usage_error(message);
		}
		return false;
	}
	return true;
}

static int
open_database(const struct migrate_options *options, struct sessd_db **out)
{
	int rc;

	*out = NULL;
	if (options->dry_run) {
		if (access(options->db_path, F_OK) != 0) {
			sessd_tool_errf(
				"%s: database does not exist; dry-run assumes an empty history\n",
				program_name);
			return 0;
		}
		rc = sessd_db_open_readonly(options->db_path, out);
		if (rc != 0) {
			sessd_tool_errf("%s: cannot open %s read-only: %s\n", program_name,
			                options->db_path, strerror(-rc));
			return 1;
		}
		return 0;
	}
	rc = sessd_db_open(options->db_path, out);
	if (rc != 0) {
		sessd_tool_errf("%s: cannot open %s: %s\n", program_name, options->db_path,
		                strerror(-rc));
		return 1;
	}
	return 0;
}

static int
migrate_wtmp(const struct migrate_options *options, struct sessd_db *db,
             struct migrate_stats *stats)
{
	return process_wtmp_file(options->wtmp_path, db, options->dry_run, stats,
	                         options->wtmp_explicit);
}

static int
migrate_btmp(const struct migrate_options *options, struct sessd_db *db,
             struct migrate_stats *stats)
{
	return process_btmp_file(options->btmp_path, db, options->dry_run, stats,
	                         options->btmp_explicit);
}

static int
migrate_lastlog(const struct migrate_options *options, struct sessd_db *db,
                struct migrate_stats *stats)
{
	return process_lastlog(options, db, stats);
}

static int
run_migration(const struct migrate_options *options, struct sessd_db *db,
              struct migrate_stats *stats)
{
	int rc = migrate_wtmp(options, db, stats);

	if (rc == 0) {
		rc = migrate_btmp(options, db, stats);
	}
	if (rc == 0) {
		rc = migrate_lastlog(options, db, stats);
	}
	if (rc == 0 && options->from_wtmpdb != NULL) {
		rc = migrate_wtmpdb(options, db, stats);
	}
	if (rc == 0 && options->from_lastlog2 != NULL) {
		rc = migrate_lastlog2(options, db, stats);
	}
	return rc;
}

static void
print_stats(const struct migrate_options *options, struct migrate_stats *stats)
{
	stats->estimated_db_growth =
		(stats->sessions_paired + stats->failed_records + stats->wtmpdb_sessions +
		 stats->wtmpdb_reboots) *
			ESTIMATED_EVENT_BYTES +
		(stats->lastlog_entries + stats->lastlog2_entries) * ESTIMATED_LASTLOG_BYTES;
	sessd_tool_outf("%s: %s\n", program_name, options->dry_run ? "dry-run" : "imported");
	sessd_tool_outf("records_read = %lld\n", (long long)stats->records_read);
	sessd_tool_outf("sessions_paired = %lld\n", (long long)stats->sessions_paired);
	sessd_tool_outf("orphan_logins = %lld\n", (long long)stats->orphan_logins);
	sessd_tool_outf("orphan_logouts = %lld\n", (long long)stats->orphan_logouts);
	sessd_tool_outf("unknown_uids = %lld\n", (long long)stats->unknown_uids);
	sessd_tool_outf("corrupted_records = %lld\n", (long long)stats->corrupted_records);
	sessd_tool_outf("lastlog_entries = %lld\n", (long long)stats->lastlog_entries);
	sessd_tool_outf("failed_records = %lld\n", (long long)stats->failed_records);
	sessd_tool_outf("clock_regressions = %lld\n", (long long)stats->clock_regressions);
	sessd_tool_outf("wtmpdb_records = %lld\n", (long long)stats->wtmpdb_records);
	sessd_tool_outf("wtmpdb_sessions = %lld\n", (long long)stats->wtmpdb_sessions);
	sessd_tool_outf("wtmpdb_reboots = %lld\n", (long long)stats->wtmpdb_reboots);
	sessd_tool_outf("wtmpdb_skipped = %lld\n", (long long)stats->wtmpdb_skipped);
	sessd_tool_outf("lastlog2_entries = %lld\n", (long long)stats->lastlog2_entries);
	sessd_tool_outf("lastlog2_skipped = %lld\n", (long long)stats->lastlog2_skipped);
	sessd_tool_outf("estimated_db_growth = %lld\n", (long long)stats->estimated_db_growth);
}

int
main(int argc, char **argv)
{
	struct migrate_options options = {
		.db_path = "/var/lib/sessd/history.db",
		.wtmp_path = "/var/log/wtmp",
		.btmp_path = "/var/log/btmp",
		.lastlog_path = "/var/log/lastlog",
		.dry_run = false,
		.resolve_uid = true,
	};
	struct migrate_stats stats = { 0 };
	struct sessd_db     *db = NULL;
	int                  exit_code = 0;
	int                  rc;

	if (!parse_args(argc, argv, &options, &exit_code)) {
		return exit_code;
	}
	if (open_database(&options, &db) != 0) {
		return 1;
	}
	if (!options.dry_run) {
		rc = sessd_db_begin(db);
		if (rc == 0) {
			rc = sessd_db_begin_bulk_import(db);
		}
		if (rc != 0) {
			sessd_tool_errf("%s: cannot prepare migration transaction: %s\n",
			                program_name, strerror(-rc));
			(void)sessd_db_close(db);
			return 1;
		}
	}

	rc = run_migration(&options, db, &stats);
	if (!options.dry_run) {
		if (rc == 0) {
			rc = sessd_db_end_bulk_import(db);
		}
		if (rc == 0) {
			rc = sessd_db_commit(db);
		} else {
			(void)sessd_db_rollback(db);
		}
	}
	if (db != NULL) {
		(void)sessd_db_close(db);
	}
	if (rc != 0) {
		if (rc != -ENOENT) {
			sessd_tool_errf("%s: migration failed: %s\n", program_name, strerror(-rc));
		}
		return 1;
	}

	print_stats(&options, &stats);
	return 0;
}
