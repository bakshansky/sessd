/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_DB_H
#define SESSD_DB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "sessd/common.h"

/* Known limits and residual risks:
 * - SQLite allocation failures inside prepare/bind/step/sqlite3_str are
 *   reported as -EIO/-ENOMEM; recovery follows SQLite's documented OOM
 *   behavior and is not fault-injected by our tests.
 * - PID reuse: close_by_pid with match_start_ticks=false may close a stale
 *   row whose process ID was reused. Callers should pass a start time when
 *   the kernel provides one; see ADR-0009.
 * - SQLite file-corruption fuzzing is out of scope for the DB layer.
 *   quick_check() detects damage, but no fuzz harness drives the parser.
 */

/* Schema version is monotonic and checked at open; 0.1.0 has one version.
 * Default/max limits bound every read-model query; the prune batch bounds one
 * maintenance transaction so a large history cannot stall startup. */
#define SESSD_DB_SCHEMA_VERSION 1

/**
 * enum sessd_event_type - kind of row in the events journal.
 *
 * SESSD_EVENT_NONE is the zero value and is never stored. LOGIN and LOGOUT
 * describe a session. REBOOT is produced by the wtmpdb migration when a boot
 * record is imported. FAILED is produced by the PAM authfail hook and by btmp
 * migration. The schema accepts all four so producers do not require a
 * migration.
 */
enum sessd_event_type {
	SESSD_EVENT_NONE = 0,
	SESSD_EVENT_LOGIN = 1,
	SESSD_EVENT_LOGOUT = 2,
	SESSD_EVENT_REBOOT = 3,
	SESSD_EVENT_FAILED = 4,
};

/**
 * enum sessd_event_status - position in the session state machine.
 *
 * PENDING: a direct-client Login was recorded but not confirmed; it expires
 * after the manager's pending timeout. CONFIRMED: the login is active; PAM
 * writes this state directly through LoginConfirmed. CLOSED: logout was
 * recorded, or boot/PID recovery closed the session. ABORTED: a PENDING login
 * expired without confirmation.
 */
enum sessd_event_status {
	SESSD_EVENT_PENDING = 0,
	SESSD_EVENT_CONFIRMED = 1,
	SESSD_EVENT_CLOSED = 2,
	SESSD_EVENT_ABORTED = 3,
};

/**
 * struct sessd_event_t - one event to insert with sessd_db_event_insert().
 *
 * The caller owns the struct; every pointer is borrowed for the duration of
 * the insert call and copied into SQLite. Non-NULL strings must be
 * NUL-terminated. event_id and session_id are required UUIDv7 strings. user is
 * required; tty, host, service, source_ip, container, and boot_id may be NULL
 * or empty and are stored as NULL.
 *
 * timestamp_us is microseconds since the Unix epoch; 0 (1970) is valid.
 * pid_start_ticks is field 22 of /proc/\<pid\>/stat at login time, 0 when
 * unknown. host is the remote hostname; source_ip is the normalized IP literal
 * parsed from host, empty when host is not an IP. boot_id comes from
 * /proc/sys/kernel/random/boot_id, empty when unavailable. logout_us is the
 * terminal timestamp for a closed LOGOUT or FAILED row; it is 0 for an open
 * session and for events that do not carry a terminal time. 0 is stored as
 * SQL NULL, never as a literal 0 timestamp; a CLOSED row must supply a
 * strictly positive logout_us.
 *
 * Inserted rows are read back as struct sessd_session_t.
 */
struct sessd_event_t {
	const char             *event_id;
	const char             *session_id;
	int64_t                 timestamp_us;
	enum sessd_event_type   type;
	enum sessd_event_status status;
	const char             *user;
	const char             *tty;
	const char             *host;
	const char             *service;
	const char             *source_ip;
	const char             *container;
	pid_t                   pid;
	int64_t                 pid_start_ticks;
	const char             *boot_id;
	int64_t                 logout_us;
};

/**
 * struct sessd_event_lookup_t - idempotency lookup result.
 *
 * Filled by sessd_db_event_find_by_event_id() and
 * sessd_db_event_find_by_session_id(). session_id is a NUL-terminated UUID and
 * status is the current state of that row. The struct owns its buffer.
 */
struct sessd_event_lookup_t {
	char                    session_id[SESSD_UUID_STR_LEN];
	enum sessd_event_status status;
};

/* Default/max limits bound the paginated history queries; active/open/lastlog
 * read models return every matching row up to SESSD_DB_MAX_UNBOUNDED_ROWS and
 * fail with -ENOMEM beyond that. The prune batch bounds one maintenance
 * transaction so a large history cannot stall startup. "pam" is the persisted
 * source tag; logind-only rows are never stored. */
#define SESSD_DB_DEFAULT_LIMIT 10U
#define SESSD_DB_MAX_LIMIT 1000U
#define SESSD_DB_MAX_UNBOUNDED_ROWS 100000U
#define SESSD_DB_PRUNE_BATCH 10000U
#define SESSD_DB_SOURCE_RECORDED "pam"

/**
 * struct sessd_session_t - one session row in the public read model.
 *
 * Allocated by sessd_db_session_list*() and freed with
 * sessd_db_sessions_free() (or the matching list-specific free function).
 * Every string is NUL-terminated and owned by the array element; an absent
 * value is "".
 *
 * login_us is the original login time. logout_us is valid only when
 * still_logged_in is false; it is 0 for an open session. still_logged_in is
 * true only for a CONFIRMED LOGIN row with no logout; REBOOT rows and
 * externally malformed CLOSED/ABORTED rows with a NULL logout are reported as
 * not logged in. source is "pam" for rows recorded by the daemon;
 * logind-only sessions are merged by live_state and never stored here.
 * status/type mirror the event row and pid / pid_start_ticks identify the
 * process for PID-monitor recovery (0 when unknown).
 */
struct sessd_session_t {
	char                    session_id[SESSD_UUID_STR_LEN];
	char                    event_id[SESSD_UUID_STR_LEN];
	char                    user[SESSD_MAX_USER_LEN];
	char                    tty[SESSD_MAX_TTY_LEN];
	char                    host[SESSD_MAX_HOST_LEN];
	char                    service[SESSD_MAX_SERVICE_LEN];
	char                    container[SESSD_MAX_CONTAINER_LEN];
	char                    source[SESSD_MAX_SOURCE_LEN];
	int64_t                 login_us;
	int64_t                 logout_us;
	bool                    still_logged_in;
	enum sessd_event_status status;
	enum sessd_event_type   type;
	pid_t                   pid;
	int64_t                 pid_start_ticks;
};

/**
 * struct sessd_failed_t - one failed-login row for Lastb.
 *
 * All strings are NUL-terminated and owned by the struct. timestamp_us is the
 * failed attempt time in microseconds.
 */
struct sessd_failed_t {
	char    event_id[SESSD_UUID_STR_LEN];
	char    user[SESSD_MAX_USER_LEN];
	char    tty[SESSD_MAX_TTY_LEN];
	char    host[SESSD_MAX_HOST_LEN];
	char    service[SESSD_MAX_SERVICE_LEN];
	int64_t timestamp_us;
};

/**
 * struct sessd_open_session_t - minimal open-session row for recovery.
 *
 * Produced by sessd_db_session_list_open() and freed with
 * sessd_db_open_sessions_free(). boot_id and session_id are NUL-terminated.
 * A row whose boot_id differs from the current boot is closed by
 * sessd_db_session_close_boot_mismatch(); pid and pid_start_ticks are used by
 * the PID monitor (0 when unknown).
 */
struct sessd_open_session_t {
	char    session_id[SESSD_UUID_STR_LEN];
	char    boot_id[SESSD_MAX_BOOT_ID_LEN];
	pid_t   pid;
	int64_t pid_start_ticks;
	int64_t login_us;
};

/**
 * struct sessd_lastlog_info_t - one lastlog row to import.
 *
 * Input to sessd_db_lastlog_upsert(). Strings are NUL-terminated and owned by
 * the caller; last_login_us is microseconds since the epoch. source_ip is the
 * normalized IP literal, empty when unknown (stored as SQL NULL). The row is
 * only written when it is newer than the stored one.
 */
struct sessd_lastlog_info_t {
	char    user[SESSD_MAX_USER_LEN];
	int64_t last_login_us;
	char    tty[SESSD_MAX_TTY_LEN];
	char    host[SESSD_MAX_HOST_LEN];
	char    service[SESSD_MAX_SERVICE_LEN];
	char    source_ip[SESSD_MAX_SOURCE_IP_LEN];
};

/**
 * struct sessd_lastlog_t - one lastlog row read from the database.
 *
 * Filled by sessd_db_lastlog_get(). Strings are NUL-terminated and owned by
 * the struct. last_timestamp_us is microseconds since the epoch; the "last_"
 * prefix matches the legacy lastlog field names.
 */
struct sessd_lastlog_t {
	char    user[SESSD_MAX_USER_LEN];
	int64_t last_timestamp_us;
	char    last_tty[SESSD_MAX_TTY_LEN];
	char    last_host[SESSD_MAX_HOST_LEN];
	char    last_service[SESSD_MAX_SERVICE_LEN];
	char    last_source_ip[SESSD_MAX_SOURCE_IP_LEN];
};

/**
 * struct sessd_db - opaque open database handle.
 *
 * Created by sessd_db_open() or sessd_db_open_readonly() and released with
 * sessd_db_close(). Callers must use the functions in this header; the
 * internal sqlite3 handle is deliberately hidden.
 */
struct sessd_db;

/**
 * enum sessd_db_degraded_reason - why the database entered degraded mode.
 *
 * NONE means healthy. Any failed data write (event insert/update, lastlog
 * upsert, recovery close, prune) sets a sticky reason until a manual
 * restart:
 * - CORRUPTION: PRAGMA quick_check reported damage.
 * - DISK_FULL: SQLITE_FULL (ENOSPC).
 * - IO_ERROR: any other SQLite I/O failure, or a write error with no more
 *   specific mapping.
 * - READONLY: SQLITE_READONLY (file or filesystem became read-only).
 * - BUSY: SQLITE_BUSY/SQLITE_LOCKED after the busy timeout.
 *
 * While degraded, write methods return DatabaseUnavailable and PAM spools.
 */
enum sessd_db_degraded_reason {
	SESSD_DB_DEGRADED_NONE = 0,
	SESSD_DB_DEGRADED_CORRUPTION,
	SESSD_DB_DEGRADED_DISK_FULL,
	SESSD_DB_DEGRADED_IO_ERROR,
	SESSD_DB_DEGRADED_READONLY,
	SESSD_DB_DEGRADED_BUSY,
};

/**
 * sessd_db_degraded_reason_name() - stable lowercase name for a reason.
 *
 * @param reason degraded reason, including SESSD_DB_DEGRADED_NONE.
 *
 * Used by Status and logs; never returns NULL. Unknown values map to "none".
 *
 * @return a static string; never NULL.
 */
const char *sessd_db_degraded_reason_name(enum sessd_db_degraded_reason reason);

/**
 * sessd_db_take_last_error() - consume the last write-error reason.
 *
 * @param db open database handle; NULL returns NONE.
 *
 * Returns NONE when the last operation did not set a reason, otherwise the
 * reason and resets the stored state.
 *
 * @return the consumed reason, or SESSD_DB_DEGRADED_NONE.
 */
enum sessd_db_degraded_reason sessd_db_take_last_error(struct sessd_db *db);

/**
 * struct sessd_db_event_counts - row counts by event status.
 *
 * Filled by sessd_db_event_counts(). total is the sum of the other fields.
 */
struct sessd_db_event_counts {
	int64_t total;
	int64_t confirmed;
	int64_t pending;
	int64_t closed;
	int64_t aborted;
};

/**
 * sessd_db_open() - open and migrate a session history database.
 * @param path non-empty filesystem path or the special value ":memory:".
 * @param out  receives an opaque database handle; caller closes it with
 *        sessd_db_close().
 *
 * A file-backed open takes an exclusive, non-blocking flock on
 * `<path>.lock` so only one daemon can own the history at a time. A second
 * concurrent open fails with -EBUSY; the lock is released by sessd_db_close().
 * In-memory databases are not locked.
 *
 * @return 0 on success, -EBUSY when another process holds the singleton lock,
 *         -EINVAL for invalid arguments, -ENAMETOOLONG for an overlong path,
 *         another negative errno on failure.
 */
int sessd_db_open(const char *path, struct sessd_db **out);

/**
 * sessd_db_close() - close a database handle.
 *
 * @param db handle from sessd_db_open(); NULL is invalid.
 *
 * @return 0 on success, -EINVAL for NULL, -EIO when SQLite reports a close
 *         failure.
 */
int sessd_db_close(struct sessd_db *db);

/**
 * sessd_db_open_readonly() - open an existing database without writing.
 *
 * The schema is not migrated. Used by offline diagnostics and dry-run import.
 *
 * @param path non-empty existing database path.
 * @param out receives the handle; set to NULL on failure. The caller releases
 *        it with sessd_db_close().
 *
 * @return 0 on success, -EINVAL for NULL arguments, -ENOENT when the path is
 *         not readable, another negative errno on a database failure.
 */
int sessd_db_open_readonly(const char *path, struct sessd_db **out);

/**
 * sessd_db_event_counts() - count events by status for Status reporting.
 *
 * total is the sum of the other fields, so callers can trust it as the row
 * total without adding the buckets again.
 *
 * @param db open database handle.
 * @param out receives the counts; total is the sum of the other fields.
 *
 * @return 0 on success, -EINVAL for invalid arguments, another negative errno
 *         on a database failure.
 */
int sessd_db_event_counts(struct sessd_db *db, struct sessd_db_event_counts *out);

/**
 * sessd_db_event_time_bounds() - oldest and newest event timestamps.
 * @param db open database handle.
 * @param out_oldest receives the minimum timestamp, or 0 when empty.
 * @param out_newest receives the maximum timestamp, or 0 when empty.
 *
 * @return 0 on success, -EINVAL for invalid arguments, another negative errno
 *         on a database failure.
 */
int sessd_db_event_time_bounds(struct sessd_db *db, int64_t *out_oldest, int64_t *out_newest);

/**
 * sessd_db_lastlog_count() - number of lastlog rows.
 *
 * @param db open database handle.
 * @param out_count receives the row count.
 *
 * @return 0 on success, -EINVAL for invalid arguments, another negative errno
 *         on a database failure.
 */
int sessd_db_lastlog_count(struct sessd_db *db, int64_t *out_count);

/**
 * sessd_db_boot_ids() - oldest and newest boot ids seen in events.
 *
 * @param db open database handle.
 * @param oldest receives the oldest boot id; empty when no row has one.
 * @param oldest_size capacity of @p oldest; must be greater than zero.
 * @param current receives the newest boot id; empty when no row has one.
 * @param current_size capacity of @p current; must be greater than zero.
 *
 * @return 0 on success, -EINVAL for invalid arguments, another negative errno
 *         on a database failure.
 */
int sessd_db_boot_ids(struct sessd_db *db, char *oldest, size_t oldest_size, char *current,
                      size_t current_size);

/**
 * sessd_db_quick_check() - run PRAGMA quick_check.
 * @param db open database handle.
 * @param message receives the SQLite result text; "ok" means healthy.
 * @param message_size size of @p message.
 *
 * @return 0 when healthy, 1 when corruption is reported, -EINVAL for invalid
 *         arguments, and another negative errno when the check itself cannot
 *         run (-ETIMEDOUT, -EBUSY, -ENOSPC, -EROFS, -EIO).
 */
int sessd_db_quick_check(struct sessd_db *db, char *message, size_t message_size);

/**
 * sessd_db_quick_check_limited() - bounded quick_check with optional timeout.
 * @param db open database handle.
 * @param max_errors 1 for PRAGMA quick_check(1), 0 for a full quick_check.
 * @param timeout_ms >0 aborts the check after this many milliseconds; 0 disables.
 * @param message receives the SQLite result text.
 * @param message_size size of @p message.
 *
 * @return 0 healthy, 1 corruption, -EINVAL for invalid arguments,
 *         -ETIMEDOUT when the deadline expires, another negative errno when
 *         the check cannot run.
 */
int sessd_db_quick_check_limited(struct sessd_db *db, int max_errors, int timeout_ms, char *message,
                                 size_t message_size);

/**
 * sessd_db_integrity_check() - run full PRAGMA integrity_check.
 *
 * Unlike quick_check, this scans every page and reports all errors. The
 * message buffer receives the concatenated SQLite result rows.
 *
 * @param db open database handle.
 * @param message receives the result text; "ok" means healthy.
 * @param message_size size of @p message.
 *
 * @return 0 healthy, 1 corruption, -EINVAL for invalid arguments, and another
 *         negative errno when the check itself cannot run.
 */
int sessd_db_integrity_check(struct sessd_db *db, char *message, size_t message_size);

/**
 * sessd_db_vacuum() - checkpoint the WAL, truncate it, and VACUUM the database.
 *
 * The handle must be opened read-write. A running daemon can hold the
 * exclusive locks required by VACUUM; SQLite's busy timeout bounds the wait and
 * the function returns -EBUSY with a descriptive message. This is the explicit,
 * offline way to reclaim space: auto_vacuum is intentionally not enabled because
 * it would change the page layout of existing databases.
 *
 * @param db open read-write database handle.
 * @param message receives a diagnostic, including SQLite's error text.
 * @param message_size size of @p message.
 *
 * @return 0 on success, -EINVAL for invalid arguments, -EBUSY when the database
 *         is locked, -ENOSPC when the disk is full, -EROFS when read-only, and
 *         another negative errno on failure.
 */
int sessd_db_vacuum(struct sessd_db *db, char *message, size_t message_size);

/**
 * sessd_db_lastlog_upsert() - import one lastlog row if it is newer.
 *
 * @param db open database handle.
 * @param entry row to import; strings are borrowed for the call.
 *
 * @return 0 on success, -EINVAL for invalid or oversized fields, another
 *         negative errno on a database failure.
 */
int sessd_db_lastlog_upsert(struct sessd_db *db, const struct sessd_lastlog_info_t *entry);

/**
 * sessd_db_schema_version() - read PRAGMA user_version.
 *
 * @param db open database handle.
 *
 * @return schema version on success, -EINVAL for NULL, another negative errno
 *         on a database failure.
 */
int sessd_db_schema_version(const struct sessd_db *db);

/**
 * sessd_db_event_insert() - insert one event row.
 * @param db    open database.
 * @param event event fields; strings are borrowed for the call only.
 *              event_id, session_id, and user must be non-empty. PENDING and
 *              CONFIRMED rows require logout_us == 0; CLOSED rows require a
 *              non-zero terminal logout_us.
 * @param out_id optional row id output.
 *
 * @return 0 on success, -EINVAL for NULL/empty required fields, an unknown
 *         event type/status, inconsistent status/logout_us, or oversized
 *         strings, another negative errno on a database failure.
 */
int sessd_db_event_insert(struct sessd_db *db, const struct sessd_event_t *event, int64_t *out_id);

/**
 * sessd_db_event_confirm() - promote a PENDING event to CONFIRMED.
 *
 * @param db open database handle.
 * @param session_id session to confirm.
 *
 * @return 0 on success, -EINVAL for invalid arguments, -ENOENT when no
 *         PENDING row matches, another negative errno on a database failure.
 */
int sessd_db_event_confirm(struct sessd_db *db, const char *session_id);

/**
 * sessd_db_event_close() - close a CONFIRMED login event.
 * @param db open database handle.
 * @param session_id session to close.
 * @param logout_us logout timestamp in microseconds; must be strictly
 *         positive. Zero is not a valid terminal time (use
 *         sessd_session_logout() with 0 to select the current clock).
 *
 * @return 0 on success, -EINVAL for invalid arguments (including
 *         logout_us <= 0), -ENOENT when no open CONFIRMED row matches,
 *         another negative errno on a database failure.
 */
int sessd_db_event_close(struct sessd_db *db, const char *session_id, int64_t logout_us);

/**
 * sessd_db_lastlog_get() - fetch the last-login row for a user.
 *
 * @param db open database handle.
 * @param user user name to look up.
 * @param out receives the row.
 *
 * @return 0 on success, -EINVAL for invalid arguments, -ENOENT when the user
 *         has no row (not an error in "last" output, just no history yet),
 *         another negative errno on a database failure.
 */
int sessd_db_lastlog_get(const struct sessd_db *db, const char *user, struct sessd_lastlog_t *out);

/**
 * sessd_db_event_find_by_event_id() - look up an event by client event id.
 *
 * @param db open database handle.
 * @param event_id client-generated idempotency key.
 * @param out receives the session id and status.
 *
 * @return 0 on success, -EINVAL for invalid arguments, -ENOENT when not
 *         found, another negative errno on a database failure.
 */
int sessd_db_event_find_by_event_id(const struct sessd_db *db, const char *event_id,
                                    struct sessd_event_lookup_t *out);

/**
 * sessd_db_event_find_by_session_id() - look up an event by session id.
 *
 * @param db open database handle.
 * @param session_id daemon-generated session id.
 * @param out receives the session id and status.
 *
 * @return 0 on success, -EINVAL for invalid arguments, -ENOENT when not
 *         found, another negative errno on a database failure.
 */
int sessd_db_event_find_by_session_id(const struct sessd_db *db, const char *session_id,
                                      struct sessd_event_lookup_t *out);

/**
 * sessd_db_session_login_time() - login timestamp of an open CONFIRMED session.
 *
 * @param db open database handle.
 * @param session_id session to inspect.
 * @param out_us receives the login timestamp in microseconds.
 *
 * @return 0 on success, -EINVAL for invalid arguments, -ENOENT when no open
 *         session matches, another negative errno on a database failure.
 */
int sessd_db_session_login_time(const struct sessd_db *db, const char *session_id, int64_t *out_us);

/**
 * sessd_db_event_abort_expired() - abort PENDING events older than cutoff.
 *
 * @param db open database handle.
 * @param cutoff_us events older than this timestamp are aborted.
 * @param out_count optional; receives the number of aborted rows.
 *
 * @return 0 on success, -EINVAL for invalid arguments, another negative errno
 *         on a database failure.
 */
int sessd_db_event_abort_expired(struct sessd_db *db, int64_t cutoff_us, int64_t *out_count);

/**
 * sessd_db_session_list_active() - CONFIRMED sessions with no logout.
 *
 * Ordered by login time descending. The caller frees the result with
 * sessd_db_sessions_free(). Results above SESSD_DB_MAX_UNBOUNDED_ROWS fail
 * with -ENOMEM rather than exhausting memory.
 *
 * @param db open database handle.
 * @param out receives a newly allocated array.
 * @param out_count receives the element count.
 *
 * @return 0 on success, -EINVAL for invalid arguments, another negative errno
 *         on a database failure.
 */
int sessd_db_session_list_active(const struct sessd_db *db, struct sessd_session_t **out,
                                 size_t *out_count);

/**
 * sessd_db_session_list_sql() - base SQL used by sessd_db_session_list().
 *
 * Optional user/since/until predicates and the ORDER BY/LIMIT tail are
 * appended for the active filter. Exposed for characterization tests; the
 * returned string is static.
 *
 * @return a static NUL-terminated SQL fragment; never NULL.
 */
const char *sessd_db_session_list_sql(void);

/**
 * struct sessd_session_filter - optional filters for a session history query.
 *
 * user is borrowed for the call and may be NULL to return all users. The
 * presence flags distinguish "no bound" from a real timestamp of zero, which
 * is the Unix epoch and therefore a meaningful upper bound.
 */
struct sessd_session_filter {
	const char *user;
	size_t      limit;
	bool        has_since;
	int64_t     since_us;
	bool        has_until;
	int64_t     until_us;
};

/**
 * sessd_db_session_list() - session-oriented history.
 * @param db open database handle.
 * @param filter optional filters; NULL means all users, default limit, no bounds.
 * @param out receives a newly allocated array.
 * @param out_count receives the element count.
 *
 * filter->user NULL returns all users. filter->limit 0 means
 * SESSD_DB_DEFAULT_LIMIT; values above the max are clamped. has_since and
 * has_until make the corresponding bound explicit, so epoch zero can be used
 * as a real bound.
 *
 * Includes LOGIN and REBOOT rows with CONFIRMED or CLOSED status. PENDING and
 * ABORTED are excluded. REBOOT rows are kept so Last can show boot records;
 * they still carry the "reboot" user and a login timestamp.
 *
 * @return 0 on success, negative errno on failure.
 */
int sessd_db_session_list(const struct sessd_db *db, const struct sessd_session_filter *filter,
                          struct sessd_session_t **out, size_t *out_count);

/**
 * sessd_db_failed_list() - failed-login history.
 *
 * Filters type=FAILED rows by the optional user, since, and until bounds and
 * returns at most filter->limit rows (default 10, maximum 1000), ordered by
 * timestamp_us descending. The caller frees the array with
 * sessd_db_faileds_free().
 *
 * @param db open database handle.
 * @param filter optional filters; NULL means all users, default limit, no bounds.
 * @param out receives a newly allocated array.
 * @param out_count receives the element count.
 *
 * @return 0 on success, -EINVAL for invalid arguments, another negative errno
 *         on a database failure.
 */
int sessd_db_failed_list(const struct sessd_db *db, const struct sessd_session_filter *filter,
                         struct sessd_failed_t **out, size_t *out_count);

/**
 * sessd_db_faileds_free() - free an array from sessd_db_failed_list().
 *
 * @param faileds array returned by sessd_db_failed_list(); NULL is a no-op.
 */
void sessd_db_faileds_free(struct sessd_failed_t *faileds);

/**
 * sessd_db_begin_bulk_import() - defer secondary indexes during a large import.
 * @param db open database handle.
 *
 * The unique event/session indexes stay in place for idempotency; the query
 * indexes and lastlog triggers are deferred. Call inside the import
 * transaction so a failed import rolls all schema changes back too.
 *
 * @return 0 on success, -EINVAL for NULL, another negative errno on SQL failure.
 */
int sessd_db_begin_bulk_import(struct sessd_db *db);

/**
 * sessd_db_end_bulk_import() - rebuild lastlog and restore indexes/triggers.
 * @param db open database handle.
 *
 * Rebuilds lastlog from the newest login per user, recreates the query
 * indexes, then recreates the triggers. Existing lastlog rows stay unless the
 * imported event is newer, so pruning events does not erase last-login data.
 *
 * @return 0 on success, -EINVAL for NULL, another negative errno on SQL failure.
 */
int sessd_db_end_bulk_import(struct sessd_db *db);

/**
 * sessd_db_begin() - begin an explicit import transaction.
 * @param db open database handle.
 *
 * BEGIN IMMEDIATE takes the write lock up front so a long import cannot deadlock
 * behind a reader.
 *
 * @return 0 on success, -EINVAL for NULL, -EIO on an SQLite failure.
 */
int sessd_db_begin(struct sessd_db *db);

/**
 * sessd_db_commit() - commit the current import transaction.
 * @param db open database handle.
 *
 * @return 0 on success, -EINVAL for NULL, -EIO on an SQLite failure.
 */
int sessd_db_commit(struct sessd_db *db);

/**
 * sessd_db_rollback() - roll back the current import transaction.
 * @param db open database handle.
 *
 * @return 0 on success, -EINVAL for NULL, -EIO on an SQLite failure.
 */
int sessd_db_rollback(struct sessd_db *db);

/**
 * sessd_db_lastlog_list() - last-login rows, optionally for one user.
 * @param db open database handle.
 * @param out receives a newly allocated array.
 * @param out_count receives the element count.
 * @param user optional user filter; NULL returns all rows.
 *
 * A specific user with no row produces an empty list, not a synthetic row.
 * Ordered by last_login_us descending. Results above
 * SESSD_DB_MAX_UNBOUNDED_ROWS fail with -ENOMEM. The caller frees the array
 * with sessd_db_lastlogs_free().
 *
 * @return 0 on success, -EINVAL for invalid arguments, another negative errno
 *         on a database failure.
 */
int sessd_db_lastlog_list(const struct sessd_db *db, const char *user,
                          struct sessd_lastlog_info_t **out, size_t *out_count);

/**
 * sessd_db_session_list_open() - CONFIRMED sessions with no logout, with
 * process identity.
 *
 * Sessions without a pid are included with pid == 0 so that callers can skip
 * them explicitly. Results above SESSD_DB_MAX_UNBOUNDED_ROWS fail with
 * -ENOMEM.
 *
 * @param db open database handle.
 * @param out receives a newly allocated array.
 * @param out_count receives the element count.
 *
 * @return 0 on success, -EINVAL for invalid arguments, another negative errno
 *         on a database failure.
 */
int sessd_db_session_list_open(const struct sessd_db *db, struct sessd_open_session_t **out,
                               size_t *out_count);

/**
 * sessd_db_session_close_by_pid() - close every open session for a process.
 * @param db open database handle.
 * @param pid process id to match; values <= 0 match nothing.
 * @param pid_start_ticks process start time from /proc/\<pid\>/stat; only
 *                     consulted when @p match_start_ticks is true.
 * @param match_start_ticks when true, only rows whose stored pid_start_ticks
 *                     equals @p pid_start_ticks are closed. A zero
 *                     @p pid_start_ticks means the start time is unknown and is
 *                     never treated as a match: no row is closed (fail-closed),
 *                     so an unreadable /proc cannot defeat PID-reuse protection
 *                     and close a different process's session. A negative start
 *                     time with this flag set is invalid (-EINVAL). When false,
 *                     match by pid only (legacy path for netlink exit events
 *                     that do not carry a start time), regardless of the stored
 *                     start time.
 * @param out_closed receives the number of closed rows; set to 0 on entry.
 *
 * logout_us is set to timestamp_us: the login time is the last moment the
 * session is known to exist. See ADR-0009.
 *
 * @return 0 on success, -EINVAL for invalid arguments, another negative errno
 *         on a database failure.
 */
int sessd_db_session_close_by_pid(struct sessd_db *db, pid_t pid, int64_t pid_start_ticks,
                                  bool match_start_ticks, int64_t *out_closed);

/**
 * sessd_db_session_close_boot_mismatch() - close sessions from an old boot.
 * @param db open database handle.
 * @param current_boot_id boot id of the running kernel; empty disables the call.
 * @param out_closed receives the number of closed rows.
 *
 * Only rows with a non-empty boot_id different from current_boot_id are
 * closed. Rows with NULL/empty boot_id are left alone because their boot is
 * unknown. logout_us is set to timestamp_us.
 *
 * @return 0 on success, -EINVAL for invalid arguments, another negative errno
 *         on a database failure.
 */
int sessd_db_session_close_boot_mismatch(struct sessd_db *db, const char *current_boot_id,
                                         int64_t *out_closed);

/**
 * sessd_db_prune_before() - delete at most SESSD_DB_PRUNE_BATCH old events.
 * @param db open database handle.
 * @param before_us delete events with timestamp_us older than this value.
 * @param out_deleted receives the number of deleted rows.
 *
 * lastlog is intentionally untouched: it stores only the latest login, not
 * history. PENDING and CONFIRMED LOGIN rows are never pruned because they are
 * live state, not history; abort or close them first. CLOSED/ABORTED/FAILED
 * history and REBOOT records are eligible. Callers repeat until the returned
 * count is zero.
 *
 * @return 0 on success, -EINVAL for invalid arguments, another negative errno
 *         on a database failure.
 */
int sessd_db_prune_before(struct sessd_db *db, int64_t before_us, int64_t *out_deleted);

/**
 * sessd_db_sessions_free() - free a session array.
 * @param sessions array returned by a session-list function; NULL is a no-op.
 */
void sessd_db_sessions_free(struct sessd_session_t *sessions);

/**
 * sessd_db_open_sessions_free() - free an open-session array.
 * @param sessions array from sessd_db_session_list_open(); NULL is a no-op.
 */
void sessd_db_open_sessions_free(struct sessd_open_session_t *sessions);

/**
 * sessd_db_lastlogs_free() - free a lastlog array.
 * @param lastlogs array from sessd_db_lastlog_list(); NULL is a no-op.
 */
void sessd_db_lastlogs_free(struct sessd_lastlog_info_t *lastlogs);

#endif /* SESSD_DB_H */
