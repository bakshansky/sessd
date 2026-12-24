/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_UTIL_WTMP_H
#define SESSD_UTIL_WTMP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "sessd/common.h"

/* Legacy wtmp/btmp/lastlog records are documented little-endian byte blobs.
 * Reading them through native-endian struct fields would silently corrupt
 * timestamps on a big-endian host; refuse to build there instead. */
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#	error "sessd legacy wtmp/btmp/lastlog readers require a little-endian target"
#endif

#define SESSD_WTMP_RECORD_SIZE 384U

/* Field widths are part of the Linux x86_64 legacy ABI, not of sessd's
 * read-model buffers; do not replace them with SESSD_MAX_* lengths. The
 * static assertions in util_wtmp.c pin every offset. */
#define SESSD_UT_LINE_SIZE 32U
#define SESSD_UT_ID_SIZE 4U
#define SESSD_UT_USER_SIZE 32U
#define SESSD_UT_HOST_SIZE 256U
#define SESSD_UT_ADDR_V6_WORDS 4U
#define SESSD_UT_RESERVED_SIZE 20U

/**
 * struct sessd_legacy_utmp - on-disk 384-byte utmp/wtmp/btmp record.
 *
 * This is the Linux x86_64 legacy ABI. It is deliberately independent of the
 * platform <utmp.h> so a musl build and a glibc build decode the same bytes.
 * The static assertions in util_wtmp.c pin the size and every offset.
 */
struct sessd_legacy_utmp {
	int16_t ut_type;
	int32_t ut_pid;
	char    ut_line[SESSD_UT_LINE_SIZE];
	char    ut_id[SESSD_UT_ID_SIZE];
	char    ut_user[SESSD_UT_USER_SIZE];
	char    ut_host[SESSD_UT_HOST_SIZE];
	struct {
		int16_t e_termination;
		int16_t e_exit;
	} ut_exit;
	int32_t ut_session;
	/* time_t is 64-bit signed on glibc x86_64, but the on-disk legacy field is
	 * an unsigned 32-bit second count. Reading it as int32_t would render a
	 * post-2038 timestamp (e.g. 0x80000000) as 1901. */
	uint32_t tv_sec;
	int32_t  tv_usec;
	int32_t  ut_addr_v6[SESSD_UT_ADDR_V6_WORDS];
	char     reserved[SESSD_UT_RESERVED_SIZE];
};

/**
 * struct sessd_wtmp_session - one login/logout pair recovered from wtmp.
 *
 * user, tty, and host are NUL-terminated copies of the fixed-width login
 * fields. login_us is the login timestamp in microseconds. logout_us is valid
 * only when still_logged_in is false; an unmatched login keeps logout_us at 0
 * and still_logged_in at true. sequence is the login order, used as the
 * deterministic tie-break when two logins share a timestamp.
 */
struct sessd_wtmp_session {
	char     user[SESSD_MAX_USER_LEN];
	char     tty[SESSD_MAX_TTY_LEN];
	char     host[SESSD_MAX_HOST_LEN];
	pid_t    pid;
	int64_t  login_us;
	int64_t  logout_us;
	bool     still_logged_in;
	uint64_t sequence;
};

/**
 * struct sessd_wtmp_failure - one failed-login record from a legacy btmp file.
 *
 * user/tty/host are NUL-terminated copies. timestamp_us is the failed attempt
 * time. sequence is the file order, used as a deterministic tie-break.
 */
struct sessd_wtmp_failure {
	char     user[SESSD_MAX_USER_LEN];
	char     tty[SESSD_MAX_TTY_LEN];
	char     host[SESSD_MAX_HOST_LEN];
	pid_t    pid;
	int64_t  timestamp_us;
	uint64_t sequence;
};

/**
 * struct sessd_wtmp_failure_stats - counters for sessd_wtmp_read_btmp_file().
 *
 * Kept separate from sessd_wtmp_stats because btmp has no pairing step, so the
 * orphan and clock-regression counters would just stay zero there.
 */
struct sessd_wtmp_failure_stats {
	int64_t records_read;
	int64_t failures;
	int64_t corrupted_records;
};

/**
 * struct sessd_wtmp_stats - counters describing one read.
 *
 * records_read counts complete 384-byte records of any type. sessions_paired
 * counts valid USER_PROCESS logins. orphan_logins counts logins with no
 * matching logout; orphan_logouts counts logouts with no matching login.
 * corrupted_records counts a truncated final record and skipped malformed
 * records. clock_regressions counts logouts earlier than their login.
 */
struct sessd_wtmp_stats {
	int64_t records_read;
	int64_t sessions_paired;
	int64_t orphan_logins;
	int64_t orphan_logouts;
	int64_t corrupted_records;
	int64_t clock_regressions;
};

/**
 * enum sessd_wtmp_warning_kind - reason a record was skipped or adjusted.
 *
 * TRUNCATED is a short final record. OVERSIZED_LOGIN/OVERSIZED_LOGOUT are
 * fixed-width fields that do not fit. USERLESS_LOGIN and INVALID_LOGIN_TIME
 * reject malformed login records. ORPHAN_LOGOUT has no matching login and
 * CLOCK_REGRESSION has a logout earlier than its login. INVALID_TIMEVAL means
 * an out-of-range tv_usec, whose raw int32 value would shift the timestamp.
 * The BTMP_* values are the equivalent btmp failures: BTMP_OVERSIZED,
 * BTMP_USERLESS, BTMP_INVALID_TIME, and BTMP_UNSUPPORTED for an unsupported
 * record type.
 */
enum sessd_wtmp_warning_kind {
	SESSD_WTMP_WARN_TRUNCATED,
	SESSD_WTMP_WARN_OVERSIZED_LOGIN,
	SESSD_WTMP_WARN_OVERSIZED_LOGOUT,
	SESSD_WTMP_WARN_USERLESS_LOGIN,
	SESSD_WTMP_WARN_INVALID_LOGIN_TIME,
	SESSD_WTMP_WARN_INVALID_TIMEVAL,
	SESSD_WTMP_WARN_ORPHAN_LOGOUT,
	SESSD_WTMP_WARN_CLOCK_REGRESSION,
	SESSD_WTMP_WARN_BTMP_OVERSIZED,
	SESSD_WTMP_WARN_BTMP_USERLESS,
	SESSD_WTMP_WARN_BTMP_INVALID_TIME,
	SESSD_WTMP_WARN_BTMP_UNSUPPORTED,
};

/**
 * struct sessd_wtmp_warning - structured diagnostic for one skipped record.
 *
 * Strings are borrowed and valid only for the duration of the callback. path
 * is the input path; user/tty/pid identify the record for orphan logouts and
 * clock regressions.
 */
struct sessd_wtmp_warning {
	enum sessd_wtmp_warning_kind kind;
	const char                  *path;
	const char                  *user;
	const char                  *tty;
	pid_t                        pid;
};

/**
 * sessd_wtmp_warn_fn - diagnostic callback used by sessd_wtmp_read_file().
 * @param userdata caller pointer.
 * @param warning borrowed diagnostic.
 */
typedef void (*sessd_wtmp_warn_fn)(void *userdata, const struct sessd_wtmp_warning *warning);

/**
 * sessd_wtmp_read_file() - pair a legacy wtmp file into sessions.
 *
 * Reads complete 384-byte records. USER_PROCESS starts a session and
 * DEAD_PROCESS closes the most recent unmatched session with the same
 * (user, tty, pid) key, exactly like sessd-migrate. BOOT_TIME, RUN_LVL,
 * INIT_PROCESS, LOGIN_PROCESS, and all other record types do not describe a
 * session and are ignored. A truncated final record and malformed fields are
 * reported through @p warn and skipped; complete records are still returned.
 *
 * @param path input file.
 * @param warn optional diagnostic callback.
 * @param userdata passed to @p warn.
 * @param out receives a malloc'ed array, or NULL when no sessions were found.
 *        The caller frees it with sessd_wtmp_sessions_free().
 * @param out_count receives the number of sessions.
 * @param out_stats receives the counters; never NULL. Its contents are
 *        meaningful only when this function returns 0: an I/O or allocation
 *        failure leaves @p *out unchanged (NULL) and partial counters.
 *        Callers must supply @p src_size readable bytes and check @p rc before
 *        using @p *out.
 *
 * @return 0 on success, -EINVAL for a bad argument, or a negative errno when
 *         the file cannot be opened or read.
 */
int sessd_wtmp_read_file(const char *path, sessd_wtmp_warn_fn warn, void *userdata,
                         struct sessd_wtmp_session **out, size_t *out_count,
                         struct sessd_wtmp_stats *out_stats);

/**
 * sessd_wtmp_sessions_free() - free an array from sessd_wtmp_read_file().
 * @param sessions array returned by sessd_wtmp_read_file(); NULL is a no-op.
 */
void sessd_wtmp_sessions_free(struct sessd_wtmp_session *sessions);

/**
 * sessd_wtmp_read_btmp_file() - read a legacy 384-byte btmp file.
 *
 * btmp stores failed attempts as USER_PROCESS records. Each complete, valid
 * USER_PROCESS record becomes one failure; no pairing is performed. A
 * truncated tail or malformed record is reported through @p warn and skipped.
 * Other record types are reported as unsupported and skipped.
 *
 * @param path input file.
 * @param warn optional diagnostic callback.
 * @param userdata passed to @p warn.
 * @param out receives a malloc'ed array, or NULL when no failures were found.
 *        The caller frees it with sessd_wtmp_failures_free().
 * @param out_count receives the number of failures.
 * @param out_stats receives the counters; meaningful only on a 0 return.
 *
 * @return 0 on success, -EINVAL for a bad argument, or a negative errno when
 *         the file cannot be opened or read.
 */
int sessd_wtmp_read_btmp_file(const char *path, sessd_wtmp_warn_fn warn, void *userdata,
                              struct sessd_wtmp_failure **out, size_t *out_count,
                              struct sessd_wtmp_failure_stats *out_stats);

/**
 * sessd_wtmp_failures_free() - free an array from sessd_wtmp_read_btmp_file().
 * @param failures array returned by sessd_wtmp_read_btmp_file(); NULL is a no-op.
 */
void sessd_wtmp_failures_free(struct sessd_wtmp_failure *failures);

/**
 * sessd_wtmp_copy_field() - copy one fixed-width legacy field.
 *
 * The source may not be NUL-terminated. A value that does not fit @p dst_size,
 * including a full-width non-terminated field, is rejected rather than
 * silently truncated; sessd treats that as malformed input.
 *
 * @param dst NUL-terminated destination.
 * @param dst_size destination capacity; must be > 0.
 * @param src fixed-width source.
 * @param src_size source width.
 *
 * @return 0 on success, -EINVAL when the field does not fit.
 */
int sessd_wtmp_copy_field(char *dst, size_t dst_size, const char *src, size_t src_size);

/**
 * sessd_wtmp_make_name() - format a deterministic migration name.
 *
 * Produces "{prefix}{user}:{login_us}:{escaped_tty}:{pid}", where ':' inside
 * tty is escaped as "\x3a"; this is the UUIDv5 name for event ids.
 * sessd-migrate and last2 -f must agree on this string so an offline view and
 * a later import describe the same sessions.
 *
 * @param prefix non-NULL prefix such as "wtmp:".
 * @param user NUL-terminated user.
 * @param login_us login timestamp in microseconds.
 * @param tty NUL-terminated tty.
 * @param pid legacy pid.
 * @param out destination buffer.
 * @param size destination capacity.
 *
 * @return 0 on success, -EINVAL or -ENAMETOOLONG on failure.
 */
int sessd_wtmp_make_name(const char *prefix, const char *user, int64_t login_us, const char *tty,
                         pid_t pid, char *out, size_t size);

/**
 * sessd_wtmp_legacy_time_us() - convert a legacy timeval to microseconds.
 *
 * @param tv_sec unsigned 32-bit seconds from the on-disk record.
 * @param tv_usec signed 32-bit microseconds from the on-disk record.
 * @param out receives the microsecond timestamp on success.
 *
 * A valid legacy timeval has 0 <= tv_usec < 1000000 and a positive microsecond
 * result; garbage in tv_usec would otherwise silently shift the timestamp by
 * up to ~35 minutes (and forge colliding identity names).
 *
 * @return 0 on success, -EINVAL for an invalid timeval.
 */
int sessd_wtmp_legacy_time_us(uint32_t tv_sec, int32_t tv_usec, int64_t *out);

/**
 * sessd_wtmp_warning_format() - render a diagnostic without a program prefix.
 *
 * @param warning diagnostic from the callback.
 * @param out destination buffer.
 * @param size destination capacity.
 */
void sessd_wtmp_warning_format(const struct sessd_wtmp_warning *warning, char *out, size_t size);

#endif /* SESSD_UTIL_WTMP_H */
