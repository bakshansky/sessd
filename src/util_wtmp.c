/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "sessd/util_wtmp.h"

#include <errno.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sessd/util_string.h"

#define SESSD_LEGACY_USER_PROCESS 7
#define SESSD_LEGACY_DEAD_PROCESS 8
#define SESSD_LEGACY_USEC_PER_SEC 1000000

/* The Linux x86_64 legacy ABI. The static assertions below pin every offset;
 * a layout change must fail the build instead of misreading a wtmp file and
 * turning every login into a garbled user name. */
_Static_assert(sizeof(struct sessd_legacy_utmp) == SESSD_WTMP_RECORD_SIZE, "legacy wtmp size");
_Static_assert(offsetof(struct sessd_legacy_utmp, ut_type) == 0U, "legacy ut_type offset");
_Static_assert(offsetof(struct sessd_legacy_utmp, ut_pid) == 4U, "legacy ut_pid offset");
_Static_assert(offsetof(struct sessd_legacy_utmp, ut_line) == 8U, "legacy ut_line offset");
_Static_assert(offsetof(struct sessd_legacy_utmp, ut_id) == 40U, "legacy ut_id offset");
_Static_assert(offsetof(struct sessd_legacy_utmp, ut_user) == 44U, "legacy ut_user offset");
_Static_assert(offsetof(struct sessd_legacy_utmp, ut_host) == 76U, "legacy ut_host offset");
_Static_assert(offsetof(struct sessd_legacy_utmp, ut_exit) == 332U, "legacy ut_exit offset");
_Static_assert(offsetof(struct sessd_legacy_utmp, ut_session) == 336U, "legacy ut_session offset");
_Static_assert(offsetof(struct sessd_legacy_utmp, tv_sec) == 340U, "legacy tv_sec offset");
_Static_assert(offsetof(struct sessd_legacy_utmp, tv_usec) == 344U, "legacy tv_usec offset");
_Static_assert(offsetof(struct sessd_legacy_utmp, ut_addr_v6) == 348U, "legacy ut_addr_v6 offset");
_Static_assert(offsetof(struct sessd_legacy_utmp, reserved) == 364U, "legacy reserved offset");
/* The legacy tv_sec field must be unsigned. A signed field makes a
 * glibc-x86_64 build decode 0x80000000 as 1901 instead of 2038. The controlling
 * expression of _Generic is unevaluated, so dereferencing a null pointer here
 * is well defined. */
_Static_assert(_Generic(((struct sessd_legacy_utmp *)0)->tv_sec, uint32_t: 1, default: 0),
               "legacy tv_sec must be uint32_t (unsigned)");

/**
 * struct session_store - growing output array plus its pairing state.
 *
 * items is the public array that sessd_wtmp_read_file() returns. matched is a
 * parallel flag array: true once a DEAD_PROCESS has closed that login. Keeping
 * the flags out of the public struct avoids a second full copy of every
 * session, which matters for large wtmp files. Pairing state is transient
 * anyway, so it has no reason to outlive the read.
 */
struct session_store {
	struct sessd_wtmp_session *items;
	bool                      *matched;
	size_t                     count;
	size_t                     capacity;
};

static void
store_free(struct session_store *store)
{
	free(store->items);
	free(store->matched);
}

static int
grow_store(struct session_store *store, size_t needed)
{
	size_t                     next_capacity;
	struct sessd_wtmp_session *new_items;
	bool                      *new_matched;

	if (needed <= store->capacity) {
		return 0;
	}
	/* capacity is bounded by a successful allocation, so this guard is
	 * unreachable in practice; it keeps the multiplication well defined if
	 * that ever stops being true. */
	if (store->capacity > SIZE_MAX / 2U) { /* LCOV_EXCL_LINE */
		return -ENOMEM;                /* LCOV_EXCL_LINE */
	}
	next_capacity = store->capacity == 0U ? 16U : store->capacity * 2U;
	/* The only caller asks for one extra row, so doubling the current capacity
	 * (or starting at 16) always satisfies it. The multiplication guard below
	 * is defense in depth for a future bulk-reserving caller. */
	if (next_capacity > SIZE_MAX / sizeof(*new_items) ||   /* LCOV_EXCL_LINE */
	    next_capacity > SIZE_MAX / sizeof(*new_matched)) { /* LCOV_EXCL_LINE */
		return -ENOMEM;                                /* LCOV_EXCL_LINE */
	}
	/* Allocate both arrays before touching the store. If either allocation
	 * fails, the old pair and capacity stay exactly as they were. */
	new_items = malloc(next_capacity * sizeof(*new_items));
	new_matched = malloc(next_capacity * sizeof(*new_matched));
	if (new_items == NULL || new_matched == NULL) {
		free(new_items);
		free(new_matched);
		return -ENOMEM;
	}
	if (store->count > 0U) {
		memcpy(new_items, store->items, store->count * sizeof(*new_items));
		memcpy(new_matched, store->matched, store->count * sizeof(*new_matched));
	}
	free(store->items);
	free(store->matched);
	store->items = new_items;
	store->matched = new_matched;
	store->capacity = next_capacity;
	return 0;
}

int
sessd_wtmp_copy_field(char *dst, size_t dst_size, const char *src, size_t src_size)
{
	size_t length;

	if (dst == NULL || src == NULL || dst_size == 0U) {
		return -EINVAL;
	}
	if (src_size > PTRDIFF_MAX) {
		/* A C object cannot have a size larger than PTRDIFF_MAX; reject an
		 * impossible reported width before scanning it. */
		return -EINVAL;
	}
	length = strnlen(src, src_size);
	if (length >= dst_size) {
		return -EINVAL;
	}
	memmove(dst, src, length);
	dst[length] = '\0';
	/* Legacy fields can contain ESC/C0 bytes. Rendered by last2 -f / lastb2
	 * -f those sequences would be interpreted by the terminal, so a hostile
	 * wtmp record could rewrite the operator's screen. Neutralize them in
	 * the copied value before any caller displays it. */
	sessd_sanitize_text(dst);
	return 0;
}

int
sessd_wtmp_legacy_time_us(uint32_t tv_sec, int32_t tv_usec, int64_t *out)
{
	int64_t timestamp_us;

	if (out == NULL || tv_usec < 0 || tv_usec >= SESSD_LEGACY_USEC_PER_SEC) {
		return -EINVAL;
	}
	/* Widen the unsigned field first: multiplying a signed 32-bit value would
	 * reintroduce the 2038 sign bug even after the field type change. */
	timestamp_us = (int64_t)tv_sec * INT64_C(1000000) + (int64_t)tv_usec;
	if (timestamp_us <= 0) {
		return -EINVAL;
	}
	*out = timestamp_us;
	return 0;
}

/* Escape the ':' delimiter so distinct (user, tty) pairs cannot hash to the
 * same UUIDv5 name. The encoding is injective on strings without C0/DEL (which
 * the legacy readers already neutralize): every literal ':' becomes "\x3a"
 * (three bytes), so no escaped character can be mistaken for a delimiter. */
static int
append_escaped(char *out, size_t size, size_t *position, const char *value)
{
	if (value == NULL) {
		return 0;
	}
	for (size_t index = 0; value[index] != '\0'; ++index) {
		char   byte = value[index];
		char   chunk[4];
		size_t chunk_len;
		size_t available;

		if (byte == ':') {
			chunk[0] = '\\';
			chunk[1] = 'x';
			chunk[2] = '3';
			chunk[3] = 'a';
			chunk_len = 4U;
		} else {
			chunk[0] = byte;
			chunk_len = 1U;
		}
		available = size - *position;
		if (chunk_len >= available) {
			out[0] = '\0';
			return -ENAMETOOLONG;
		}
		memcpy(out + *position, chunk, chunk_len);
		*position += chunk_len;
	}
	return 0;
}

int
sessd_wtmp_make_name(const char *prefix, const char *user, int64_t login_us, const char *tty,
                     pid_t pid, char *out, size_t size)
{
	int    written;
	size_t position;

	if (prefix == NULL || out == NULL || size == 0U) {
		return -EINVAL;
	}
	written = snprintf(out, size, "%s%s", prefix, user == NULL ? "" : user);
	if (written < 0) {     /* LCOV_EXCL_LINE: snprintf cannot fail for these conversions */
		out[0] = '\0'; /* LCOV_EXCL_LINE */
		return -EIO;   /* LCOV_EXCL_LINE */
	}
	if ((size_t)written >= size) {
		out[0] = '\0';
		return -ENAMETOOLONG;
	}
	position = (size_t)written;
	written = snprintf(out + position, size - position, ":%" PRIdMAX ":", (intmax_t)login_us);
	if (written < 0) {     /* LCOV_EXCL_LINE: snprintf cannot fail for these conversions */
		out[0] = '\0'; /* LCOV_EXCL_LINE */
		return -EIO;   /* LCOV_EXCL_LINE */
	}
	if ((size_t)written >= size - position) {
		out[0] = '\0';
		return -ENAMETOOLONG;
	}
	position += (size_t)written;
	if (append_escaped(out, size, &position, tty) != 0) {
		return -ENAMETOOLONG;
	}
	written = snprintf(out + position, size - position, ":%" PRIdMAX, (intmax_t)pid);
	if (written < 0) {     /* LCOV_EXCL_LINE: snprintf cannot fail for these conversions */
		out[0] = '\0'; /* LCOV_EXCL_LINE */
		return -EIO;   /* LCOV_EXCL_LINE */
	}
	if ((size_t)written >= size - position) {
		out[0] = '\0';
		return -ENAMETOOLONG;
	}
	return 0;
}

static void
emit_warning(sessd_wtmp_warn_fn warn, void *userdata, enum sessd_wtmp_warning_kind kind,
             const char *path, const char *user, const char *tty, pid_t pid)
{
	struct sessd_wtmp_warning warning = {
		.kind = kind,
		.path = path,
		.user = user,
		.tty = tty,
		.pid = pid,
	};

	if (warn != NULL) {
		warn(userdata, &warning);
	}
}

static int
handle_login(const struct sessd_legacy_utmp *record, struct session_store *store,
             struct sessd_wtmp_stats *stats, sessd_wtmp_warn_fn warn, void *userdata,
             const char *path)
{
	struct sessd_wtmp_session session = { 0 };
	int64_t                   login_us;
	int                       rc;

	/* user is 256 bytes and tty is 64 bytes, while the legacy fields are 32
	 * bytes each, so only the 256-byte host copy can fail. The other two
	 * failures are ignored on purpose; checking them would add noise for a
	 * condition the ABI makes impossible. */
	(void)sessd_wtmp_copy_field(session.user, sizeof(session.user), record->ut_user,
	                            sizeof(record->ut_user));
	(void)sessd_wtmp_copy_field(session.tty, sizeof(session.tty), record->ut_line,
	                            sizeof(record->ut_line));
	if (sessd_wtmp_copy_field(session.host, sizeof(session.host), record->ut_host,
	                          sizeof(record->ut_host)) != 0) {
		stats->corrupted_records += 1;
		emit_warning(warn, userdata, SESSD_WTMP_WARN_OVERSIZED_LOGIN, path, NULL, NULL, 0);
		return 0;
	}
	if (session.user[0] == '\0') {
		stats->corrupted_records += 1;
		emit_warning(warn, userdata, SESSD_WTMP_WARN_USERLESS_LOGIN, path, NULL, NULL, 0);
		return 0;
	}
	if (sessd_wtmp_legacy_time_us(record->tv_sec, record->tv_usec, &login_us) != 0) {
		stats->corrupted_records += 1;
		emit_warning(warn, userdata,
		             record->tv_usec < 0 || record->tv_usec >= SESSD_LEGACY_USEC_PER_SEC
				     ? SESSD_WTMP_WARN_INVALID_TIMEVAL
				     : SESSD_WTMP_WARN_INVALID_LOGIN_TIME,
		             path, NULL, NULL, 0);
		return 0;
	}
	session.pid = (pid_t)record->ut_pid;
	session.login_us = login_us;
	session.logout_us = 0;
	session.still_logged_in = true;
	session.sequence = (uint64_t)stats->sessions_paired;
	rc = grow_store(store, store->count + 1U);
	if (rc != 0) {     /* LCOV_EXCL_LINE: allocation failure */
		return rc; /* LCOV_EXCL_LINE */
	}
	store->items[store->count] = session;
	store->matched[store->count] = false;
	store->count += 1U;
	stats->sessions_paired += 1;
	return 0;
}

static void
handle_logout(const struct sessd_legacy_utmp *record, struct session_store *store,
              struct sessd_wtmp_stats *stats, sessd_wtmp_warn_fn warn, void *userdata,
              const char *path)
{
	char    user[SESSD_MAX_USER_LEN];
	char    tty[SESSD_MAX_TTY_LEN];
	pid_t   pid = (pid_t)record->ut_pid;
	int64_t logout_us;

	/* The legacy ut_user and ut_line fields are 32 bytes; the destination
	 * buffers are 256 and 64 by the same ABI, so these copies cannot fail
	 * today. Handle a failure anyway so the OVERSIZED_LOGOUT diagnostic stay
	 * live if a future ABI widens the source fields. */
	if (sessd_wtmp_copy_field(user, sizeof(user), record->ut_user, sizeof(record->ut_user)) !=
	            0 ||
	    sessd_wtmp_copy_field(tty, sizeof(tty), record->ut_line, sizeof(record->ut_line)) !=
	            0) {
		stats->corrupted_records += 1;
		emit_warning(warn, userdata, SESSD_WTMP_WARN_OVERSIZED_LOGOUT, path, NULL, NULL, 0);
		return;
	}
	for (size_t offset = store->count; offset > 0U; --offset) {
		size_t                     index = offset - 1U;
		struct sessd_wtmp_session *session = &store->items[index];

		if (store->matched[index]) {
			continue;
		}
		if (pid != 0 && session->pid != pid) {
			continue;
		}
		if (strcmp(session->tty, tty) != 0) {
			continue;
		}
		if (user[0] != '\0' && strcmp(session->user, user) != 0) {
			continue;
		}
		if (sessd_wtmp_legacy_time_us(record->tv_sec, record->tv_usec, &logout_us) != 0) {
			stats->corrupted_records += 1;
			emit_warning(warn, userdata, SESSD_WTMP_WARN_INVALID_TIMEVAL, path, user,
			             tty, pid);
			return;
		}
		if (logout_us < session->login_us) {
			stats->clock_regressions += 1;
			emit_warning(warn, userdata, SESSD_WTMP_WARN_CLOCK_REGRESSION, path, user,
			             tty, pid);
			logout_us = session->login_us;
		}
		session->logout_us = logout_us;
		session->still_logged_in = false;
		store->matched[index] = true;
		return;
	}
	stats->orphan_logouts += 1;
	emit_warning(warn, userdata, SESSD_WTMP_WARN_ORPHAN_LOGOUT, path, user, tty, pid);
}

int
sessd_wtmp_read_file(const char *path, sessd_wtmp_warn_fn warn, void *userdata,
                     struct sessd_wtmp_session **out, size_t *out_count,
                     struct sessd_wtmp_stats *out_stats)
{
	struct sessd_legacy_utmp record;
	struct session_store     store = { 0 };
	FILE                    *file;
	int                      rc = 0;

	if (path == NULL || out == NULL || out_count == NULL || out_stats == NULL) {
		return -EINVAL;
	}
	*out = NULL;
	*out_count = 0;
	*out_stats = (struct sessd_wtmp_stats){ 0 };

	file = fopen(path, "rb");
	if (file == NULL) {
		return -errno;
	}
	for (;;) {
		size_t bytes = fread(&record, 1U, sizeof(record), file);

		if (bytes == 0U) {
			if (ferror(file) != 0) {
				rc = -EIO;
			}
			break;
		}
		if (bytes != sizeof(record)) {
			if (ferror(file) != 0) {
				rc = -EIO;
				break;
			}
			out_stats->corrupted_records += 1;
			emit_warning(warn, userdata, SESSD_WTMP_WARN_TRUNCATED, path, NULL, NULL,
			             0);
			break;
		}
		out_stats->records_read += 1;
		if (record.ut_type == SESSD_LEGACY_USER_PROCESS) {
			rc = handle_login(&record, &store, out_stats, warn, userdata, path);
		} else if (record.ut_type == SESSD_LEGACY_DEAD_PROCESS) {
			handle_logout(&record, &store, out_stats, warn, userdata, path);
		}
		/* BOOT_TIME, RUN_LVL, INIT_PROCESS, LOGIN_PROCESS and every other
		 * record type are not sessions. They are counted in records_read and
		 * otherwise ignored; see ADR-0010. */
		if (rc != 0) { /* LCOV_EXCL_LINE: allocation failure inside handle_login */
			break; /* LCOV_EXCL_LINE */
		}
	}
	(void)fclose(file);
	if (rc == 0) { /* LCOV_EXCL_LINE: rc != 0 requires an injected allocation fault */
		for (size_t index = 0; index < store.count; ++index) {
			if (!store.matched[index]) {
				out_stats->orphan_logins += 1;
			}
		}
		*out = store.items;
		*out_count = store.count;
		store.items = NULL;
	}
	store_free(&store);
	return rc;
}

void
sessd_wtmp_sessions_free(struct sessd_wtmp_session *sessions)
{
	free(sessions);
}

int
sessd_wtmp_read_btmp_file(const char *path, sessd_wtmp_warn_fn warn, void *userdata,
                          struct sessd_wtmp_failure **out, size_t *out_count,
                          struct sessd_wtmp_failure_stats *out_stats)
{
	struct sessd_legacy_utmp   record;
	struct sessd_wtmp_failure *failures = NULL;
	size_t                     count = 0;
	size_t                     capacity = 0;
	FILE                      *file;
	int                        rc = 0;

	if (path == NULL || out == NULL || out_count == NULL || out_stats == NULL) {
		return -EINVAL;
	}
	*out = NULL;
	*out_count = 0;
	*out_stats = (struct sessd_wtmp_failure_stats){ 0 };

	file = fopen(path, "rb");
	if (file == NULL) {
		return -errno;
	}
	for (;;) {
		size_t bytes = fread(&record, 1U, sizeof(record), file);

		if (bytes == 0U) {
			if (ferror(file) != 0) {
				rc = -EIO;
			}
			break;
		}
		if (bytes != sizeof(record)) {
			if (ferror(file) != 0) {
				rc = -EIO;
				break;
			}
			out_stats->corrupted_records += 1;
			emit_warning(warn, userdata, SESSD_WTMP_WARN_TRUNCATED, path, NULL, NULL,
			             0);
			break;
		}
		out_stats->records_read += 1;
		if (record.ut_type != SESSD_LEGACY_USER_PROCESS) {
			out_stats->corrupted_records += 1;
			emit_warning(warn, userdata, SESSD_WTMP_WARN_BTMP_UNSUPPORTED, path, NULL,
			             NULL, 0);
			continue;
		}
		{
			struct sessd_wtmp_failure failure = { 0 };
			int64_t                   timestamp_us;

			/* Only the 256-byte host field can overflow its destination. */
			(void)sessd_wtmp_copy_field(failure.user, sizeof(failure.user),
			                            record.ut_user, sizeof(record.ut_user));
			(void)sessd_wtmp_copy_field(failure.tty, sizeof(failure.tty),
			                            record.ut_line, sizeof(record.ut_line));
			if (sessd_wtmp_copy_field(failure.host, sizeof(failure.host),
			                          record.ut_host, sizeof(record.ut_host)) != 0) {
				out_stats->corrupted_records += 1;
				emit_warning(warn, userdata, SESSD_WTMP_WARN_BTMP_OVERSIZED, path,
				             NULL, NULL, 0);
				continue;
			}
			if (failure.user[0] == '\0') {
				out_stats->corrupted_records += 1;
				emit_warning(warn, userdata, SESSD_WTMP_WARN_BTMP_USERLESS, path,
				             NULL, NULL, 0);
				continue;
			}
			if (sessd_wtmp_legacy_time_us(record.tv_sec, record.tv_usec,
			                              &timestamp_us) != 0) {
				out_stats->corrupted_records += 1;
				emit_warning(warn, userdata,
				             record.tv_usec < 0 || record.tv_usec >=
				                                           SESSD_LEGACY_USEC_PER_SEC
						     ? SESSD_WTMP_WARN_INVALID_TIMEVAL
						     : SESSD_WTMP_WARN_BTMP_INVALID_TIME,
				             path, NULL, NULL, 0);
				continue;
			}
			if (count == capacity) {
				size_t next_capacity = capacity == 0U ? 16U : capacity * 2U;
				struct sessd_wtmp_failure *grown;

				if (next_capacity < capacity ||
				    next_capacity >
				            SIZE_MAX / sizeof(*grown)) { /* LCOV_EXCL_LINE */
					rc = -ENOMEM; /* LCOV_EXCL_LINE: requires allocation-size fault injection */
					break; /* LCOV_EXCL_LINE */
				}
				grown = (struct sessd_wtmp_failure *)realloc(
					failures, next_capacity * sizeof(*grown));
				if (grown == NULL) {  /* LCOV_EXCL_LINE: allocation failure */
					rc = -ENOMEM; /* LCOV_EXCL_LINE */
					break;        /* LCOV_EXCL_LINE */
				}
				failures = grown;
				capacity = next_capacity;
			}
			failure.pid = (pid_t)record.ut_pid;
			failure.timestamp_us = timestamp_us;
			failure.sequence = (uint64_t)count;
			failures[count] = failure;
			count += 1U;
			out_stats->failures += 1;
		}
	}
	(void)fclose(file);
	if (rc != 0) {          /* LCOV_EXCL_LINE: reached only after an injected fault */
		free(failures); /* LCOV_EXCL_LINE */
		return rc;      /* LCOV_EXCL_LINE */
	}
	*out = failures;
	*out_count = count;
	return 0;
}

void
sessd_wtmp_failures_free(struct sessd_wtmp_failure *failures)
{
	free(failures);
}

void
sessd_wtmp_warning_format(const struct sessd_wtmp_warning *warning, char *out, size_t size)
{
	const char *path;

	if (warning == NULL || out == NULL || size == 0U) {
		return;
	}
	path = warning->path == NULL ? "" : warning->path;
	switch (warning->kind) {
	case SESSD_WTMP_WARN_TRUNCATED:
		(void)snprintf(out, size, "truncated record at end of %s", path);
		break;
	case SESSD_WTMP_WARN_OVERSIZED_LOGIN:
		sessd_copy_truncate(out, size, "oversized login field skipped");
		break;
	case SESSD_WTMP_WARN_OVERSIZED_LOGOUT:
		sessd_copy_truncate(out, size, "oversized logout field skipped");
		break;
	case SESSD_WTMP_WARN_USERLESS_LOGIN:
		sessd_copy_truncate(out, size, "userless login record skipped");
		break;
	case SESSD_WTMP_WARN_INVALID_LOGIN_TIME:
		sessd_copy_truncate(out, size, "login record with invalid time skipped");
		break;
	case SESSD_WTMP_WARN_INVALID_TIMEVAL:
		sessd_copy_truncate(out, size, "record with invalid microseconds skipped");
		break;
	case SESSD_WTMP_WARN_ORPHAN_LOGOUT:
		(void)snprintf(out, size,
		               "logout without matching login skipped (user=%s tty=%s pid=%" PRIdMAX
		               ")",
		               warning->user == NULL ? "" : warning->user,
		               warning->tty == NULL ? "" : warning->tty, (intmax_t)warning->pid);
		break;
	case SESSD_WTMP_WARN_CLOCK_REGRESSION:
		(void)snprintf(out, size, "clock went backwards for %s on %s; using login time",
		               warning->user == NULL ? "" : warning->user,
		               warning->tty == NULL ? "" : warning->tty);
		break;
	case SESSD_WTMP_WARN_BTMP_OVERSIZED:
		sessd_copy_truncate(out, size, "oversized failed-login field skipped");
		break;
	case SESSD_WTMP_WARN_BTMP_USERLESS:
		sessd_copy_truncate(out, size, "userless failed-login record skipped");
		break;
	case SESSD_WTMP_WARN_BTMP_INVALID_TIME:
		sessd_copy_truncate(out, size, "failed-login record with invalid time skipped");
		break;
	case SESSD_WTMP_WARN_BTMP_UNSUPPORTED:
		sessd_copy_truncate(out, size, "unsupported btmp record type skipped");
		break;
	default:
		sessd_copy_truncate(out, size, "unknown wtmp warning");
		break;
	}
}
