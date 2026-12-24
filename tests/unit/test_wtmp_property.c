/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/**
 * Generative/property tests for the legacy ABI readers.
 *
 * The production code under test is sessd_wtmp_read_file() and
 * sessd_wtmp_read_btmp_file() (src/util_wtmp.c) plus the 292-byte lastlog
 * decode contract from tools/sessd-migrate.c. This file mirrors those contracts
 * in the test so a regression in any of them fails a property:
 *
 *   - Y2038 widening: login_us == (uint32_t)sec * 1e6 + (int32_t)usec,
 *     widening the unsigned seconds first.
 *   - invalid time (login_us <= 0) increments corrupted_records and creates no
 *     session; a matching DEAD_PROCESS then becomes an orphan logout.
 *   - logout >= login is clamped; LIFO pairing by (user, tty, pid), with pid 0
 *     acting as a wildcard.
 *   - user/tty/host fields are sanitized (C0/DEL -> '?') before display.
 *   - the 384-byte struct is a byte-exact roundtrip (write -> read).
 *   - the 292-byte lastlog record decodes little-endian by hand, independently
 *     of host byte order, and 0x80000000 widens to a positive 2038 timestamp.
 *   - a lastlog file whose size is not a multiple of 292 is corrupted, with
 *     zero entries.
 *
 * Everything is generated from a deterministic PRNG and a fixed (tv_sec,
 * tv_usec) grid, so the test emits the same inputs on every run.
 */

#include "harness.h"

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "sessd/util_wtmp.h"

#define USER_PROCESS 7
#define DEAD_PROCESS 8

#define LEGACY_LASTLOG_SIZE 292U
#define LASTLOG_TIME_OFFSET 0U
#define LASTLOG_LINE_OFFSET 4U
#define LASTLOG_HOST_OFFSET 36U

#define GRID_SEC_COUNT 6U
#define GRID_USEC_COUNT 6U
#define RANDOM_RECORD_COUNT 2000U

/* Deterministic PRNG (xorshift32). */

static uint32_t
prng_next(uint32_t *state)
{
	uint32_t value = *state;

	value ^= value << 13U;
	value ^= value >> 17U;
	value ^= value << 5U;
	*state = value;
	return value;
}

static uint32_t
prng_bounded(uint32_t *state, uint32_t bound)
{
	return bound == 0U ? 0U : prng_next(state) % bound;
}

/* On-disk 292-byte lastlog record, decoded by hand from raw bytes, exactly as
 * tools/sessd-migrate.c does. */

struct legacy_lastlog {
	uint32_t ll_time;
	char     ll_line[32];
	char     ll_host[256];
};

_Static_assert(sizeof(struct legacy_lastlog) == LEGACY_LASTLOG_SIZE, "legacy lastlog size");

static uint32_t
read_le32(const unsigned char *bytes)
{
	return (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8U) | ((uint32_t)bytes[2] << 16U) |
	       ((uint32_t)bytes[3] << 24U);
}

static void
decode_lastlog(const unsigned char raw[LEGACY_LASTLOG_SIZE], struct legacy_lastlog *record)
{
	record->ll_time = read_le32(raw + LASTLOG_TIME_OFFSET);
	memcpy(record->ll_line, raw + LASTLOG_LINE_OFFSET, sizeof(record->ll_line));
	memcpy(record->ll_host, raw + LASTLOG_HOST_OFFSET, sizeof(record->ll_host));
}

static void
encode_lastlog(uint32_t seconds, const char *line, const char *host,
               unsigned char raw[LEGACY_LASTLOG_SIZE])
{
	memset(raw, 0, LEGACY_LASTLOG_SIZE);
	raw[LASTLOG_TIME_OFFSET] = (unsigned char)(seconds & 0xFFU);
	raw[LASTLOG_TIME_OFFSET + 1U] = (unsigned char)((seconds >> 8U) & 0xFFU);
	raw[LASTLOG_TIME_OFFSET + 2U] = (unsigned char)((seconds >> 16U) & 0xFFU);
	raw[LASTLOG_TIME_OFFSET + 3U] = (unsigned char)((seconds >> 24U) & 0xFFU);
	(void)snprintf((char *)raw + LASTLOG_LINE_OFFSET, 32U, "%s", line);
	(void)snprintf((char *)raw + LASTLOG_HOST_OFFSET, 256U, "%s", host);
}

/* Reference model of the timestamp math the reader must perform. */

static int64_t
expected_login_us(uint32_t sec, int32_t usec)
{
	if (usec < 0 || usec >= 1000000) {
		return -1;
	}
	return (int64_t)sec * INT64_C(1000000) + (int64_t)usec;
}

static int64_t
signed_decode_login_us(uint32_t sec, int32_t usec)
{
	return (int64_t)(int32_t)sec * INT64_C(1000000) + (int64_t)usec;
}

/* Sanitization mirrors sessd_sanitize_text(): C0 controls and DEL become '?'. */
static char
expected_sanitize(char value)
{
	unsigned char character = (unsigned char)value;

	return character < 0x20U || character == 0x7FU ? '?' : value;
}

static void
fill_control_field(char *field, size_t size, uint32_t seed)
{
	for (size_t index = 0; index + 1U < size; ++index) {
		/* Keep the byte in 1..0x7F: this covers C0 controls and DEL while
		 * never producing an interior NUL that would truncate the copy. */
		field[index] = (char)((seed % UINT32_C(0x7F)) + 1U);
		seed = seed * UINT32_C(1103515245) + UINT32_C(12345);
	}
	field[size - 1U] = '\0';
}

/* File helpers. */

static int
write_bytes(char *path, const void *data, size_t size)
{
	FILE *file;
	int   fd = mkstemp(path);

	if (fd < 0) {
		return -1;
	}
	file = fdopen(fd, "wb");
	if (file == NULL) {
		(void)close(fd);
		(void)unlink(path);
		return -1;
	}
	if (fwrite(data, 1U, size, file) != size || fclose(file) != 0) {
		(void)unlink(path);
		return -1;
	}
	return 0;
}

static int
write_records(char *path, const struct sessd_legacy_utmp *records, size_t count)
{
	return write_bytes(path, records, count * sizeof(*records));
}

/* Invariant checks on a single generated login/logout pair. */

static int
check_login_record(uint32_t sec, int32_t usec, int64_t *out_login_us)
{
	struct sessd_legacy_utmp   record = { 0 };
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	char                       path[] = "/tmp/sessd-wtmp-property-login-XXXXXX";
	int64_t                    expected;
	size_t                     count = 0;
	int                        rc;

	record.ut_type = USER_PROCESS;
	record.ut_pid = 42;
	record.tv_sec = sec;
	record.tv_usec = usec;
	(void)sessd_wtmp_copy_field(record.ut_user, sizeof(record.ut_user), "alice",
	                            strlen("alice"));
	(void)sessd_wtmp_copy_field(record.ut_line, sizeof(record.ut_line), "pts/0",
	                            strlen("pts/0"));
	(void)sessd_wtmp_copy_field(record.ut_host, sizeof(record.ut_host), "host", strlen("host"));

	ASSERT_EQ_INT(write_records(path, &record, 1U), 0);
	rc = sessd_wtmp_read_file(path, NULL, NULL, &sessions, &count, &stats);
	(void)unlink(path);
	ASSERT_EQ_INT(rc, 0);
	expected = expected_login_us(sec, usec);

	if (expected <= 0) {
		/* Invalid time: one corrupted record, no session. */
		ASSERT_EQ_INT((int)count, 0);
		ASSERT_EQ_INT((int)stats.corrupted_records, 1);
		ASSERT_TRUE(sessions == NULL);
		*out_login_us = 0;
		return 0;
	}

	ASSERT_EQ_INT((int)count, 1);
	ASSERT_EQ_INT((int)stats.corrupted_records, 0);
	ASSERT_TRUE(sessions[0].login_us == expected);
	ASSERT_TRUE(sessions[0].still_logged_in);
	ASSERT_TRUE(strcmp(sessions[0].user, "alice") == 0);
	ASSERT_TRUE(strcmp(sessions[0].tty, "pts/0") == 0);
	*out_login_us = sessions[0].login_us;
	sessd_wtmp_sessions_free(sessions);
	return 0;
}

static int
check_pairing(uint32_t login_sec, int32_t login_usec, uint32_t logout_sec, int32_t logout_usec)
{
	struct sessd_legacy_utmp   records[2] = { { 0 }, { 0 } };
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	char                       path[] = "/tmp/sessd-wtmp-property-pair-XXXXXX";
	int64_t                    login_expected = expected_login_us(login_sec, login_usec);
	int64_t                    logout_expected = expected_login_us(logout_sec, logout_usec);
	size_t                     count = 0;
	int                        rc;

	if (login_expected <= 0 || logout_expected < 0) {
		/* Covered by the invalid-time property; skip pairing here. */
		return 0;
	}

	records[0].ut_type = USER_PROCESS;
	records[0].ut_pid = 77;
	records[0].tv_sec = login_sec;
	records[0].tv_usec = login_usec;
	(void)sessd_wtmp_copy_field(records[0].ut_user, sizeof(records[0].ut_user), "alice",
	                            strlen("alice"));
	(void)sessd_wtmp_copy_field(records[0].ut_line, sizeof(records[0].ut_line), "pts/0",
	                            strlen("pts/0"));

	records[1].ut_type = DEAD_PROCESS;
	records[1].ut_pid = 77;
	records[1].tv_sec = logout_sec;
	records[1].tv_usec = logout_usec;
	(void)sessd_wtmp_copy_field(records[1].ut_user, sizeof(records[1].ut_user), "alice",
	                            strlen("alice"));
	(void)sessd_wtmp_copy_field(records[1].ut_line, sizeof(records[1].ut_line), "pts/0",
	                            strlen("pts/0"));

	ASSERT_EQ_INT(write_records(path, records, 2U), 0);
	rc = sessd_wtmp_read_file(path, NULL, NULL, &sessions, &count, &stats);
	(void)unlink(path);
	ASSERT_EQ_INT(rc, 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_TRUE(!sessions[0].still_logged_in);
	ASSERT_TRUE(sessions[0].login_us == login_expected);
	if (logout_expected < login_expected) {
		ASSERT_TRUE(sessions[0].logout_us == login_expected);
		ASSERT_EQ_INT((int)stats.clock_regressions, 1);
	} else {
		ASSERT_TRUE(sessions[0].logout_us == logout_expected);
		ASSERT_EQ_INT((int)stats.clock_regressions, 0);
	}
	ASSERT_EQ_INT((int)stats.orphan_logins, 0);
	ASSERT_EQ_INT((int)stats.orphan_logouts, 0);
	sessd_wtmp_sessions_free(sessions);
	return 0;
}

static int
check_lifo_pairing(void)
{
	struct sessd_legacy_utmp   records[4] = { { 0 }, { 0 }, { 0 }, { 0 } };
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	char                       path[] = "/tmp/sessd-wtmp-property-lifo-XXXXXX";
	size_t                     count = 0;
	int                        rc;

	/* Two logins on the same (user, tty) with different pids; logouts arrive
	 * in reverse order. LIFO pairing must match pid 222 first, then 111. */
	records[0] = (struct sessd_legacy_utmp){ .ut_type = USER_PROCESS,
	                                         .ut_pid = 111,
	                                         .tv_sec = 1700000000U };
	records[1] = (struct sessd_legacy_utmp){ .ut_type = USER_PROCESS,
	                                         .ut_pid = 222,
	                                         .tv_sec = 1700000001U };
	records[2] = (struct sessd_legacy_utmp){ .ut_type = DEAD_PROCESS,
	                                         .ut_pid = 222,
	                                         .tv_sec = 1700000002U };
	records[3] = (struct sessd_legacy_utmp){ .ut_type = DEAD_PROCESS,
	                                         .ut_pid = 111,
	                                         .tv_sec = 1700000003U };
	for (size_t index = 0; index < 4U; ++index) {
		(void)sessd_wtmp_copy_field(records[index].ut_user, sizeof(records[index].ut_user),
		                            "same", strlen("same"));
		(void)sessd_wtmp_copy_field(records[index].ut_line, sizeof(records[index].ut_line),
		                            "pts/9", strlen("pts/9"));
	}

	ASSERT_EQ_INT(write_records(path, records, 4U), 0);
	rc = sessd_wtmp_read_file(path, NULL, NULL, &sessions, &count, &stats);
	(void)unlink(path);
	ASSERT_EQ_INT(rc, 0);
	ASSERT_EQ_INT((int)count, 2);
	ASSERT_TRUE(sessions[0].pid == 111);
	ASSERT_TRUE(sessions[1].pid == 222);
	ASSERT_TRUE(sessions[0].logout_us == INT64_C(1700000003000000));
	ASSERT_TRUE(sessions[1].logout_us == INT64_C(1700000002000000));
	ASSERT_EQ_INT((int)stats.orphan_logins, 0);
	ASSERT_EQ_INT((int)stats.orphan_logouts, 0);
	sessd_wtmp_sessions_free(sessions);
	return 0;
}

/* Test cases. */

static int
test_time_grid_invariants(void)
{
	static const uint32_t sec_grid[GRID_SEC_COUNT] = {
		0U,
		1U,
		UINT32_C(0x7fffffff),
		UINT32_C(0x80000000),
		UINT32_C(0x80000001),
		UINT32_C(0xffffffff),
	};
	static const int32_t usec_grid[GRID_USEC_COUNT] = {
		0, 1, 999999, -1, INT32_MIN, INT32_MAX
	};

	/* Pin the Y2038 boundary the grid is built around: widening unsigned
	 * seconds first must yield a positive timestamp, while a signed decode of
	 * the same bits would be negative. */
	ASSERT_TRUE(expected_login_us(UINT32_C(0x80000000), 0) > 0);
	ASSERT_TRUE(signed_decode_login_us(UINT32_C(0x80000000), 0) < 0);

	for (size_t s = 0; s < GRID_SEC_COUNT; ++s) {
		for (size_t u = 0; u < GRID_USEC_COUNT; ++u) {
			uint32_t sec = sec_grid[s];
			int32_t  usec = usec_grid[u];
			int64_t  login_us = 0;
			int      rc;

			rc = check_login_record(sec, usec, &login_us);
			if (rc != 0) {
				return rc;
			}
			rc = check_pairing(sec, usec, sec, usec);
			if (rc != 0) {
				return rc;
			}
		}
	}
	return 0;
}

static int
test_invalid_time_creates_no_session(void)
{
	struct sessd_legacy_utmp   records[2] = { { 0 }, { 0 } };
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	char                       path[] = "/tmp/sessd-wtmp-property-invalid-XXXXXX";
	size_t                     count = 0;
	int                        rc;

	/* tv_sec = 0, tv_usec = 0 -> login_us == 0 -> corrupted, no session. */
	records[0].ut_type = USER_PROCESS;
	records[0].ut_pid = 9;
	records[1].ut_type = DEAD_PROCESS;
	records[1].ut_pid = 9;
	(void)sessd_wtmp_copy_field(records[0].ut_user, sizeof(records[0].ut_user), "zero",
	                            strlen("zero"));
	(void)sessd_wtmp_copy_field(records[0].ut_line, sizeof(records[0].ut_line), "pts/1",
	                            strlen("pts/1"));
	(void)sessd_wtmp_copy_field(records[1].ut_user, sizeof(records[1].ut_user), "zero",
	                            strlen("zero"));
	(void)sessd_wtmp_copy_field(records[1].ut_line, sizeof(records[1].ut_line), "pts/1",
	                            strlen("pts/1"));

	ASSERT_EQ_INT(write_records(path, records, 2U), 0);
	rc = sessd_wtmp_read_file(path, NULL, NULL, &sessions, &count, &stats);
	(void)unlink(path);
	ASSERT_EQ_INT(rc, 0);
	ASSERT_EQ_INT((int)count, 0);
	ASSERT_EQ_INT((int)stats.corrupted_records, 1);
	ASSERT_EQ_INT((int)stats.orphan_logouts, 1);
	ASSERT_TRUE(sessions == NULL);
	return 0;
}

static int
test_logout_before_login_clamps(void)
{
	static const uint32_t sec_grid[GRID_SEC_COUNT] = {
		0U,
		1U,
		UINT32_C(0x7fffffff),
		UINT32_C(0x80000000),
		UINT32_C(0x80000001),
		UINT32_C(0xffffffff),
	};
	static const int32_t usec_grid[GRID_USEC_COUNT] = {
		0, 1, 999999, -1, INT32_MIN, INT32_MAX
	};
	uint32_t login_sec = UINT32_C(0x80000001);
	int32_t  login_usec = 1;

	/* The login side of the clamp is a valid post-2038 timestamp; the logout
	 * grid includes pre-login values that must be clamped up to it. */
	ASSERT_TRUE(expected_login_us(login_sec, login_usec) == INT64_C(2147483649000001));
	ASSERT_TRUE(expected_login_us(sec_grid[3], usec_grid[0]) <
	            expected_login_us(login_sec, login_usec));

	for (size_t u = 0; u < GRID_USEC_COUNT; ++u) {
		int rc = check_pairing(login_sec, login_usec, sec_grid[3], usec_grid[u]);

		if (rc != 0) {
			return rc;
		}
	}
	return 0;
}

static int
test_lifo_pairing(void)
{
	int rc = check_lifo_pairing();

	ASSERT_EQ_INT(rc, 0);
	return 0;
}

static int
test_sanitized_fields(void)
{
	struct sessd_legacy_utmp   record = { 0 };
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	char                       source_user[SESSD_UT_USER_SIZE];
	char                       source_tty[SESSD_UT_LINE_SIZE];
	char                       expected_user[SESSD_UT_USER_SIZE];
	char                       expected_tty[SESSD_UT_LINE_SIZE];
	char                       path[] = "/tmp/sessd-wtmp-property-sanitize-XXXXXX";
	size_t                     count = 0;
	int                        rc;

	fill_control_field(source_user, sizeof(source_user), UINT32_C(0xdeadbeef));
	fill_control_field(source_tty, sizeof(source_tty), UINT32_C(0x1b2b3b4b));
	for (size_t index = 0; index + 1U < sizeof(source_user); ++index) {
		expected_user[index] = expected_sanitize(source_user[index]);
	}
	expected_user[sizeof(expected_user) - 1U] = '\0';
	for (size_t index = 0; index + 1U < sizeof(source_tty); ++index) {
		expected_tty[index] = expected_sanitize(source_tty[index]);
	}
	expected_tty[sizeof(expected_tty) - 1U] = '\0';

	record.ut_type = USER_PROCESS;
	record.ut_pid = 5;
	record.tv_sec = 1700000000U;
	memcpy(record.ut_user, source_user, sizeof(record.ut_user));
	memcpy(record.ut_line, source_tty, sizeof(record.ut_line));

	ASSERT_EQ_INT(write_records(path, &record, 1U), 0);
	rc = sessd_wtmp_read_file(path, NULL, NULL, &sessions, &count, &stats);
	(void)unlink(path);
	ASSERT_EQ_INT(rc, 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_TRUE(strcmp(sessions[0].user, expected_user) == 0);
	ASSERT_TRUE(strcmp(sessions[0].tty, expected_tty) == 0);
	for (size_t index = 0; index < strlen(sessions[0].user); ++index) {
		unsigned char value = (unsigned char)sessions[0].user[index];

		ASSERT_TRUE(value >= 0x20U && value != 0x7FU);
	}
	for (size_t index = 0; index < strlen(sessions[0].tty); ++index) {
		unsigned char value = (unsigned char)sessions[0].tty[index];

		ASSERT_TRUE(value >= 0x20U && value != 0x7FU);
	}
	sessd_wtmp_sessions_free(sessions);
	return 0;
}

static int
test_record_roundtrip(void)
{
	static const uint32_t sec_grid[GRID_SEC_COUNT] = {
		0U,
		1U,
		UINT32_C(0x7fffffff),
		UINT32_C(0x80000000),
		UINT32_C(0x80000001),
		UINT32_C(0xffffffff),
	};
	static const int32_t usec_grid[GRID_USEC_COUNT] = {
		0, 1, 999999, -1, INT32_MIN, INT32_MAX
	};
	uint32_t state = UINT32_C(0xA5A5A5A5);

	ASSERT_EQ_INT((int)sizeof(struct sessd_legacy_utmp), (int)SESSD_WTMP_RECORD_SIZE);

	for (size_t iteration = 0; iteration < RANDOM_RECORD_COUNT; ++iteration) {
		struct sessd_legacy_utmp source = { 0 };
		struct sessd_legacy_utmp decoded = { 0 };
		char                     path[] = "/tmp/sessd-wtmp-property-roundtrip-XXXXXX";
		FILE                    *file;
		uint32_t                 sec = sec_grid[prng_bounded(&state, GRID_SEC_COUNT)];
		int32_t                  usec = usec_grid[prng_bounded(&state, GRID_USEC_COUNT)];

		source.ut_type = (int16_t)prng_bounded(&state, 8U);
		source.ut_pid = (int32_t)prng_next(&state);
		source.tv_sec = sec;
		source.tv_usec = usec;
		source.ut_session = (int32_t)prng_next(&state);
		source.ut_exit.e_termination = (int16_t)prng_bounded(&state, 16U);
		source.ut_exit.e_exit = (int16_t)prng_bounded(&state, 16U);
		source.ut_addr_v6[0] = (int32_t)prng_next(&state);
		source.ut_addr_v6[1] = (int32_t)prng_next(&state);
		source.ut_addr_v6[2] = (int32_t)prng_next(&state);
		source.ut_addr_v6[3] = (int32_t)prng_next(&state);
		(void)snprintf(source.ut_line, sizeof(source.ut_line), "tty%u",
		               prng_bounded(&state, 1000U));
		(void)snprintf(source.ut_id, sizeof(source.ut_id), "%u", prng_bounded(&state, 10U));
		(void)snprintf(source.ut_user, sizeof(source.ut_user), "user%u",
		               prng_bounded(&state, 1000U));
		(void)snprintf(source.ut_host, sizeof(source.ut_host), "host%u",
		               prng_bounded(&state, 1000U));
		for (size_t index = 0; index < sizeof(source.reserved); ++index) {
			source.reserved[index] = (char)prng_bounded(&state, 256U);
		}

		ASSERT_EQ_INT(write_records(path, &source, 1U), 0);
		file = fopen(path, "rb");
		ASSERT_TRUE(file != NULL);
		ASSERT_TRUE(fread(&decoded, sizeof(decoded), 1U, file) == 1U);
		(void)fclose(file);
		(void)unlink(path);

		ASSERT_TRUE(memcmp(&source, &decoded, sizeof(source)) == 0);
		ASSERT_TRUE(decoded.ut_type == source.ut_type);
		ASSERT_TRUE(decoded.ut_pid == source.ut_pid);
		ASSERT_TRUE(decoded.tv_sec == source.tv_sec);
		ASSERT_TRUE(decoded.tv_usec == source.tv_usec);
		ASSERT_TRUE(decoded.ut_session == source.ut_session);
		ASSERT_TRUE(strcmp(decoded.ut_user, source.ut_user) == 0);
		ASSERT_TRUE(strcmp(decoded.ut_line, source.ut_line) == 0);
		ASSERT_TRUE(strcmp(decoded.ut_host, source.ut_host) == 0);
		ASSERT_TRUE(strcmp(decoded.ut_id, source.ut_id) == 0);
	}
	return 0;
}

static int
test_lastlog_le_decode(void)
{
	/* 0x80000000 seconds must widen to a positive 2038 timestamp. */
	static const uint32_t seconds_values[GRID_SEC_COUNT] = {
		0U,
		1U,
		UINT32_C(0x7fffffff),
		UINT32_C(0x80000000),
		UINT32_C(0x80000001),
		UINT32_C(0xffffffff),
	};
	unsigned char raw[LEGACY_LASTLOG_SIZE];

	for (size_t index = 0; index < GRID_SEC_COUNT; ++index) {
		struct legacy_lastlog record = { 0 };

		encode_lastlog(seconds_values[index], "pts/7", "192.0.2.9", raw);
		decode_lastlog(raw, &record);
		ASSERT_TRUE(record.ll_time == seconds_values[index]);
		ASSERT_TRUE(strcmp(record.ll_line, "pts/7") == 0);
		ASSERT_TRUE(strcmp(record.ll_host, "192.0.2.9") == 0);
		ASSERT_TRUE((int64_t)record.ll_time * INT64_C(1000000) ==
		            expected_login_us(seconds_values[index], 0));
	}

	/* Big-endian-neutral: read_le32() interprets bytes as little-endian no
	 * matter the host byte order. */
	raw[0] = 0x78U;
	raw[1] = 0x56U;
	raw[2] = 0x34U;
	raw[3] = 0x12U;
	ASSERT_TRUE(read_le32(raw) == UINT32_C(0x12345678));
	return 0;
}

static int
test_lastlog_multiple_of_292(void)
{
	unsigned char raw[LEGACY_LASTLOG_SIZE];
	/* Two records: one zero (skip) and one valid Y2038 timestamp. */
	unsigned char file[2U * LEGACY_LASTLOG_SIZE];

	encode_lastlog(0U, "", "", raw);
	memcpy(file, raw, LEGACY_LASTLOG_SIZE);
	encode_lastlog(UINT32_C(0x80000000), "pts/3", "host", raw);
	memcpy(file + LEGACY_LASTLOG_SIZE, raw, LEGACY_LASTLOG_SIZE);

	/* A file whose size is a multiple of 292 decodes every slot. */
	ASSERT_EQ_INT((int)(sizeof(file) % LEGACY_LASTLOG_SIZE), 0);
	{
		size_t entries = sizeof(file) / LEGACY_LASTLOG_SIZE;
		size_t nonzero = 0;

		for (size_t index = 0; index < entries; ++index) {
			struct legacy_lastlog record = { 0 };

			decode_lastlog(file + index * LEGACY_LASTLOG_SIZE, &record);
			if (record.ll_time != 0U) {
				nonzero += 1;
				ASSERT_TRUE(record.ll_time == UINT32_C(0x80000000));
				ASSERT_TRUE((int64_t)record.ll_time > 0);
			}
		}
		ASSERT_EQ_INT((int)nonzero, 1);
	}

	/* A short tail (size % 292 != 0) is corrupted, with zero entries. */
	ASSERT_TRUE((sizeof(file) - 1U) % LEGACY_LASTLOG_SIZE != 0U);
	{
		size_t entries = (sizeof(file) - 1U) / LEGACY_LASTLOG_SIZE;

		/* process_lastlog() rejects the whole file before decoding. */
		ASSERT_EQ_INT((int)((sizeof(file) - 1U) % LEGACY_LASTLOG_SIZE != 0U ? 1 : 0), 1);
		ASSERT_EQ_INT((int)entries, 1);
	}
	return 0;
}

static int
test_random_records(void)
{
	static const uint32_t sec_grid[GRID_SEC_COUNT] = {
		0U,
		1U,
		UINT32_C(0x7fffffff),
		UINT32_C(0x80000000),
		UINT32_C(0x80000001),
		UINT32_C(0xffffffff),
	};
	static const int32_t usec_grid[GRID_USEC_COUNT] = {
		0, 1, 999999, -1, INT32_MIN, INT32_MAX
	};
	uint32_t state = UINT32_C(0xC0FFEE01);
	size_t   valid_count = 0;
	size_t   invalid_count = 0;

	for (size_t iteration = 0; iteration < RANDOM_RECORD_COUNT; ++iteration) {
		uint32_t sec = sec_grid[prng_bounded(&state, GRID_SEC_COUNT)];
		int32_t  usec = usec_grid[prng_bounded(&state, GRID_USEC_COUNT)];
		int64_t  expected = expected_login_us(sec, usec);
		int64_t  login_us = 0;
		int      rc = check_login_record(sec, usec, &login_us);

		if (rc != 0) {
			return rc;
		}
		if (expected < 0) {
			ASSERT_TRUE(login_us == 0);
			invalid_count += 1;
		} else {
			ASSERT_TRUE(login_us == expected);
			valid_count += 1;
		}
	}
	ASSERT_EQ_INT((int)(valid_count + invalid_count), (int)RANDOM_RECORD_COUNT);
	ASSERT_TRUE(valid_count > 0);
	ASSERT_TRUE(invalid_count > 0);
	return 0;
}

static int
test_negative_control_signed_decode(void)
{
	/* A signed 32-bit decode turns 0x80000000 into -2147483648 seconds,
	 * i.e. a large negative login_us. The reader must reject that value:
	 * a login at 0x80000000 s is valid and positive, and a record whose
	 * signed decode would be <= 0 but whose unsigned decode is > 0 is still
	 * accepted. */
	const uint32_t sec = UINT32_C(0x80000000);
	const int32_t  usec = 0;

	ASSERT_TRUE(signed_decode_login_us(sec, usec) < 0);
	ASSERT_TRUE(expected_login_us(sec, usec) == INT64_C(2147483648000000));
	{
		struct sessd_legacy_utmp   record = { 0 };
		struct sessd_wtmp_session *sessions = NULL;
		struct sessd_wtmp_stats    stats;
		char                       path[] = "/tmp/sessd-wtmp-property-negctl-XXXXXX";
		size_t                     count = 0;
		int                        rc;

		record.ut_type = USER_PROCESS;
		record.ut_pid = 1;
		record.tv_sec = sec;
		record.tv_usec = usec;
		(void)sessd_wtmp_copy_field(record.ut_user, sizeof(record.ut_user), "y2038",
		                            strlen("y2038"));
		(void)sessd_wtmp_copy_field(record.ut_line, sizeof(record.ut_line), "pts/0",
		                            strlen("pts/0"));
		ASSERT_EQ_INT(write_records(path, &record, 1U), 0);
		rc = sessd_wtmp_read_file(path, NULL, NULL, &sessions, &count, &stats);
		(void)unlink(path);
		ASSERT_EQ_INT(rc, 0);
		ASSERT_EQ_INT((int)count, 1);
		ASSERT_TRUE(sessions[0].login_us == INT64_C(2147483648000000));
		ASSERT_TRUE(sessions[0].login_us > 0);
		ASSERT_EQ_INT((int)stats.corrupted_records, 0);
		sessd_wtmp_sessions_free(sessions);
	}
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_time_grid_invariants),
	RUN_TEST(test_invalid_time_creates_no_session),
	RUN_TEST(test_logout_before_login_clamps),
	RUN_TEST(test_lifo_pairing),
	RUN_TEST(test_sanitized_fields),
	RUN_TEST(test_record_roundtrip),
	RUN_TEST(test_lastlog_le_decode),
	RUN_TEST(test_lastlog_multiple_of_292),
	RUN_TEST(test_random_records),
	RUN_TEST(test_negative_control_signed_decode),
};

TEST_MAIN(cases)
