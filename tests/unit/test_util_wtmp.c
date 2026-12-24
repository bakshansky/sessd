/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "sessd/util_wtmp.h"

static int  g_malloc_fail_after = -1;
static bool g_ferror_once;

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
void *__wrap_malloc(size_t size);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __real_ prefix.
void *__real_malloc(size_t size);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int __wrap_ferror(FILE *stream);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __real_ prefix.
int __real_ferror(FILE *stream);

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
void *
__wrap_malloc(size_t size)
{
	if (g_malloc_fail_after >= 0) {
		if (g_malloc_fail_after == 0) {
			g_malloc_fail_after = -1;
			return NULL;
		}
		g_malloc_fail_after -= 1;
	}
	return __real_malloc(size);
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int
__wrap_ferror(FILE *stream)
{
	if (g_ferror_once) {
		g_ferror_once = false;
		return 1;
	}
	return __real_ferror(stream);
}

#define USER_PROCESS 7
#define DEAD_PROCESS 8
#define BOOT_TIME 2
#define RUN_LVL 1
#define INIT_PROCESS 5
#define LOGIN_PROCESS 6

static const char *fixture_directory;

struct warning_counts {
	int truncated;
	int oversized;
	int orphan_logout;
	int clock_regression;
	int userless_login;
	int invalid_login_time;
	int btmp_oversized;
	int btmp_userless;
	int btmp_invalid_time;
	int btmp_unsupported;
	int invalid_timeval;
};

static void
count_warning(void *userdata, const struct sessd_wtmp_warning *warning)
{
	struct warning_counts *counts = userdata;

	switch (warning->kind) {
	case SESSD_WTMP_WARN_TRUNCATED:
		counts->truncated += 1;
		break;
	case SESSD_WTMP_WARN_OVERSIZED_LOGIN:
	case SESSD_WTMP_WARN_OVERSIZED_LOGOUT:
		counts->oversized += 1;
		break;
	case SESSD_WTMP_WARN_ORPHAN_LOGOUT:
		counts->orphan_logout += 1;
		break;
	case SESSD_WTMP_WARN_CLOCK_REGRESSION:
		counts->clock_regression += 1;
		break;
	case SESSD_WTMP_WARN_USERLESS_LOGIN:
		counts->userless_login += 1;
		break;
	case SESSD_WTMP_WARN_INVALID_LOGIN_TIME:
		counts->invalid_login_time += 1;
		break;
	case SESSD_WTMP_WARN_INVALID_TIMEVAL:
		counts->invalid_timeval += 1;
		break;
	case SESSD_WTMP_WARN_BTMP_OVERSIZED:
		counts->btmp_oversized += 1;
		break;
	case SESSD_WTMP_WARN_BTMP_USERLESS:
		counts->btmp_userless += 1;
		break;
	case SESSD_WTMP_WARN_BTMP_INVALID_TIME:
		counts->btmp_invalid_time += 1;
		break;
	case SESSD_WTMP_WARN_BTMP_UNSUPPORTED:
		counts->btmp_unsupported += 1;
		break;
	default:
		break;
	}
}

static int
fixture_path(char *out, size_t size, const char *name)
{
	int written = snprintf(out, size, "%s/%s", fixture_directory, name);

	return written < 0 || (size_t)written >= size ? -1 : 0;
}

static int
read_fixture(const char *name, struct sessd_wtmp_session **sessions, size_t *count,
             struct sessd_wtmp_stats *stats, struct warning_counts *warnings)
{
	char path[SESSD_MAX_PATH_LEN];

	if (fixture_path(path, sizeof(path), name) != 0) {
		return -1;
	}
	return sessd_wtmp_read_file(path, count_warning, warnings, sessions, count, stats);
}

static struct sessd_legacy_utmp
record(int16_t type, const char *user, const char *tty, const char *host, int32_t pid, uint32_t sec)
{
	struct sessd_legacy_utmp item = { 0 };

	item.ut_type = type;
	item.ut_pid = pid;
	item.tv_sec = sec;
	(void)sessd_wtmp_copy_field(item.ut_user, sizeof(item.ut_user), user, strlen(user));
	(void)sessd_wtmp_copy_field(item.ut_line, sizeof(item.ut_line), tty, strlen(tty));
	(void)sessd_wtmp_copy_field(item.ut_host, sizeof(item.ut_host), host, strlen(host));
	return item;
}

static int
write_records(char *path, const struct sessd_legacy_utmp *records, size_t count)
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
	if (fwrite(records, sizeof(*records), count, file) != count) {
		(void)fclose(file);
		(void)unlink(path);
		return -1;
	}
	return fclose(file) == 0 ? 0 : -1;
}

static int
write_truncated_tail(char *path, const struct sessd_legacy_utmp *record)
{
	FILE *file;
	char  tail[100] = { 0 };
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
	if (fwrite(record, sizeof(*record), 1U, file) != 1U ||
	    fwrite(tail, 1U, sizeof(tail), file) != sizeof(tail)) {
		(void)fclose(file);
		(void)unlink(path);
		return -1;
	}
	return fclose(file) == 0 ? 0 : -1;
}

static int
create_empty_file(char *path)
{
	int fd = mkstemp(path);

	if (fd < 0) {
		return -1;
	}
	return close(fd) == 0 ? 0 : -1;
}

static int
test_empty(void)
{
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	struct warning_counts      warnings = { 0 };
	size_t                     count = 0;

	ASSERT_EQ_INT(read_fixture("empty.wtmp", &sessions, &count, &stats, &warnings), 0);
	ASSERT_TRUE(sessions == NULL);
	ASSERT_EQ_INT((int)count, 0);
	ASSERT_EQ_INT((int)stats.records_read, 0);
	ASSERT_EQ_INT((int)stats.sessions_paired, 0);
	ASSERT_EQ_INT(warnings.truncated, 0);
	return 0;
}

static int
test_one_login(void)
{
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	struct warning_counts      warnings = { 0 };
	size_t                     count = 0;

	ASSERT_EQ_INT(read_fixture("one_login.wtmp", &sessions, &count, &stats, &warnings), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_TRUE(strcmp(sessions[0].user, "alice") == 0);
	ASSERT_TRUE(strcmp(sessions[0].tty, "pts/0") == 0);
	ASSERT_TRUE(strcmp(sessions[0].host, "192.0.2.1") == 0);
	ASSERT_TRUE(sessions[0].pid == 100);
	ASSERT_TRUE(sessions[0].still_logged_in);
	ASSERT_TRUE(sessions[0].login_us == INT64_C(1705314600000000));
	ASSERT_EQ_INT((int)stats.orphan_logins, 1);
	sessd_wtmp_sessions_free(sessions);
	return 0;
}

static int
test_login_logout(void)
{
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	struct warning_counts      warnings = { 0 };
	size_t                     count = 0;

	ASSERT_EQ_INT(read_fixture("login_logout.wtmp", &sessions, &count, &stats, &warnings), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_TRUE(!sessions[0].still_logged_in);
	ASSERT_TRUE(sessions[0].login_us == INT64_C(1705314600000000));
	ASSERT_TRUE(sessions[0].logout_us == INT64_C(1705318200000000));
	ASSERT_EQ_INT((int)stats.orphan_logins, 0);
	ASSERT_EQ_INT((int)stats.orphan_logouts, 0);
	sessd_wtmp_sessions_free(sessions);
	return 0;
}

static int
test_ten_logins(void)
{
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	struct warning_counts      warnings = { 0 };
	size_t                     count = 0;

	ASSERT_EQ_INT(read_fixture("ten_logins.wtmp", &sessions, &count, &stats, &warnings), 0);
	ASSERT_EQ_INT((int)count, 10);
	ASSERT_EQ_INT((int)stats.records_read, 20);
	ASSERT_EQ_INT((int)stats.sessions_paired, 10);
	ASSERT_EQ_INT((int)stats.orphan_logins, 0);
	ASSERT_EQ_INT((int)stats.corrupted_records, 0);
	sessd_wtmp_sessions_free(sessions);
	return 0;
}

static int
test_truncated(void)
{
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	struct warning_counts      warnings = { 0 };
	size_t                     count = 0;

	ASSERT_EQ_INT(read_fixture("truncated.wtmp", &sessions, &count, &stats, &warnings), 0);
	ASSERT_EQ_INT((int)count, 9);
	ASSERT_EQ_INT((int)stats.records_read, 9);
	ASSERT_EQ_INT((int)stats.corrupted_records, 1);
	ASSERT_EQ_INT(warnings.truncated, 1);
	sessd_wtmp_sessions_free(sessions);
	return 0;
}

static int
test_corrupted(void)
{
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	struct warning_counts      warnings = { 0 };
	size_t                     count = 0;

	ASSERT_EQ_INT(read_fixture("corrupted.wtmp", &sessions, &count, &stats, &warnings), 0);
	ASSERT_EQ_INT((int)count, 9);
	ASSERT_EQ_INT((int)stats.records_read, 10);
	ASSERT_EQ_INT((int)stats.corrupted_records, 1);
	ASSERT_EQ_INT(warnings.oversized, 1);
	sessd_wtmp_sessions_free(sessions);
	return 0;
}

static int
test_clock_backwards(void)
{
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	struct warning_counts      warnings = { 0 };
	size_t                     count = 0;

	ASSERT_EQ_INT(read_fixture("clock_backwards.wtmp", &sessions, &count, &stats, &warnings),
	              0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_TRUE(!sessions[0].still_logged_in);
	ASSERT_TRUE(sessions[0].logout_us == sessions[0].login_us);
	ASSERT_EQ_INT((int)stats.clock_regressions, 1);
	ASSERT_EQ_INT(warnings.clock_regression, 1);
	sessd_wtmp_sessions_free(sessions);
	return 0;
}

static int
test_clock_backwards_pairing(void)
{
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	struct warning_counts      warnings = { 0 };
	size_t                     count = 0;

	ASSERT_EQ_INT(
		read_fixture("clock_backwards_pairing.wtmp", &sessions, &count, &stats, &warnings),
		0);
	ASSERT_EQ_INT((int)count, 2);
	/* Out-of-order logout timestamps must not swap the sessions: alpha keeps
	 * its later logout, bravo's earlier one is clamped to bravo's login. */
	ASSERT_TRUE(strcmp(sessions[0].user, "alpha") == 0);
	ASSERT_TRUE(sessions[0].pid == 500);
	ASSERT_TRUE(sessions[0].logout_us == INT64_C(1705321800000000));
	ASSERT_TRUE(strcmp(sessions[1].user, "bravo") == 0);
	ASSERT_TRUE(sessions[1].pid == 600);
	ASSERT_TRUE(sessions[1].login_us == INT64_C(1705318200000000));
	ASSERT_TRUE(sessions[1].logout_us == sessions[1].login_us);
	ASSERT_EQ_INT((int)stats.clock_regressions, 1);
	ASSERT_EQ_INT(warnings.clock_regression, 1);
	sessd_wtmp_sessions_free(sessions);
	return 0;
}

static int
test_ignored_record_types(void)
{
	struct sessd_legacy_utmp records[] = {
		record(USER_PROCESS, "alice", "pts/0", "host", 100, 1705314600),
		record(BOOT_TIME, "reboot", "~", "", 0, 1705314700),
		record(RUN_LVL, "runlevel", "~", "", 0, 1705314800),
		record(INIT_PROCESS, "init", "~", "", 0, 1705314900),
		record(LOGIN_PROCESS, "LOGIN", "tty1", "", 0, 1705315000),
		record(DEAD_PROCESS, "alice", "pts/0", "host", 100, 1705315100),
	};
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	struct warning_counts      warnings = { 0 };
	char                       path[] = "/tmp/sessd-util-wtmp-types-XXXXXX";
	size_t                     count = 0;

	ASSERT_EQ_INT(write_records(path, records, SESSD_ARRAY_SIZE(records)), 0);
	ASSERT_EQ_INT(
		sessd_wtmp_read_file(path, count_warning, &warnings, &sessions, &count, &stats), 0);
	(void)unlink(path);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_EQ_INT((int)stats.records_read, 6);
	ASSERT_EQ_INT((int)stats.corrupted_records, 0);
	ASSERT_TRUE(!sessions[0].still_logged_in);
	ASSERT_TRUE(sessions[0].logout_us == INT64_C(1705315100000000));
	sessd_wtmp_sessions_free(sessions);
	return 0;
}

static int
test_orphan_logout(void)
{
	struct sessd_legacy_utmp records[] = {
		record(DEAD_PROCESS, "ghost", "tty9", "", 900, 1705314600),
	};
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	struct warning_counts      warnings = { 0 };
	char                       path[] = "/tmp/sessd-util-wtmp-orphan-XXXXXX";
	size_t                     count = 0;

	ASSERT_EQ_INT(write_records(path, records, SESSD_ARRAY_SIZE(records)), 0);
	ASSERT_EQ_INT(
		sessd_wtmp_read_file(path, count_warning, &warnings, &sessions, &count, &stats), 0);
	(void)unlink(path);
	ASSERT_EQ_INT((int)count, 0);
	ASSERT_EQ_INT((int)stats.orphan_logouts, 1);
	ASSERT_EQ_INT(warnings.orphan_logout, 1);
	sessd_wtmp_sessions_free(sessions);
	return 0;
}

static int
test_same_tty_pairing(void)
{
	struct sessd_legacy_utmp records[] = {
		record(USER_PROCESS, "same", "pts/9", "", 111, 1700000400),
		record(USER_PROCESS, "same", "pts/9", "", 222, 1700000401),
		record(DEAD_PROCESS, "same", "pts/9", "", 111, 1700000402),
		record(DEAD_PROCESS, "same", "pts/9", "", 222, 1700000403),
	};
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	struct warning_counts      warnings = { 0 };
	char                       path[] = "/tmp/sessd-util-wtmp-same-XXXXXX";
	size_t                     count = 0;

	ASSERT_EQ_INT(write_records(path, records, SESSD_ARRAY_SIZE(records)), 0);
	ASSERT_EQ_INT(
		sessd_wtmp_read_file(path, count_warning, &warnings, &sessions, &count, &stats), 0);
	(void)unlink(path);
	ASSERT_EQ_INT((int)count, 2);
	ASSERT_TRUE(sessions[0].pid == 111);
	ASSERT_TRUE(sessions[0].logout_us == INT64_C(1700000402000000));
	ASSERT_TRUE(sessions[1].pid == 222);
	ASSERT_TRUE(sessions[1].logout_us == INT64_C(1700000403000000));
	sessd_wtmp_sessions_free(sessions);
	return 0;
}

static int
test_missing_file(void)
{
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	char                       path[SESSD_MAX_PATH_LEN];

	ASSERT_EQ_INT(fixture_path(path, sizeof(path), "does-not-exist.wtmp"), 0);
	ASSERT_EQ_INT(sessd_wtmp_read_file(path, NULL, NULL, &sessions, &(size_t){ 0 }, &stats),
	              -ENOENT);
	return 0;
}

static int
test_warning_text(void)
{
	struct sessd_wtmp_warning warning = {
		.kind = SESSD_WTMP_WARN_ORPHAN_LOGOUT,
		.path = "/tmp/wtmp",
		.user = "ghost",
		.tty = "tty9",
		.pid = 900,
	};
	char text[256];

	sessd_wtmp_warning_format(&warning, text, sizeof(text));
	ASSERT_TRUE(strstr(text, "logout without matching login") != NULL);
	ASSERT_TRUE(strstr(text, "user=ghost") != NULL);
	ASSERT_TRUE(strstr(text, "tty=tty9") != NULL);
	warning.kind = SESSD_WTMP_WARN_TRUNCATED;
	sessd_wtmp_warning_format(&warning, text, sizeof(text));
	ASSERT_TRUE(strstr(text, "truncated record at end of /tmp/wtmp") != NULL);
	return 0;
}

static int
test_copy_field_bounds(void)
{
	char destination[4];

	ASSERT_EQ_INT(sessd_wtmp_copy_field(destination, sizeof(destination), "abc", 3U), 0);
	ASSERT_TRUE(strcmp(destination, "abc") == 0);
	ASSERT_EQ_INT(sessd_wtmp_copy_field(destination, sizeof(destination), "abc", SIZE_MAX),
	              -EINVAL);
	ASSERT_EQ_INT(sessd_wtmp_copy_field(destination, sizeof(destination), "abcd", 4U), -EINVAL);
	ASSERT_EQ_INT(sessd_wtmp_copy_field(destination, sizeof(destination), "abc\0x", 5U), 0);
	ASSERT_TRUE(strcmp(destination, "abc") == 0);
	{
		char overlap[8] = "abcdef";

		ASSERT_EQ_INT(sessd_wtmp_copy_field(overlap + 1, sizeof(overlap) - 1U, overlap, 6U),
		              0);
		ASSERT_TRUE(strcmp(overlap + 1, "abcdef") == 0);
	}
	ASSERT_EQ_INT(sessd_wtmp_copy_field(NULL, sizeof(destination), "a", 1U), -EINVAL);
	ASSERT_EQ_INT(sessd_wtmp_copy_field(destination, sizeof(destination), NULL, 1U), -EINVAL);
	ASSERT_EQ_INT(sessd_wtmp_copy_field(destination, 0U, "a", 1U), -EINVAL);
	return 0;
}

static int
test_copy_field_unterminated_source(void)
{
	char source[8];
	char destination[16];

	for (size_t index = 0; index < sizeof(source); ++index) {
		source[index] = 'x';
	}
	ASSERT_EQ_INT(
		sessd_wtmp_copy_field(destination, sizeof(destination), source, sizeof(source)), 0);
	ASSERT_EQ_INT((int)strlen(destination), (int)sizeof(source));
	ASSERT_TRUE(strcmp(destination, "xxxxxxxx") == 0);
	ASSERT_EQ_INT(sessd_wtmp_copy_field(destination, sizeof(source), source, sizeof(source)),
	              -EINVAL);
	return 0;
}

static int
test_read_fault_paths(void)
{
	struct sessd_legacy_utmp item =
		record(USER_PROCESS, "alice", "pts/0", "host", 1, 1700000000);
	struct sessd_wtmp_session      *sessions = NULL;
	struct sessd_wtmp_failure      *failures = NULL;
	struct sessd_wtmp_stats         stats;
	struct sessd_wtmp_failure_stats failure_stats;
	struct warning_counts           warnings = { 0 };
	char                            empty_wtmp[] = "/tmp/sessd-wtmp-empty-XXXXXX";
	char                            empty_btmp[] = "/tmp/sessd-btmp-empty-XXXXXX";
	char                            truncated_wtmp[] = "/tmp/sessd-wtmp-partial-XXXXXX";
	char                            truncated_btmp[] = "/tmp/sessd-btmp-partial-XXXXXX";
	size_t                          count = 0;

	ASSERT_EQ_INT(create_empty_file(empty_wtmp), 0);
	g_ferror_once = true;
	ASSERT_EQ_INT(sessd_wtmp_read_file(empty_wtmp, count_warning, &warnings, &sessions, &count,
	                                   &stats),
	              -EIO);
	ASSERT_TRUE(sessions == NULL);
	ASSERT_EQ_INT((int)count, 0);
	ASSERT_EQ_INT(unlink(empty_wtmp), 0);

	ASSERT_EQ_INT(create_empty_file(empty_btmp), 0);
	g_ferror_once = true;
	ASSERT_EQ_INT(sessd_wtmp_read_btmp_file(empty_btmp, count_warning, &warnings, &failures,
	                                        &count, &failure_stats),
	              -EIO);
	ASSERT_TRUE(failures == NULL);
	ASSERT_EQ_INT((int)count, 0);
	ASSERT_EQ_INT(unlink(empty_btmp), 0);

	ASSERT_EQ_INT(write_truncated_tail(truncated_wtmp, &item), 0);
	g_ferror_once = true;
	ASSERT_EQ_INT(sessd_wtmp_read_file(truncated_wtmp, count_warning, &warnings, &sessions,
	                                   &count, &stats),
	              -EIO);
	ASSERT_TRUE(sessions == NULL);
	ASSERT_EQ_INT(unlink(truncated_wtmp), 0);

	ASSERT_EQ_INT(write_truncated_tail(truncated_btmp, &item), 0);
	g_ferror_once = true;
	ASSERT_EQ_INT(sessd_wtmp_read_btmp_file(truncated_btmp, count_warning, &warnings, &failures,
	                                        &count, &failure_stats),
	              -EIO);
	ASSERT_TRUE(failures == NULL);
	ASSERT_EQ_INT(unlink(truncated_btmp), 0);
	return 0;
}

static int
test_grow_store_allocation_failure(void)
{
	struct sessd_legacy_utmp   records[17];
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	struct warning_counts      warnings = { 0 };
	char                       path[] = "/tmp/sessd-wtmp-grow-XXXXXX";
	size_t                     count = 0;

	for (size_t index = 0; index < SESSD_ARRAY_SIZE(records); ++index) {
		records[index] = record(USER_PROCESS, "alice", "pts/0", "host", (int32_t)index + 1,
		                        (uint32_t)(1700000000 + index));
	}
	ASSERT_EQ_INT(write_records(path, records, SESSD_ARRAY_SIZE(records)), 0);

	for (int fail_after = 0; fail_after <= 3; ++fail_after) {
		g_malloc_fail_after = fail_after;
		ASSERT_EQ_INT(sessd_wtmp_read_file(path, count_warning, &warnings, &sessions,
		                                   &count, &stats),
		              -ENOMEM);
		ASSERT_TRUE(sessions == NULL);
		ASSERT_EQ_INT((int)count, 0);
		g_malloc_fail_after = -1;
	}

	ASSERT_EQ_INT(
		sessd_wtmp_read_file(path, count_warning, &warnings, &sessions, &count, &stats), 0);
	ASSERT_EQ_INT((int)count, (int)SESSD_ARRAY_SIZE(records));
	sessd_wtmp_sessions_free(sessions);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_login_userless_invalid_time(void)
{
	struct sessd_legacy_utmp records[] = {
		record(USER_PROCESS, "", "pts/0", "host", 1, 1700000000),
		record(USER_PROCESS, "zero", "pts/1", "host", 2, 0),
		record(USER_PROCESS, "ok", "pts/2", "host", 3, 1700000000),
	};
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	struct warning_counts      warnings = { 0 };
	char                       path[] = "/tmp/sessd-wtmp-login-XXXXXX";
	size_t                     count = 0;

	ASSERT_EQ_INT(write_records(path, records, SESSD_ARRAY_SIZE(records)), 0);
	ASSERT_EQ_INT(
		sessd_wtmp_read_file(path, count_warning, &warnings, &sessions, &count, &stats), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_EQ_INT((int)stats.records_read, 3);
	ASSERT_EQ_INT((int)stats.corrupted_records, 2);
	ASSERT_EQ_INT(warnings.userless_login, 1);
	ASSERT_EQ_INT(warnings.invalid_login_time, 1);
	sessd_wtmp_sessions_free(sessions);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_logout_pid_and_user_mismatch(void)
{
	struct sessd_legacy_utmp records[] = {
		record(USER_PROCESS, "alice", "pts/0", "host", 100, 1700000000),
		record(DEAD_PROCESS, "alice", "pts/0", "host", 200, 1700000010),
		record(DEAD_PROCESS, "bob", "pts/0", "host", 100, 1700000020),
	};
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	struct warning_counts      warnings = { 0 };
	char                       path[] = "/tmp/sessd-wtmp-logout-XXXXXX";
	size_t                     count = 0;

	ASSERT_EQ_INT(write_records(path, records, SESSD_ARRAY_SIZE(records)), 0);
	ASSERT_EQ_INT(
		sessd_wtmp_read_file(path, count_warning, &warnings, &sessions, &count, &stats), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_EQ_INT((int)stats.orphan_logouts, 2);
	ASSERT_EQ_INT((int)stats.orphan_logins, 1);
	ASSERT_EQ_INT(warnings.orphan_logout, 2);
	ASSERT_TRUE(sessions[0].still_logged_in);
	sessd_wtmp_sessions_free(sessions);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_btmp_edge_records(void)
{
	struct sessd_legacy_utmp records[] = {
		record(USER_PROCESS, "alice", "pts/0", "host", 1, 1700000000),
		record(DEAD_PROCESS, "dead", "pts/1", "host", 2, 1700000001),
		record(USER_PROCESS, "big", "pts/2", "host", 3, 1700000002),
		record(USER_PROCESS, "", "pts/3", "host", 4, 1700000003),
		record(USER_PROCESS, "zero", "pts/4", "host", 5, 0),
	};
	struct sessd_wtmp_failure      *failures = NULL;
	struct sessd_wtmp_failure_stats stats;
	struct warning_counts           warnings = { 0 };
	char                            path[] = "/tmp/sessd-wtmp-btmp-XXXXXX";
	size_t                          count = 0;

	memset(records[2].ut_host, 'h', sizeof(records[2].ut_host));
	ASSERT_EQ_INT(write_records(path, records, SESSD_ARRAY_SIZE(records)), 0);
	ASSERT_EQ_INT(sessd_wtmp_read_btmp_file(path, count_warning, &warnings, &failures, &count,
	                                        &stats),
	              0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_EQ_INT((int)stats.records_read, 5);
	ASSERT_EQ_INT((int)stats.corrupted_records, 4);
	ASSERT_EQ_INT((int)stats.failures, 1);
	ASSERT_EQ_INT(warnings.btmp_unsupported, 1);
	ASSERT_EQ_INT(warnings.btmp_oversized, 1);
	ASSERT_EQ_INT(warnings.btmp_userless, 1);
	ASSERT_EQ_INT(warnings.btmp_invalid_time, 1);
	sessd_wtmp_failures_free(failures);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_btmp_truncated(void)
{
	struct sessd_legacy_utmp item =
		record(USER_PROCESS, "alice", "pts/0", "host", 1, 1700000000);
	struct sessd_wtmp_failure      *failures = NULL;
	struct sessd_wtmp_failure_stats stats;
	struct warning_counts           warnings = { 0 };
	char                            path[] = "/tmp/sessd-wtmp-btmp-trunc-XXXXXX";
	size_t                          count = 0;

	ASSERT_EQ_INT(write_truncated_tail(path, &item), 0);
	ASSERT_EQ_INT(sessd_wtmp_read_btmp_file(path, count_warning, &warnings, &failures, &count,
	                                        &stats),
	              0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_EQ_INT((int)stats.records_read, 1);
	ASSERT_EQ_INT((int)stats.corrupted_records, 1);
	ASSERT_EQ_INT(warnings.truncated, 1);
	sessd_wtmp_failures_free(failures);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_login_oversized_host(void)
{
	struct sessd_legacy_utmp records[] = {
		record(USER_PROCESS, "alice", "pts/0", "host", 1, 1700000000),
	};
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	struct warning_counts      warnings = { 0 };
	char                       path[] = "/tmp/sessd-wtmp-oversized-XXXXXX";
	size_t                     count = 0;

	memset(records[0].ut_host, 'h', sizeof(records[0].ut_host));
	ASSERT_EQ_INT(write_records(path, records, SESSD_ARRAY_SIZE(records)), 0);
	ASSERT_EQ_INT(
		sessd_wtmp_read_file(path, count_warning, &warnings, &sessions, &count, &stats), 0);
	ASSERT_EQ_INT((int)count, 0);
	ASSERT_EQ_INT((int)stats.corrupted_records, 1);
	ASSERT_EQ_INT(warnings.oversized, 1);
	sessd_wtmp_sessions_free(sessions);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_logout_tty_mismatch(void)
{
	struct sessd_legacy_utmp records[] = {
		record(USER_PROCESS, "alice", "pts/0", "host", 100, 1700000000),
		record(DEAD_PROCESS, "alice", "pts/1", "host", 100, 1700000010),
	};
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	struct warning_counts      warnings = { 0 };
	char                       path[] = "/tmp/sessd-wtmp-tty-mismatch-XXXXXX";
	size_t                     count = 0;

	ASSERT_EQ_INT(write_records(path, records, SESSD_ARRAY_SIZE(records)), 0);
	ASSERT_EQ_INT(
		sessd_wtmp_read_file(path, count_warning, &warnings, &sessions, &count, &stats), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_EQ_INT((int)stats.orphan_logouts, 1);
	ASSERT_EQ_INT(warnings.orphan_logout, 1);
	sessd_wtmp_sessions_free(sessions);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_second_logout_matches_closed_session(void)
{
	struct sessd_legacy_utmp records[] = {
		record(USER_PROCESS, "alice", "pts/0", "host", 100, 1700000000),
		record(DEAD_PROCESS, "alice", "pts/0", "host", 100, 1700000010),
		record(DEAD_PROCESS, "alice", "pts/0", "host", 100, 1700000020),
	};
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	struct warning_counts      warnings = { 0 };
	char                       path[] = "/tmp/sessd-wtmp-second-logout-XXXXXX";
	size_t                     count = 0;

	ASSERT_EQ_INT(write_records(path, records, SESSD_ARRAY_SIZE(records)), 0);
	ASSERT_EQ_INT(
		sessd_wtmp_read_file(path, count_warning, &warnings, &sessions, &count, &stats), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_TRUE(!sessions[0].still_logged_in);
	ASSERT_EQ_INT((int)stats.orphan_logouts, 1);
	ASSERT_EQ_INT(warnings.orphan_logout, 1);
	sessd_wtmp_sessions_free(sessions);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_make_name_too_long(void)
{
	char name[4];

	ASSERT_EQ_INT(
		sessd_wtmp_make_name("wtmp:", "alice", 1700000000, "pts/0", 1, name, sizeof(name)),
		-ENAMETOOLONG);
	ASSERT_TRUE(name[0] == '\0');
	ASSERT_EQ_INT(sessd_wtmp_make_name(NULL, "alice", 1, "pts/0", 1, name, sizeof(name)),
	              -EINVAL);
	ASSERT_EQ_INT(sessd_wtmp_make_name("wtmp:", "alice", 1, "pts/0", 1, NULL, sizeof(name)),
	              -EINVAL);
	ASSERT_EQ_INT(sessd_wtmp_make_name("wtmp:", "alice", 1, "pts/0", 1, name, 0U), -EINVAL);
	{
		char null_name[64];

		ASSERT_EQ_INT(sessd_wtmp_make_name("wtmp:", NULL, 1, NULL, 1, null_name,
		                                   sizeof(null_name)),
		              0);
		ASSERT_TRUE(strcmp(null_name, "wtmp::1::1") == 0);
	}
	return 0;
}

static int
test_warning_format_all_kinds(void)
{
	static const enum sessd_wtmp_warning_kind kinds[] = {
		SESSD_WTMP_WARN_TRUNCATED,          SESSD_WTMP_WARN_OVERSIZED_LOGIN,
		SESSD_WTMP_WARN_OVERSIZED_LOGOUT,   SESSD_WTMP_WARN_USERLESS_LOGIN,
		SESSD_WTMP_WARN_INVALID_LOGIN_TIME, SESSD_WTMP_WARN_INVALID_TIMEVAL,
		SESSD_WTMP_WARN_ORPHAN_LOGOUT,      SESSD_WTMP_WARN_CLOCK_REGRESSION,
		SESSD_WTMP_WARN_BTMP_OVERSIZED,     SESSD_WTMP_WARN_BTMP_USERLESS,
		SESSD_WTMP_WARN_BTMP_INVALID_TIME,  SESSD_WTMP_WARN_BTMP_UNSUPPORTED,
	};
	struct sessd_wtmp_warning warning = {
		.path = "/tmp/wtmp",
		.user = "alice",
		.tty = "pts/0",
		.pid = 7,
	};
	char text[256];

	for (size_t index = 0; index < SESSD_ARRAY_SIZE(kinds); ++index) {
		warning.kind = kinds[index];
		text[0] = '\0';
		sessd_wtmp_warning_format(&warning, text, sizeof(text));
		ASSERT_TRUE(text[0] != '\0');
	}
	warning.kind = (enum sessd_wtmp_warning_kind)999;
	sessd_wtmp_warning_format(&warning, text, sizeof(text));
	ASSERT_TRUE(strcmp(text, "unknown wtmp warning") == 0);
	sessd_wtmp_warning_format(NULL, text, sizeof(text));
	sessd_wtmp_warning_format(&warning, NULL, sizeof(text));
	sessd_wtmp_warning_format(&warning, text, 0U);
	return 0;
}

static int
test_many_sessions(void)
{
	struct sessd_legacy_utmp   records[20];
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	struct warning_counts      warnings = { 0 };
	char                       path[] = "/tmp/sessd-wtmp-many-XXXXXX";
	size_t                     count = 0;

	for (size_t index = 0; index < SESSD_ARRAY_SIZE(records); ++index) {
		char user[16];
		char tty[16];

		(void)snprintf(user, sizeof(user), "user%zu", index);
		(void)snprintf(tty, sizeof(tty), "pts/%zu", index);
		records[index] = record(USER_PROCESS, user, tty, "host", (int32_t)index + 1,
		                        (uint32_t)(1700000000 + index));
	}
	ASSERT_EQ_INT(write_records(path, records, SESSD_ARRAY_SIZE(records)), 0);
	ASSERT_EQ_INT(
		sessd_wtmp_read_file(path, count_warning, &warnings, &sessions, &count, &stats), 0);
	ASSERT_EQ_INT((int)count, 20);
	ASSERT_EQ_INT((int)stats.sessions_paired, 20);
	sessd_wtmp_sessions_free(sessions);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_btmp_many_failures(void)
{
	struct sessd_legacy_utmp        records[20];
	struct sessd_wtmp_failure      *failures = NULL;
	struct sessd_wtmp_failure_stats stats;
	struct warning_counts           warnings = { 0 };
	char                            path[] = "/tmp/sessd-wtmp-btmp-many-XXXXXX";
	size_t                          count = 0;

	for (size_t index = 0; index < SESSD_ARRAY_SIZE(records); ++index) {
		char user[16];

		(void)snprintf(user, sizeof(user), "user%zu", index);
		records[index] = record(USER_PROCESS, user, "pts/0", "host", (int32_t)index + 1,
		                        (uint32_t)(1700000000 + index));
	}
	ASSERT_EQ_INT(write_records(path, records, SESSD_ARRAY_SIZE(records)), 0);
	ASSERT_EQ_INT(sessd_wtmp_read_btmp_file(path, count_warning, &warnings, &failures, &count,
	                                        &stats),
	              0);
	ASSERT_EQ_INT((int)count, 20);
	ASSERT_EQ_INT((int)stats.failures, 20);
	sessd_wtmp_failures_free(failures);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_warning_format_null_fields(void)
{
	struct sessd_wtmp_warning warning = {
		.kind = SESSD_WTMP_WARN_TRUNCATED,
		.path = NULL,
		.user = NULL,
		.tty = NULL,
		.pid = 0,
	};
	char text[256];

	sessd_wtmp_warning_format(&warning, text, sizeof(text));
	ASSERT_TRUE(strstr(text, "end of") != NULL);
	warning.kind = SESSD_WTMP_WARN_ORPHAN_LOGOUT;
	sessd_wtmp_warning_format(&warning, text, sizeof(text));
	ASSERT_TRUE(strstr(text, "user= tty=") != NULL);
	warning.kind = SESSD_WTMP_WARN_CLOCK_REGRESSION;
	sessd_wtmp_warning_format(&warning, text, sizeof(text));
	ASSERT_TRUE(strstr(text, "for  on ") != NULL);
	return 0;
}

static int
append_partial_tail(char *path)
{
	char  tail[100] = { 0 };
	FILE *file = fopen(path, "ab");

	if (file == NULL) {
		return -1;
	}
	if (fwrite(tail, 1U, sizeof(tail), file) != sizeof(tail)) {
		(void)fclose(file);
		return -1;
	}
	return fclose(file) == 0 ? 0 : -1;
}

static int
test_warn_callback_null(void)
{
	struct sessd_legacy_utmp wtmp_records[] = {
		record(USER_PROCESS, "", "pts/0", "host", 1, 1700000000),
		record(USER_PROCESS, "zero", "pts/1", "host", 2, 0),
		record(USER_PROCESS, "big", "pts/2", "host", 3, 1700000000),
		record(USER_PROCESS, "alice", "pts/3", "host", 4, 1700000100),
		record(DEAD_PROCESS, "alice", "pts/3", "host", 4, 1700000090),
		record(DEAD_PROCESS, "bob", "pts/4", "host", 5, 1700000100),
	};
	struct sessd_legacy_utmp btmp_records[] = {
		record(DEAD_PROCESS, "dead", "pts/0", "host", 1, 1700000000),
		record(USER_PROCESS, "", "pts/1", "host", 2, 1700000000),
		record(USER_PROCESS, "zero", "pts/2", "host", 3, 0),
		record(USER_PROCESS, "big", "pts/3", "host", 4, 1700000000),
	};
	struct sessd_wtmp_session      *sessions = NULL;
	struct sessd_wtmp_failure      *failures = NULL;
	struct sessd_wtmp_stats         stats;
	struct sessd_wtmp_failure_stats failure_stats;
	char                            wtmp_path[] = "/tmp/sessd-wtmp-nowarn-XXXXXX";
	char                            btmp_path[] = "/tmp/sessd-btmp-nowarn-XXXXXX";
	size_t                          count = 0;

	memset(wtmp_records[2].ut_host, 'h', sizeof(wtmp_records[2].ut_host));
	ASSERT_EQ_INT(write_records(wtmp_path, wtmp_records, SESSD_ARRAY_SIZE(wtmp_records)), 0);
	ASSERT_EQ_INT(append_partial_tail(wtmp_path), 0);
	ASSERT_EQ_INT(sessd_wtmp_read_file(wtmp_path, NULL, NULL, &sessions, &count, &stats), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_EQ_INT((int)stats.corrupted_records, 4);
	sessd_wtmp_sessions_free(sessions);
	ASSERT_EQ_INT(unlink(wtmp_path), 0);

	memset(btmp_records[3].ut_host, 'h', sizeof(btmp_records[3].ut_host));
	ASSERT_EQ_INT(write_records(btmp_path, btmp_records, SESSD_ARRAY_SIZE(btmp_records)), 0);
	ASSERT_EQ_INT(append_partial_tail(btmp_path), 0);
	ASSERT_EQ_INT(
		sessd_wtmp_read_btmp_file(btmp_path, NULL, NULL, &failures, &count, &failure_stats),
		0);
	ASSERT_EQ_INT((int)count, 0);
	ASSERT_EQ_INT((int)failure_stats.corrupted_records, 5);
	sessd_wtmp_failures_free(failures);
	ASSERT_EQ_INT(unlink(btmp_path), 0);
	return 0;
}

static int
test_logout_pid_zero_wildcard(void)
{
	struct sessd_legacy_utmp records[] = {
		record(USER_PROCESS, "alice", "pts/0", "host", 42, 1700000000),
		record(DEAD_PROCESS, "alice", "pts/0", "host", 0, 1700000010),
	};
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	struct warning_counts      warnings = { 0 };
	char                       path[] = "/tmp/sessd-wtmp-pid-zero-XXXXXX";
	size_t                     count = 0;

	ASSERT_EQ_INT(write_records(path, records, SESSD_ARRAY_SIZE(records)), 0);
	ASSERT_EQ_INT(
		sessd_wtmp_read_file(path, count_warning, &warnings, &sessions, &count, &stats), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_TRUE(!sessions[0].still_logged_in);
	ASSERT_EQ_INT((int)stats.orphan_logouts, 0);
	sessd_wtmp_sessions_free(sessions);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_read_null_arguments(void)
{
	struct sessd_wtmp_session      *sessions = NULL;
	struct sessd_wtmp_failure      *failures = NULL;
	struct sessd_wtmp_stats         stats;
	struct sessd_wtmp_failure_stats failure_stats;
	size_t                          count = 0;

	ASSERT_EQ_INT(sessd_wtmp_read_file(NULL, NULL, NULL, &sessions, &count, &stats), -EINVAL);
	ASSERT_EQ_INT(sessd_wtmp_read_file("/dev/null", NULL, NULL, NULL, &count, &stats), -EINVAL);
	ASSERT_EQ_INT(sessd_wtmp_read_file("/dev/null", NULL, NULL, &sessions, NULL, &stats),
	              -EINVAL);
	ASSERT_EQ_INT(sessd_wtmp_read_file("/dev/null", NULL, NULL, &sessions, &count, NULL),
	              -EINVAL);
	ASSERT_EQ_INT(
		sessd_wtmp_read_btmp_file(NULL, NULL, NULL, &failures, &count, &failure_stats),
		-EINVAL);
	ASSERT_EQ_INT(
		sessd_wtmp_read_btmp_file("/dev/null", NULL, NULL, NULL, &count, &failure_stats),
		-EINVAL);
	ASSERT_EQ_INT(
		sessd_wtmp_read_btmp_file("/dev/null", NULL, NULL, &failures, NULL, &failure_stats),
		-EINVAL);
	ASSERT_EQ_INT(sessd_wtmp_read_btmp_file("/dev/null", NULL, NULL, &failures, &count, NULL),
	              -EINVAL);
	return 0;
}

/* A post-2038 32-bit timestamp must widen to 2038, not 1901. Treating tv_sec
 * as signed sign-extends 0x80000000 and silently moves the login 137 years
 * into the past. */
static int
test_y2038_timestamp(void)
{
	struct sessd_legacy_utmp records[] = {
		record(USER_PROCESS, "alice", "pts/0", "host", 1, UINT32_C(0x80000000)),
		record(DEAD_PROCESS, "alice", "pts/0", "host", 1, UINT32_C(0x80000001)),
	};
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	struct warning_counts      warnings = { 0 };
	char                       path[] = "/tmp/sessd-wtmp-y2038-XXXXXX";
	size_t                     count = 0;

	ASSERT_EQ_INT(write_records(path, records, SESSD_ARRAY_SIZE(records)), 0);
	ASSERT_EQ_INT(
		sessd_wtmp_read_file(path, count_warning, &warnings, &sessions, &count, &stats), 0);
	ASSERT_EQ_INT((int)count, 1);
	/* 0x80000000 seconds == 2038-01-19T03:14:08Z == 2147483648 s, not -1901. */
	ASSERT_TRUE(sessions[0].login_us == INT64_C(2147483648000000));
	ASSERT_TRUE(sessions[0].logout_us == INT64_C(2147483649000000));
	ASSERT_EQ_INT((int)stats.clock_regressions, 0);
	sessd_wtmp_sessions_free(sessions);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

/* ESC/C0 bytes must be neutralized while copying legacy fields, or a forged
 * wtmp host could inject terminal escapes into every client that prints it. */
static int
test_copy_field_sanitizes_controls(void)
{
	char source[8] = { 'a', '\x1b', '[', '3', '1', 'm', '\x7f', '\0' };
	char destination[16];

	ASSERT_EQ_INT(
		sessd_wtmp_copy_field(destination, sizeof(destination), source, sizeof(source)), 0);
	ASSERT_TRUE(strcmp(destination, "a?[31m?") == 0);
	ASSERT_TRUE(strchr(destination, '\x1b') == NULL);
	ASSERT_TRUE(strchr(destination, '\x7f') == NULL);
	return 0;
}

/* A ':' in user or tty must not let two distinct records produce the same
 * UUIDv5 identity name. */
static int
test_make_name_escapes_colon(void)
{
	char a[512];
	char b[512];

	ASSERT_EQ_INT(sessd_wtmp_make_name("wtmp:", "alice:x", 1705314600000000, "pts/0", 100, a,
	                                   sizeof(a)),
	              0);
	ASSERT_EQ_INT(sessd_wtmp_make_name("wtmp:", "alice", 1705314600000000,
	                                   "x:1705314600000000:pts/0", 100, b, sizeof(b)),
	              0);
	ASSERT_TRUE(strcmp(a, b) != 0);
	ASSERT_EQ_INT(sessd_wtmp_make_name("btmp:", "alice", 1705314600000000, "x\\x3ay", 100, a,
	                                   sizeof(a)),
	              0);
	ASSERT_TRUE(strcmp(a, "btmp:alice:1705314600000000:x\\x3ay:100") == 0);
	return 0;
}

static int
test_legacy_time_us_rejects_bad_usec(void)
{
	int64_t timestamp_us = 0;

	ASSERT_EQ_INT(sessd_wtmp_legacy_time_us(1705314600U, 0, &timestamp_us), 0);
	ASSERT_TRUE(timestamp_us == INT64_C(1705314600000000));
	ASSERT_EQ_INT(sessd_wtmp_legacy_time_us(1705314600U, 999999, &timestamp_us), 0);
	ASSERT_TRUE(timestamp_us == INT64_C(1705314600999999));
	ASSERT_EQ_INT(sessd_wtmp_legacy_time_us(1705314600U, -1, &timestamp_us), -EINVAL);
	ASSERT_EQ_INT(sessd_wtmp_legacy_time_us(1705314600U, 1000000, &timestamp_us), -EINVAL);
	ASSERT_EQ_INT(sessd_wtmp_legacy_time_us(0U, 0, &timestamp_us), -EINVAL);
	return 0;
}

/* Invalid tv_usec must not silently shift a login time. */
static int
test_wtmp_bad_usec(void)
{
	struct sessd_legacy_utmp   records[3] = { { 0 }, { 0 }, { 0 } };
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	struct warning_counts      warnings = { 0 };
	char                       path[] = "/tmp/sessd-util-wtmp-usec-XXXXXX";
	size_t                     count = 0;

	records[0] = record(USER_PROCESS, "good", "pts/0", "", 10, 1705314600U);
	records[1] = record(USER_PROCESS, "badusec", "pts/1", "", 11, 1705314600U);
	records[1].tv_usec = 1500000;
	ASSERT_EQ_INT(write_records(path, records, 2U), 0);
	ASSERT_EQ_INT(
		sessd_wtmp_read_file(path, count_warning, &warnings, &sessions, &count, &stats), 0);
	(void)unlink(path);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_EQ_INT((int)stats.corrupted_records, 1);
	ASSERT_EQ_INT(warnings.invalid_timeval, 1);
	ASSERT_TRUE(strcmp(sessions[0].user, "good") == 0);
	sessd_wtmp_sessions_free(sessions);
	return 0;
}

static int
test_btmp_bad_usec(void)
{
	struct sessd_legacy_utmp        records[3] = { { 0 }, { 0 }, { 0 } };
	struct sessd_wtmp_failure      *failures = NULL;
	struct sessd_wtmp_failure_stats stats;
	struct warning_counts           warnings = { 0 };
	char                            path[] = "/tmp/sessd-util-wtmp-btmp-usec-XXXXXX";
	size_t                          count = 0;

	records[0] = record(USER_PROCESS, "good", "ssh", "", 10, 1705314600U);
	records[1] = record(USER_PROCESS, "badusec", "ssh", "", 11, 1705314600U);
	records[1].tv_usec = -1;
	ASSERT_EQ_INT(write_records(path, records, 2U), 0);
	ASSERT_EQ_INT(sessd_wtmp_read_btmp_file(path, count_warning, &warnings, &failures, &count,
	                                        &stats),
	              0);
	(void)unlink(path);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_EQ_INT((int)stats.corrupted_records, 1);
	ASSERT_EQ_INT((int)stats.failures, 1);
	ASSERT_EQ_INT(warnings.invalid_timeval, 1);
	ASSERT_TRUE(strcmp(failures[0].user, "good") == 0);
	sessd_wtmp_failures_free(failures);
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_empty),
	RUN_TEST(test_one_login),
	RUN_TEST(test_login_logout),
	RUN_TEST(test_ten_logins),
	RUN_TEST(test_truncated),
	RUN_TEST(test_corrupted),
	RUN_TEST(test_clock_backwards),
	RUN_TEST(test_clock_backwards_pairing),
	RUN_TEST(test_ignored_record_types),
	RUN_TEST(test_orphan_logout),
	RUN_TEST(test_same_tty_pairing),
	RUN_TEST(test_missing_file),
	RUN_TEST(test_warning_text),
	RUN_TEST(test_copy_field_bounds),
	RUN_TEST(test_copy_field_unterminated_source),
	RUN_TEST(test_read_fault_paths),
	RUN_TEST(test_grow_store_allocation_failure),
	RUN_TEST(test_login_userless_invalid_time),
	RUN_TEST(test_login_oversized_host),
	RUN_TEST(test_logout_pid_and_user_mismatch),
	RUN_TEST(test_logout_tty_mismatch),
	RUN_TEST(test_second_logout_matches_closed_session),
	RUN_TEST(test_btmp_edge_records),
	RUN_TEST(test_btmp_truncated),
	RUN_TEST(test_make_name_too_long),
	RUN_TEST(test_warning_format_all_kinds),
	RUN_TEST(test_many_sessions),
	RUN_TEST(test_btmp_many_failures),
	RUN_TEST(test_warning_format_null_fields),
	RUN_TEST(test_warn_callback_null),
	RUN_TEST(test_logout_pid_zero_wildcard),
	RUN_TEST(test_read_null_arguments),
	RUN_TEST(test_y2038_timestamp),
	RUN_TEST(test_copy_field_sanitizes_controls),
	RUN_TEST(test_make_name_escapes_colon),
	RUN_TEST(test_legacy_time_us_rejects_bad_usec),
	RUN_TEST(test_wtmp_bad_usec),
	RUN_TEST(test_btmp_bad_usec),
};

int
main(int argc, char **argv)
{
	if (argc != 2) {
		return 1;
	}
	fixture_directory = argv[1];
	return sessd_test_run(cases, SESSD_ARRAY_SIZE(cases));
}
