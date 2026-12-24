/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <syslog.h>
#include <unistd.h>
#include <utmp.h>

#include "sessd/shadow.h"

struct test_utmp_record {
	int16_t ut_type;
	int32_t ut_pid;
	char    ut_line[UT_LINESIZE];
	char    ut_id[4];
	char    ut_user[UT_NAMESIZE];
	char    ut_host[UT_HOSTSIZE];
	struct {
		int16_t e_termination;
		int16_t e_exit;
	} ut_exit;
	int32_t  ut_session;
	uint32_t tv_sec;
	int32_t  tv_usec;
	int32_t  ut_addr_v6[4];
	char     reserved[20];
};

_Static_assert(sizeof(struct test_utmp_record) == SESSD_SHADOW_RECORD_SIZE, "test record layout");

static int
join_path(const char *directory, const char *name, char *out, size_t size)
{
	size_t directory_length = strlen(directory);
	size_t name_length = strlen(name);
	size_t index;

	if (directory_length + 1U + name_length + 1U > size) {
		return -ENAMETOOLONG;
	}
	for (index = 0; index < directory_length; ++index) {
		out[index] = directory[index];
	}
	out[directory_length] = '/';
	for (index = 0; index < name_length; ++index) {
		out[directory_length + 1U + index] = name[index];
	}
	out[directory_length + 1U + name_length] = '\0';
	return 0;
}

static int
make_config(struct sessd_shadow_config *config, const char *directory, bool wtmp, bool btmp)
{
	*config = (struct sessd_shadow_config){ 0 };
	config->wtmp_enabled = wtmp;
	config->btmp_enabled = btmp;
	if (join_path(directory, "wtmp", config->wtmp_path, sizeof(config->wtmp_path)) != 0 ||
	    join_path(directory, "btmp", config->btmp_path, sizeof(config->btmp_path)) != 0) {
		return -ENAMETOOLONG;
	}
	return 0;
}

static int
read_records(const char *path, struct test_utmp_record *records, size_t capacity, size_t *out_count)
{
	struct stat info;
	int         fd;
	size_t      total = 0;

	if (stat(path, &info) != 0) {
		return -errno;
	}
	if (info.st_size % (off_t)SESSD_SHADOW_RECORD_SIZE != 0) {
		return -EINVAL;
	}
	*out_count = (size_t)info.st_size / SESSD_SHADOW_RECORD_SIZE;
	if (*out_count > capacity) {
		return -E2BIG;
	}
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		return -errno;
	}
	while (total < (size_t)info.st_size) {
		ssize_t count = read(fd, (char *)records + total, (size_t)info.st_size - total);

		if (count <= 0) {
			(void)close(fd);
			return count == 0 ? -EIO : -errno;
		}
		total += (size_t)count;
	}
	(void)close(fd);
	return 0;
}

static int
test_disabled(void)
{
	struct sessd_shadow_config config = { 0 };
	struct sessd_shadow       *shadow = NULL;
	struct sessd_shadow_entry  entry = {
		.user = "alice",
		.tty = "pts/1",
		.host = "host",
		.pid = 12,
		.timestamp_us = INT64_C(1700000000000000),
	};

	ASSERT_EQ_INT(sessd_shadow_init(&config, &shadow), 0);
	ASSERT_TRUE(shadow == NULL);
	ASSERT_EQ_INT(sessd_shadow_record_login(shadow, &entry), 0);
	ASSERT_EQ_INT(sessd_shadow_record_failed(shadow, &entry), 0);
	ASSERT_EQ_INT(sessd_shadow_inotify_fd(shadow), -1);
	return 0;
}

static int
test_login_logout(void)
{
	struct sessd_shadow_config config;
	struct sessd_shadow       *shadow = NULL;
	struct sessd_shadow_entry  entry = {
		.user = "alice",
		.tty = "pts/1",
		.host = "example.test",
		.pid = 1234,
		.timestamp_us = INT64_C(1700000000000000),
	};
	struct test_utmp_record records[2];
	size_t                  count = 0;
	char                    template[] = "/tmp/sessd-shadow-login-XXXXXX";
	char                   *directory = mkdtemp(template);
	char                    path[SESSD_MAX_PATH_LEN];

	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(make_config(&config, directory, true, false), 0);
	ASSERT_EQ_INT(sessd_shadow_init(&config, &shadow), 0);
	ASSERT_TRUE(shadow != NULL);
	ASSERT_EQ_INT(sessd_shadow_record_login(shadow, &entry), 0);
	entry.timestamp_us += INT64_C(1000000);
	ASSERT_EQ_INT(sessd_shadow_record_logout(shadow, &entry), 0);
	ASSERT_EQ_INT(join_path(directory, "wtmp", path, sizeof(path)), 0);
	ASSERT_EQ_INT(read_records(path, records, 2, &count), 0);
	ASSERT_EQ_INT((int)count, 2);
	ASSERT_EQ_INT(records[0].ut_type, USER_PROCESS);
	ASSERT_EQ_INT(records[1].ut_type, DEAD_PROCESS);
	ASSERT_TRUE(strcmp(records[0].ut_user, "alice") == 0);
	ASSERT_TRUE(strcmp(records[0].ut_line, "pts/1") == 0);
	ASSERT_TRUE(strcmp(records[0].ut_host, "example.test") == 0);
	ASSERT_EQ_INT(records[0].ut_pid, 1234);
	ASSERT_EQ_INT(records[0].tv_sec, 1700000000);
	ASSERT_EQ_INT(records[1].tv_sec, 1700000001);
	sessd_shadow_destroy(shadow);
	(void)unlink(path);
	(void)rmdir(directory);
	return 0;
}

static int
test_btmp(void)
{
	struct sessd_shadow_config config;
	struct sessd_shadow       *shadow = NULL;
	struct sessd_shadow_entry  entry = {
		.user = "mallory",
		.tty = "ssh",
		.host = "192.0.2.5",
		.pid = 55,
		.timestamp_us = INT64_C(1700000000000000),
	};
	struct test_utmp_record record = { 0 };
	size_t                  count = 0;
	char                    template[] = "/tmp/sessd-shadow-btmp-XXXXXX";
	char                   *directory = mkdtemp(template);
	char                    path[SESSD_MAX_PATH_LEN];

	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(make_config(&config, directory, false, true), 0);
	ASSERT_EQ_INT(sessd_shadow_init(&config, &shadow), 0);
	ASSERT_TRUE(shadow != NULL);
	ASSERT_EQ_INT(sessd_shadow_record_failed(shadow, &entry), 0);
	ASSERT_EQ_INT(join_path(directory, "btmp", path, sizeof(path)), 0);
	ASSERT_EQ_INT(read_records(path, &record, 1, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_EQ_INT(record.ut_type, USER_PROCESS);
	ASSERT_TRUE(strcmp(record.ut_user, "mallory") == 0);
	ASSERT_EQ_INT(join_path(directory, "wtmp", path, sizeof(path)), 0);
	ASSERT_TRUE(access(path, F_OK) != 0);
	sessd_shadow_destroy(shadow);
	(void)unlink(path);
	(void)rmdir(directory);
	return 0;
}

static int
test_timestamp_overflow(void)
{
	struct sessd_shadow_config config;
	struct sessd_shadow       *shadow = NULL;
	struct sessd_shadow_entry  entry = {
		.user = "alice",
		.tty = "pts/1",
		.host = "",
		.pid = 1,
		/* 0x80000000 seconds (2038) overflows a signed time_t but is a valid
		 * unsigned legacy value, so it must still be written. */
		.timestamp_us = INT64_C(2147483648) * INT64_C(1000000),
	};
	struct test_utmp_record records[1];
	struct stat             info;
	size_t                  count = 0;
	char                    template[] = "/tmp/sessd-shadow-2038-XXXXXX";
	char                   *directory = mkdtemp(template);
	char                    path[SESSD_MAX_PATH_LEN];

	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(make_config(&config, directory, true, false), 0);
	ASSERT_EQ_INT(sessd_shadow_init(&config, &shadow), 0);
	ASSERT_TRUE(shadow != NULL);
	ASSERT_EQ_INT(sessd_shadow_record_login(shadow, &entry), 0);
	ASSERT_EQ_INT(join_path(directory, "wtmp", path, sizeof(path)), 0);
	ASSERT_EQ_INT(stat(path, &info), 0);
	ASSERT_TRUE(info.st_size == (off_t)SESSD_SHADOW_RECORD_SIZE);
	ASSERT_EQ_INT(read_records(path, records, 1, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_TRUE(records[0].tv_sec == UINT32_C(2147483648));
	/* Beyond UINT32_MAX is still skipped, so the file stays at one record:
	 * silently truncating would corrupt the timestamp. */
	entry.timestamp_us = (INT64_C(1) << 32) * INT64_C(1000000);
	ASSERT_EQ_INT(sessd_shadow_record_login(shadow, &entry), 0);
	ASSERT_EQ_INT(stat(path, &info), 0);
	ASSERT_TRUE(info.st_size == (off_t)SESSD_SHADOW_RECORD_SIZE);
	sessd_shadow_destroy(shadow);
	(void)unlink(path);
	(void)rmdir(directory);
	return 0;
}

static int
test_logrotate(void)
{
	struct sessd_shadow_config config;
	struct sessd_shadow       *shadow = NULL;
	struct sessd_shadow_entry  entry = {
		.user = "alice",
		.tty = "pts/1",
		.host = "",
		.pid = 1,
		.timestamp_us = INT64_C(1700000000000000),
	};
	struct test_utmp_record records[1];
	struct stat             info;
	size_t                  count = 0;
	int                     fd;
	int                     inotify_fd;
	struct pollfd           pfd;
	char                    template[] = "/tmp/sessd-shadow-rotate-XXXXXX";
	char                   *directory = mkdtemp(template);
	char                    path[SESSD_MAX_PATH_LEN];
	char                    old_path[SESSD_MAX_PATH_LEN];

	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(make_config(&config, directory, true, false), 0);
	ASSERT_EQ_INT(sessd_shadow_init(&config, &shadow), 0);
	ASSERT_TRUE(shadow != NULL);
	ASSERT_EQ_INT(sessd_shadow_record_login(shadow, &entry), 0);
	ASSERT_EQ_INT(join_path(directory, "wtmp", path, sizeof(path)), 0);
	ASSERT_EQ_INT(join_path(directory, "wtmp.1", old_path, sizeof(old_path)), 0);
	ASSERT_EQ_INT(rename(path, old_path), 0);
	inotify_fd = sessd_shadow_inotify_fd(shadow);
	ASSERT_TRUE(inotify_fd >= 0);
	pfd = (struct pollfd){ .fd = inotify_fd, .events = POLLIN, .revents = 0 };
	ASSERT_TRUE(poll(&pfd, 1, 5000) > 0);
	ASSERT_EQ_INT(sessd_shadow_process_events(shadow, (int)pfd.revents), 0);
	ASSERT_EQ_INT(sessd_shadow_record_login(shadow, &entry), 0);
	ASSERT_EQ_INT(read_records(path, records, 1, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_EQ_INT(read_records(old_path, records, 1, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_EQ_INT(stat(path, &info), 0);
	ASSERT_TRUE(info.st_size == (off_t)SESSD_SHADOW_RECORD_SIZE);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(close(fd), 0);
	sessd_shadow_destroy(shadow);
	(void)unlink(path);
	(void)unlink(old_path);
	(void)rmdir(directory);
	return 0;
}

static int
test_unusable_target(void)
{
	struct sessd_shadow_config config;
	struct sessd_shadow       *shadow = NULL;
	struct sessd_shadow_entry  entry = {
		.user = "alice",
		.tty = "pts/1",
		.host = "",
		.pid = 1,
		.timestamp_us = INT64_C(1700000000000000),
	};
	char  template[] = "/tmp/sessd-shadow-dir-XXXXXX";
	char *directory = mkdtemp(template);

	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(make_config(&config, directory, true, true), 0);
	{
		char path[SESSD_MAX_PATH_LEN];

		ASSERT_EQ_INT(join_path(directory, "wtmp", path, sizeof(path)), 0);
		ASSERT_EQ_INT(mkdir(path, 0700), 0);
		ASSERT_EQ_INT(join_path(directory, "btmp", path, sizeof(path)), 0);
		ASSERT_EQ_INT(mkdir(path, 0700), 0);
	}
	ASSERT_EQ_INT(sessd_shadow_init(&config, &shadow), 0);
	ASSERT_TRUE(shadow != NULL);
	ASSERT_EQ_INT(sessd_shadow_record_login(shadow, &entry), 0);
	ASSERT_EQ_INT(sessd_shadow_record_failed(shadow, &entry), 0);
	sessd_shadow_destroy(shadow);
	(void)rmdir(directory);
	return 0;
}

static int
test_corrupt_existing(void)
{
	struct sessd_shadow_config config;
	struct sessd_shadow       *shadow = NULL;
	struct sessd_shadow_entry  entry = {
		.user = "alice",
		.tty = "pts/1",
		.host = "",
		.pid = 1,
		.timestamp_us = INT64_C(1700000000000000),
	};
	struct stat info;
	char        template[] = "/tmp/sessd-shadow-corrupt-XXXXXX";
	char       *directory = mkdtemp(template);
	char        path[SESSD_MAX_PATH_LEN];
	int         fd;

	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(make_config(&config, directory, true, false), 0);
	ASSERT_EQ_INT(join_path(directory, "wtmp", path, sizeof(path)), 0);
	fd = open(path, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
	ASSERT_TRUE(fd >= 0);
	ASSERT_TRUE(write(fd, "corrupt legacy file", 19U) == 19);
	ASSERT_EQ_INT(close(fd), 0);
	ASSERT_EQ_INT(sessd_shadow_init(&config, &shadow), 0);
	ASSERT_TRUE(shadow != NULL);
	ASSERT_EQ_INT(sessd_shadow_record_login(shadow, &entry), 0);
	ASSERT_EQ_INT(stat(path, &info), 0);
	ASSERT_TRUE(info.st_size == (off_t)(19U + SESSD_SHADOW_RECORD_SIZE));
	sessd_shadow_destroy(shadow);
	(void)unlink(path);
	(void)rmdir(directory);
	return 0;
}

static int warning_calls;

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
void __wrap_vsyslog(int priority, const char *format, va_list ap);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): glibc fortify redirects to this symbol.
void __wrap___vsyslog_chk(int priority, int flag, const char *format, va_list ap);

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
void
__wrap_vsyslog(int priority, const char *format, va_list ap)
{
	(void)format;
	(void)ap;
	if (((unsigned int)priority & (unsigned int)LOG_PRIMASK) == (unsigned int)LOG_WARNING) {
		warning_calls += 1;
	}
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): glibc fortify redirects to this symbol.
void
__wrap___vsyslog_chk(int priority, int flag, const char *format, va_list ap)
{
	(void)flag;
	__wrap_vsyslog(priority, format, ap);
}

static int
test_long_tty_truncated_with_warning(void)
{
	struct sessd_shadow_config config;
	struct sessd_shadow       *shadow = NULL;
	char                       tty[301];
	struct sessd_shadow_entry  entry;
	struct test_utmp_record    record;
	size_t                     count = 0;
	char                       template[] = "/tmp/sessd-shadow-long-XXXXXX";
	char                      *directory = mkdtemp(template);
	char                       path[SESSD_MAX_PATH_LEN];

	ASSERT_TRUE(directory != NULL);
	memset(tty, 'a', sizeof(tty) - 1U);
	tty[sizeof(tty) - 1U] = '\0';
	entry = (struct sessd_shadow_entry){
		.user = "alice",
		.tty = tty,
		.host = "host",
		.pid = 7,
		.timestamp_us = INT64_C(1700000000000000),
	};
	ASSERT_EQ_INT(make_config(&config, directory, true, false), 0);
	ASSERT_EQ_INT(sessd_shadow_init(&config, &shadow), 0);
	ASSERT_TRUE(shadow != NULL);
	warning_calls = 0;
	ASSERT_EQ_INT(sessd_shadow_record_login(shadow, &entry), 0);
	ASSERT_TRUE(warning_calls >= 1);
	ASSERT_EQ_INT(join_path(directory, "wtmp", path, sizeof(path)), 0);
	ASSERT_EQ_INT(read_records(path, &record, 1, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_EQ_INT((int)strlen(record.ut_line), (int)UT_LINESIZE - 1);
	for (size_t index = 0; index < strlen(record.ut_line); ++index) {
		// NOLINTNEXTLINE(clang-analyzer-core.UndefinedBinaryOperatorResult): read_records() filled the record with read(2); the analyzer cannot model it.
		ASSERT_TRUE(record.ut_line[index] == 'a');
	}
	sessd_shadow_destroy(shadow);
	(void)unlink(path);
	(void)rmdir(directory);
	return 0;
}

static int
test_guards(void)
{
	struct sessd_shadow_entry entry = { 0 };

	ASSERT_EQ_INT(sessd_shadow_init(NULL, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_shadow_record_login(NULL, &entry), 0);
	ASSERT_EQ_INT(sessd_shadow_record_logout(NULL, &entry), 0);
	ASSERT_EQ_INT(sessd_shadow_record_failed(NULL, &entry), 0);
	ASSERT_EQ_INT(sessd_shadow_record_login(NULL, NULL), 0);
	ASSERT_EQ_INT(sessd_shadow_inotify_fd(NULL), -1);
	ASSERT_EQ_INT(sessd_shadow_process_events(NULL, POLLIN), 0);
	ASSERT_EQ_INT(sessd_shadow_reopen(NULL), -EINVAL);
	return 0;
}

static int
test_fifo_target_does_not_hang(void)
{
	struct sessd_shadow_config config;
	struct sessd_shadow       *shadow = NULL;
	struct sessd_shadow_entry  entry = {
		.user = "alice",
		.tty = "pts/1",
		.host = "",
		.pid = 1,
		.timestamp_us = INT64_C(1700000000000000),
	};
	char  template[] = "/tmp/sessd-shadow-fifo-XXXXXX";
	char *directory = mkdtemp(template);
	char  path[SESSD_MAX_PATH_LEN];

	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(make_config(&config, directory, true, false), 0);
	ASSERT_EQ_INT(join_path(directory, "wtmp", path, sizeof(path)), 0);
	ASSERT_EQ_INT(mkfifo(path, 0600), 0);
	ASSERT_EQ_INT(sessd_shadow_init(&config, &shadow), 0);
	/* Opening a FIFO for writing with no reader must not block the daemon. */
	ASSERT_EQ_INT(sessd_shadow_record_login(shadow, &entry), 0);
	sessd_shadow_destroy(shadow);
	ASSERT_EQ_INT(unlink(path), 0);
	ASSERT_EQ_INT(rmdir(directory), 0);
	return 0;
}

static ssize_t
drain_inotify(int fd)
{
	char   buffer[4096];
	size_t total = 0;

	for (;;) {
		ssize_t count = read(fd, buffer, sizeof(buffer));

		if (count < 0) {
			return errno == EAGAIN || errno == EWOULDBLOCK ? (ssize_t)total : -errno;
		}
		if (count == 0) {
			return (ssize_t)total;
		}
		total += (size_t)count;
	}
}

/* A poll error bit on the inotify descriptor must trigger a best-effort reopen
 * even when no rotation event is left to read. Draining inotify first removes
 * the ordinary IN_MOVE_SELF path, so this fails before the fix because
 * process_events() ignores revents when it has no readable event. */
static int
test_poll_error_reopens(void)
{
	static const int           error_masks[] = { POLLERR, POLLNVAL, POLLHUP, POLLERR | POLLIN };
	struct sessd_shadow_config config;
	struct sessd_shadow       *shadow = NULL;
	struct sessd_shadow_entry  entry = {
		.user = "alice",
		.tty = "pts/1",
		.host = "",
		.pid = 1,
		.timestamp_us = INT64_C(1700000000000000),
	};
	struct stat info;
	int         inotify_fd;
	ssize_t     drained;
	char        template[] = "/tmp/sessd-shadow-pollerr-XXXXXX";
	char       *directory = mkdtemp(template);
	char        path[SESSD_MAX_PATH_LEN];
	char        old_path[SESSD_MAX_PATH_LEN];

	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(make_config(&config, directory, true, false), 0);
	ASSERT_EQ_INT(sessd_shadow_init(&config, &shadow), 0);
	ASSERT_TRUE(shadow != NULL);
	inotify_fd = sessd_shadow_inotify_fd(shadow);
	ASSERT_TRUE(inotify_fd >= 0);
	ASSERT_EQ_INT(sessd_shadow_record_login(shadow, &entry), 0);
	ASSERT_EQ_INT(join_path(directory, "wtmp", path, sizeof(path)), 0);
	ASSERT_EQ_INT(join_path(directory, "wtmp.1", old_path, sizeof(old_path)), 0);
	for (size_t index = 0; index < sizeof(error_masks) / sizeof(error_masks[0]); ++index) {
		ASSERT_EQ_INT(rename(path, old_path), 0);
		drained = drain_inotify(inotify_fd);
		ASSERT_TRUE(drained > 0);
		ASSERT_EQ_INT(sessd_shadow_process_events(shadow, error_masks[index]), 0);
		ASSERT_EQ_INT(sessd_shadow_record_login(shadow, &entry), 0);
		ASSERT_EQ_INT(stat(path, &info), 0);
		ASSERT_TRUE(info.st_size == (off_t)SESSD_SHADOW_RECORD_SIZE);
		ASSERT_EQ_INT(stat(old_path, &info), 0);
		ASSERT_TRUE(info.st_size == (off_t)SESSD_SHADOW_RECORD_SIZE);
	}
	sessd_shadow_destroy(shadow);
	(void)unlink(path);
	(void)unlink(old_path);
	(void)rmdir(directory);
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_disabled),
	RUN_TEST(test_login_logout),
	RUN_TEST(test_btmp),
	RUN_TEST(test_timestamp_overflow),
	RUN_TEST(test_logrotate),
	RUN_TEST(test_poll_error_reopens),
	RUN_TEST(test_unusable_target),
	RUN_TEST(test_corrupt_existing),
	RUN_TEST(test_fifo_target_does_not_hang),
	RUN_TEST(test_guards),
	RUN_TEST(test_long_tty_truncated_with_warning),
};

TEST_MAIN(cases)
