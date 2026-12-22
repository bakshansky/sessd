/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Compile src/main.c under a test-visible name so the static path helpers can
 * be characterized without exporting them from the production binary. */
#define main sessd_main
// NOLINTNEXTLINE(bugprone-suspicious-include): compile main.c under a test-visible name.
#include "../../src/main.c"
#undef main

static bool fake_read_failure;
static bool fake_close_failure;

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __real_ prefix.
ssize_t __real_read(int fd, void *buffer, size_t count);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
ssize_t __wrap_read(int fd, void *buffer, size_t count);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
ssize_t
__wrap_read(int fd, void *buffer, size_t count)
{
	if (fake_read_failure) {
		errno = EIO;
		return -1;
	}
	return __real_read(fd, buffer, count);
}

#if defined(__GLIBC__)
/* glibc-only; musl has no __read_chk FORTIFY_SOURCE redirect. FORTIFY_SOURCE
 * rewrites read(fd, buf, sizeof(buf) - 1) to __read_chk, so the plain
 * --wrap=read would be bypassed in sanitizer builds. */
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
ssize_t __wrap___read_chk(int fd, void *buffer, size_t count, size_t buffer_size);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
ssize_t
__wrap___read_chk(int fd, void *buffer, size_t count, size_t buffer_size)
{
	(void)buffer_size;
	if (fake_read_failure) {
		errno = EIO;
		return -1;
	}
	return __real_read(fd, buffer, count);
}
#endif

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __real_ prefix.
int __real_close(int fd);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int __wrap_close(int fd);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int
__wrap_close(int fd)
{
	int rc = __real_close(fd);

	if (fake_close_failure) {
		errno = EACCES;
		return -1;
	}
	return rc;
}

static int
test_clean_shutdown_path_selection(void)
{
	char out[SESSD_MAX_PATH_LEN + 32U];

	ASSERT_EQ_INT(clean_shutdown_path("/history.db", out, sizeof(out)), 0);
	ASSERT_TRUE(strcmp(out, "/.clean_shutdown") == 0);

	ASSERT_EQ_INT(clean_shutdown_path("history.db", out, sizeof(out)), 0);
	ASSERT_TRUE(strcmp(out, "./.clean_shutdown") == 0);

	ASSERT_EQ_INT(clean_shutdown_path("/tmp/history.db", out, sizeof(out)), 0);
	ASSERT_TRUE(strcmp(out, "/tmp/.clean_shutdown") == 0);

	ASSERT_EQ_INT(clean_shutdown_path(":memory:", out, sizeof(out)), 1);
	return 0;
}

static int
test_clean_shutdown_marker_rejects_symlink(void)
{
	char    template[] = "/tmp/sessd-main-helper-XXXXXX";
	char   *directory = mkdtemp(template);
	char    db_path[SESSD_MAX_PATH_LEN];
	char    marker[SESSD_MAX_PATH_LEN];
	char    victim[SESSD_MAX_PATH_LEN];
	char    buffer[16] = { 0 };
	int     fd;
	ssize_t count;

	ASSERT_TRUE(directory != NULL);
	(void)snprintf(db_path, sizeof(db_path), "%s/history.db", directory);
	(void)snprintf(marker, sizeof(marker), "%s/.clean_shutdown", directory);
	(void)snprintf(victim, sizeof(victim), "%s/victim", directory);

	fd = open(victim, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	ASSERT_TRUE(fd >= 0);
	ASSERT_TRUE(write(fd, "keep", 4U) == 4);
	ASSERT_EQ_INT(close(fd), 0);
	ASSERT_EQ_INT(symlink(victim, marker), 0);

	ASSERT_EQ_INT(mark_clean_shutdown(db_path), -ELOOP);

	fd = open(victim, O_RDONLY);
	ASSERT_TRUE(fd >= 0);
	count = read(fd, buffer, sizeof(buffer) - 1U);
	ASSERT_EQ_INT(close(fd), 0);
	ASSERT_TRUE(count == 4);
	ASSERT_TRUE(strcmp(buffer, "keep") == 0);

	ASSERT_EQ_INT(unlink(marker), 0);
	ASSERT_EQ_INT(unlink(victim), 0);
	ASSERT_EQ_INT(rmdir(directory), 0);
	return 0;
}

static int
test_privilege_requirements(void)
{
	uint64_t capabilities = 0;
	int      rc = require_privileges();

	if (geteuid() == 0) {
		ASSERT_TRUE(rc != 0);
		return 0;
	}
	ASSERT_EQ_INT(read_effective_capabilities(&capabilities), 0);
	if (has_effective_capability(capabilities, SESSD_CAP_NET_ADMIN) &&
	    has_effective_capability(capabilities, SESSD_CAP_SYS_PTRACE)) {
		ASSERT_EQ_INT(rc, 0);
	} else {
		ASSERT_TRUE(rc != 0);
	}
	return 0;
}

static int
test_capability_read_preserves_errno(void)
{
	uint64_t capabilities = 0;

	/* The read failure is the primary error. close() may overwrite errno, but
	 * the reported failure must still be the original EIO. */
	fake_read_failure = true;
	fake_close_failure = true;
	ASSERT_EQ_INT(read_effective_capabilities(&capabilities), -EIO);
	fake_read_failure = false;
	fake_close_failure = false;
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_clean_shutdown_path_selection),
	RUN_TEST(test_clean_shutdown_marker_rejects_symlink),
	RUN_TEST(test_privilege_requirements),
	RUN_TEST(test_capability_read_preserves_errno),
};

TEST_MAIN(cases)
