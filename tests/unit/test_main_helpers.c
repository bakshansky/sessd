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
#include <sys/prctl.h>
#include <sys/stat.h>
#include <unistd.h>

/* Compile src/main.c under a test-visible name so the static path helpers can
 * be characterized without exporting them from the production binary. */
#define main sessd_main
// NOLINTNEXTLINE(bugprone-suspicious-include): compile main.c under a test-visible name.
#include "../../src/main.c"
#undef main

static bool         fake_read_failure;
static bool         fake_close_failure;
static const char  *fake_status_content;
static bool         fake_prctl_drop_eperm;
static unsigned int fatal_calls;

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
	if (fake_status_content != NULL) {
		size_t available = strlen(fake_status_content);

		if (count > available) {
			count = available;
		}
		if (count > 0U) {
			memcpy(buffer, fake_status_content, count);
		}
		return (ssize_t)count;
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
	return __wrap_read(fd, buffer, count);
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

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __real_ prefix.
int __real_prctl(int option, unsigned long arg2, unsigned long arg3, unsigned long arg4,
                 unsigned long arg5);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int __wrap_prctl(int option, unsigned long arg2, unsigned long arg3, unsigned long arg4,
                 unsigned long arg5);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int
__wrap_prctl(int option, unsigned long arg2, unsigned long arg3, unsigned long arg4,
             unsigned long arg5)
{
	if (fake_prctl_drop_eperm && option == PR_CAPBSET_DROP) {
		errno = EPERM;
		return -1;
	}
	return __real_prctl(option, arg2, arg3, arg4, arg5);
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
void __wrap_sessd_log_fatal(const char *fmt, ...);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
void
__wrap_sessd_log_fatal(const char *fmt, ...)
{
	(void)fmt;
	++fatal_calls;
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

/**
 * test_drop_extra_capabilities_bounded_set() - EPERM on an already exact CapBnd.
 *
 * systemd's CapabilityBoundingSet=CAP_NET_ADMIN CAP_SYS_PTRACE restricts
 * CapBnd before exec, so PR_CAPBSET_DROP returns EPERM for every remaining
 * bit. That is not an error: the bounding set is already what we require.
 */
static int
test_drop_extra_capabilities_bounded_set(void)
{
	char     status[128];
	uint64_t bounding = 0;

	(void)snprintf(status, sizeof(status), "CapBnd:\t%016llx\n",
	               (unsigned long long)SESSD_REQUIRED_CAPS);
	ASSERT_EQ_INT(parse_cap_line(status, "CapBnd:", &bounding), 0);
	ASSERT_EQ_INT(bounding, SESSD_REQUIRED_CAPS);

	fake_status_content = status;
	fake_prctl_drop_eperm = true;
	fatal_calls = 0U;
	ASSERT_EQ_INT(drop_extra_capabilities(), 0);
	ASSERT_EQ_INT(fatal_calls, 0);
	fake_status_content = NULL;
	fake_prctl_drop_eperm = false;
	return 0;
}

/**
 * test_drop_extra_capabilities_wider_bounding_set() - EPERM with stray bits is fatal.
 *
 * Negative control: never turn EPERM into an unconditional continue. If CapBnd
 * still contains a capability outside SESSD_REQUIRED_CAPS, the daemon must
 * refuse to start.
 */
static int
test_drop_extra_capabilities_wider_bounding_set(void)
{
	uint64_t wider_caps = SESSD_REQUIRED_CAPS | (UINT64_C(1) << 8U);
	char     status[128];

	(void)snprintf(status, sizeof(status), "CapBnd:\t%016llx\n",
	               (unsigned long long)wider_caps);
	fake_status_content = status;
	fake_prctl_drop_eperm = true;
	fatal_calls = 0U;
	ASSERT_EQ_INT(drop_extra_capabilities(), -EPERM);
	ASSERT_EQ_INT(fatal_calls, 1);
	fake_status_content = NULL;
	fake_prctl_drop_eperm = false;
	return 0;
}

/**
 * test_drop_extra_capabilities_unreadable_bounding() - EPERM without CapBnd is fatal.
 *
 * Fail closed when /proc/self/status cannot be read: an unchecked EPERM must
 * never be dismissed as an already-tight bounding set.
 */
static int
test_drop_extra_capabilities_unreadable_bounding(void)
{
	fake_status_content = NULL;
	fake_read_failure = true;
	fake_prctl_drop_eperm = true;
	fatal_calls = 0U;
	ASSERT_EQ_INT(drop_extra_capabilities(), -EPERM);
	ASSERT_EQ_INT(fatal_calls, 1);
	fake_read_failure = false;
	fake_prctl_drop_eperm = false;
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_clean_shutdown_path_selection),
	RUN_TEST(test_clean_shutdown_marker_rejects_symlink),
	RUN_TEST(test_privilege_requirements),
	RUN_TEST(test_capability_read_preserves_errno),
	RUN_TEST(test_drop_extra_capabilities_bounded_set),
	RUN_TEST(test_drop_extra_capabilities_wider_bounding_set),
	RUN_TEST(test_drop_extra_capabilities_unreadable_bounding),
};

TEST_MAIN(cases)
