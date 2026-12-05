/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include "sessd/log.h"

#ifdef HAVE_AUDIT
#	include <libaudit.h>
#endif

struct stderr_capture {
	int saved_stderr;
	int read_fd;
};

/**
 * capture_begin() - redirect stderr into a pipe.
 *
 * We capture by dup2() of fd 2, not by swapping the FILE* 'stderr': the daemon
 * logger writes through the C stream, and only a descriptor swap catches both
 * buffered and direct writes. The caller must pair this with capture_end() or
 * every later test prints into a dead pipe.
 *
 * Return: 0 on success, negative errno on failure.
 */
static int
capture_begin(struct stderr_capture *capture)
{
	int pipe_fds[2];
	int rc;

	rc = pipe(pipe_fds);
	if (rc != 0) {
		return -errno;
	}

	capture->saved_stderr = dup(STDERR_FILENO);
	if (capture->saved_stderr < 0) {
		rc = -errno;
		close(pipe_fds[0]);
		close(pipe_fds[1]);
		return rc;
	}

	if (dup2(pipe_fds[1], STDERR_FILENO) < 0) {
		rc = -errno;
		close(capture->saved_stderr);
		close(pipe_fds[0]);
		close(pipe_fds[1]);
		return rc;
	}

	close(pipe_fds[1]);
	capture->read_fd = pipe_fds[0];
	return 0;
}

/**
 * capture_end() - restore stderr and read the captured output.
 *
 * Return: number of captured bytes, or negative errno on failure.
 */
static ssize_t
capture_end(struct stderr_capture *capture, char *buffer, size_t buffer_size)
{
	ssize_t length;

	if (fflush(stderr) != 0) {
		return -EIO;
	}
	if (dup2(capture->saved_stderr, STDERR_FILENO) < 0) {
		return -errno;
	}
	close(capture->saved_stderr);

	length = read(capture->read_fd, buffer, buffer_size - 1U);
	close(capture->read_fd);
	if (length < 0) {
		return -errno;
	}
	buffer[length] = '\0';
	return length;
}

static int         wrapped_calls;
static int         wrapped_priority;
static char        wrapped_message[2048];
static atomic_bool record_calls = true;

static void
record_call(int priority, const char *format, va_list ap)
{
	if (!atomic_load_explicit(&record_calls, memory_order_relaxed)) {
		return;
	}
	wrapped_calls += 1;
	wrapped_priority = priority;
	(void)vsnprintf(wrapped_message, sizeof(wrapped_message), format, ap);
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
void __wrap_vsyslog(int priority, const char *format, va_list ap);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): glibc fortify redirects to this symbol.
void __wrap___vsyslog_chk(int priority, int flag, const char *format, va_list ap);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
void __wrap_syslog(int priority, const char *format, ...);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): glibc fortify redirects to this symbol.
void __wrap___syslog_chk(int priority, int flag, const char *format, ...);

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
void
__wrap_vsyslog(int priority, const char *format, va_list ap)
{
	record_call(priority, format, ap);
}

/* With _FORTIFY_SOURCE, glibc redirect vsyslog() to __vsyslog_chk() at compile
 * time; without this wrapper the log capture would silently miss every call. */
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): glibc fortify redirects to this symbol.
void
__wrap___vsyslog_chk(int priority, int flag, const char *format, va_list ap)
{
	(void)flag;
	record_call(priority, format, ap);
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
void
__wrap_syslog(int priority, const char *format, ...)
{
	va_list ap;

	va_start(ap, format);
	record_call(priority, format, ap);
	va_end(ap);
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): glibc fortify redirects to this symbol.
void
__wrap___syslog_chk(int priority, int flag, const char *format, ...)
{
	va_list ap;

	(void)flag;
	va_start(ap, format);
	record_call(priority, format, ap);
	va_end(ap);
}

#ifdef HAVE_AUDIT
static int  audit_open_calls;
static int  audit_close_calls;
static int  audit_message_calls;
static int  audit_message_type;
static char audit_message_text[512];

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int __wrap_audit_open(void);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int __wrap_audit_log_user_message(int fd, int type, const char *message, const char *hostname,
                                  const char *addr, const char *tty, int result);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int __wrap_audit_close(int fd);

int
__wrap_audit_open(void)
{
	audit_open_calls += 1;
	return 3;
}

int
__wrap_audit_log_user_message(int fd, int type, const char *message, const char *hostname,
                              const char *addr, const char *tty, int result)
{
	(void)fd;
	(void)hostname;
	(void)addr;
	(void)tty;
	(void)result;
	audit_message_calls += 1;
	audit_message_type = type;
	(void)snprintf(audit_message_text, sizeof(audit_message_text), "%s", message);
	return 1;
}

int
__wrap_audit_close(int fd)
{
	(void)fd;
	audit_close_calls += 1;
	return 0;
}
#endif

static int
test_security_facility(void)
{
	ASSERT_EQ_INT(sessd_log_init(false, LOG_DEBUG), SESSD_OK);

	wrapped_calls = 0;
	wrapped_priority = 0;
	wrapped_message[0] = '\0';
	sessd_log_security(LOG_WARNING, "denied %s", "login");
	ASSERT_EQ_INT(wrapped_calls, 1);
	ASSERT_EQ_INT(wrapped_priority, LOG_AUTH | LOG_WARNING);
	ASSERT_TRUE(strstr(wrapped_message, "denied login") != NULL);

	sessd_log_error("errmsg");
	ASSERT_EQ_INT(wrapped_priority, LOG_DAEMON | LOG_ERR);
	sessd_log_warn("warnmsg");
	ASSERT_EQ_INT(wrapped_priority, LOG_DAEMON | LOG_WARNING);
	sessd_log_info("infomsg");
	ASSERT_EQ_INT(wrapped_priority, LOG_DAEMON | LOG_INFO);
	sessd_log_debug("debugmsg");
	ASSERT_EQ_INT(wrapped_priority, LOG_DAEMON | LOG_DEBUG);

	ASSERT_EQ_INT(sessd_log_shutdown(), SESSD_OK);
	return 0;
}

static int
test_structured_json(void)
{
	wrapped_message[0] = '\0';
	sessd_log_structured_json(LOG_INFO, "login", "alice", 123, "ok");
	ASSERT_TRUE(strstr(wrapped_message, "\"timestamp\":\"") != NULL);
	ASSERT_TRUE(strstr(wrapped_message, "\"level\":\"info\"") != NULL);
	ASSERT_TRUE(strstr(wrapped_message, "\"event\":\"login\"") != NULL);
	ASSERT_TRUE(strstr(wrapped_message, "\"user\":\"alice\"") != NULL);
	ASSERT_TRUE(strstr(wrapped_message, "\"pid\":123") != NULL);
	ASSERT_TRUE(strstr(wrapped_message, "\"result\":\"ok\"") != NULL);
	ASSERT_TRUE(strstr(wrapped_message, "\"SESSD_EVENT\":\"login\"") != NULL);
	ASSERT_TRUE(strstr(wrapped_message, "\"SESSD_USER\":\"alice\"") != NULL);
	size_t length = strlen(wrapped_message);
	ASSERT_TRUE(length > 0);
	ASSERT_EQ_INT(wrapped_message[length - 1], '}');

	wrapped_message[0] = '\0';
	sessd_log_structured_json(LOG_ERR, "database_degraded", "", 0, "disk_full");
	ASSERT_TRUE(strstr(wrapped_message, "\"event\":\"database_degraded\"") != NULL);
	ASSERT_TRUE(strstr(wrapped_message, "\"result\":\"disk_full\"") != NULL);
	return 0;
}

static int
test_audit_records(void)
{
#ifdef HAVE_AUDIT
	audit_open_calls = 0;
	audit_close_calls = 0;
	audit_message_calls = 0;
	audit_message_type = 0;
	audit_message_text[0] = '\0';

	sessd_log_audit(SESSD_AUDIT_LOGIN, "login confirmed", "alice", 123);
	ASSERT_EQ_INT(audit_open_calls, 1);
	ASSERT_EQ_INT(audit_message_calls, 1);
	ASSERT_EQ_INT(audit_close_calls, 1);
	ASSERT_EQ_INT(audit_message_type, AUDIT_USER_LOGIN);
	ASSERT_TRUE(strstr(audit_message_text, "user=alice") != NULL);

	sessd_log_audit(SESSD_AUDIT_ERROR, "login failed", "bob", 456);
	ASSERT_EQ_INT(audit_message_type, AUDIT_USER_ERR);

	sessd_log_audit(SESSD_AUDIT_ACCOUNT, "logout", "carol", 789);
	ASSERT_EQ_INT(audit_message_type, AUDIT_USER_ACCT);
#endif
	return 0;
}

static int
test_log_level_filters_debug(void)
{
	ASSERT_EQ_INT(sessd_log_init(false, LOG_INFO), SESSD_OK);
	wrapped_calls = 0;
	sessd_log_debug("filtered");
	ASSERT_EQ_INT(wrapped_calls, 0);
	sessd_log_info("visible");
	ASSERT_EQ_INT(wrapped_calls, 1);
	ASSERT_EQ_INT(sessd_log_shutdown(), SESSD_OK);
	return 0;
}

static int
test_setlogmask_and_foreground(void)
{
	struct stderr_capture capture;
	char                  buffer[1024];
	ssize_t               length;

	ASSERT_EQ_INT(sessd_log_init(true, LOG_INFO), SESSD_OK);

	ASSERT_EQ_INT(capture_begin(&capture), 0);
	sessd_log_debug("debugmsg");
	length = capture_end(&capture, buffer, sizeof(buffer));
	ASSERT_TRUE(length >= 0);
	ASSERT_TRUE(strstr(buffer, "debugmsg") == NULL);

	ASSERT_EQ_INT(capture_begin(&capture), 0);
	sessd_log_info("infomsg");
	length = capture_end(&capture, buffer, sizeof(buffer));
	ASSERT_TRUE(length >= 0);
	ASSERT_TRUE(strstr(buffer, "infomsg") != NULL);

	ASSERT_EQ_INT(sessd_log_shutdown(), SESSD_OK);
	return 0;
}

static int
test_daemon_mode_does_not_write_stderr(void)
{
	struct stderr_capture capture;
	char                  buffer[1024];
	ssize_t               length;

	ASSERT_EQ_INT(sessd_log_init(false, LOG_INFO), SESSD_OK);

	ASSERT_EQ_INT(capture_begin(&capture), 0);
	sessd_log_error("errmsg");
	length = capture_end(&capture, buffer, sizeof(buffer));
	ASSERT_TRUE(length >= 0);
	ASSERT_TRUE(strstr(buffer, "errmsg") == NULL);

	sessd_log_debug("debugmsg");
	ASSERT_EQ_INT(sessd_log_shutdown(), SESSD_OK);
	return 0;
}

static void *
security_invalid_priority_worker(void *arg)
{
	(void)arg;
	sessd_log_security(999, "invalid-priority-test");
	return NULL;
}

static int
test_security_invalid_priority_warning_once(void)
{
	enum { THREAD_COUNT = 10 };
	pthread_t             threads[THREAD_COUNT];
	struct stderr_capture capture;
	char                  buffer[1024];
	ssize_t               length;
	size_t                warnings = 0;
	const char           *cursor;

	ASSERT_EQ_INT(sessd_log_init(false, LOG_INFO), SESSD_OK);
	atomic_store_explicit(&record_calls, false, memory_order_relaxed);
	ASSERT_EQ_INT(capture_begin(&capture), 0);
	for (size_t index = 0; index < THREAD_COUNT; ++index) {
		ASSERT_EQ_INT(pthread_create(&threads[index], NULL,
		                             security_invalid_priority_worker, NULL),
		              0);
	}
	for (size_t index = 0; index < THREAD_COUNT; ++index) {
		ASSERT_EQ_INT(pthread_join(threads[index], NULL), 0);
	}
	length = capture_end(&capture, buffer, sizeof(buffer));
	atomic_store_explicit(&record_calls, true, memory_order_relaxed);
	ASSERT_TRUE(length >= 0);
	for (cursor = buffer; (cursor = strstr(cursor, "invalid priority 999")) != NULL;
	     cursor += strlen("invalid priority 999")) {
		warnings += 1U;
	}
	ASSERT_EQ_INT((int)warnings, 1);
	ASSERT_EQ_INT(sessd_log_shutdown(), SESSD_OK);
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_setlogmask_and_foreground),
	RUN_TEST(test_daemon_mode_does_not_write_stderr),
	RUN_TEST(test_security_facility),
	RUN_TEST(test_structured_json),
	RUN_TEST(test_audit_records),
	RUN_TEST(test_log_level_filters_debug),
	RUN_TEST(test_security_invalid_priority_warning_once),
};

TEST_MAIN(cases)
