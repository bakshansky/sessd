/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "sessd/common.h"
#include "sessd/daemon.h"
#include "sessd/db.h"
#include "sessd/log.h"
#include "sessd/pid_monitor.h"
#include "sessd/session.h"
#include "sessd/shadow.h"

/* Compile daemon.c directly into this translation unit. The linker --wrap
 * symbols below must therefore intercept calls made from these definitions,
 * and the static handler/flag state must be directly observable by T5. */
// NOLINTNEXTLINE(bugprone-suspicious-include): compile daemon.c under test-visible names.
#include "../../src/daemon.c"

/* Shared test state. Every flag is armed only by the test that needs it so
 * the wraps stay inert in unrelated cases. */

static volatile bool g_shrink_signal_pipe;
static volatile bool g_async_check_active;
static volatile bool g_unsafe_called;
static volatile int  g_poll_eintr_budget;
static volatile int  g_read_eintr_budget;

static int  g_shadow_fd_a = -1;
static int  g_shadow_fd_b = -1;
static int  g_shadow_notify_fd = -1;
static int  g_shadow_reads_a;
static int  g_shadow_reads_b;
static bool g_shadow_swapped;
static char g_shadow_dummy;

static int reload_notify_fd = -1;

static int
reload_notifier(void *userdata)
{
	char    byte = 'R';
	ssize_t written;

	(void)userdata;
	if (reload_notify_fd < 0) {
		return 0;
	}
	do {
		written = write(reload_notify_fd, &byte, 1U);
	} while (written < 0 && errno == EINTR);
	return 0;
}

/* Linker wraps. */

// NOLINTBEGIN(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

/* The __real_* aliases are synthesized by ld's --wrap. Normal references to
 * the wrapped libc symbols come from daemon.c (included above) and the helper
 * functions in this test, so every alias has a real call site to bind to. */
int __real_pipe(int fds[2]);
int __real_poll(struct pollfd *fds, nfds_t count, int timeout);
/* glibc-only FORTIFY_SOURCE redirects; musl has no __poll_chk. */
#ifdef __GLIBC__
int __real___poll_chk(struct pollfd *fds, nfds_t count, int timeout, size_t fds_size);
#endif
ssize_t __real_read(int fd, void *buffer, size_t count);
/* glibc-only FORTIFY_SOURCE redirects; musl has no __read_chk. */
#ifdef __GLIBC__
ssize_t __real___read_chk(int fd, void *buffer, size_t count, size_t buffer_size);
#endif
void *__real_malloc(size_t size);
char *__real_strsignal(int signo);
int   __wrap_pipe(int fds[2]);
int   __wrap_poll(struct pollfd *fds, nfds_t count, int timeout);
/* glibc-only FORTIFY_SOURCE redirects; musl has no __poll_chk. */
#ifdef __GLIBC__
int __wrap___poll_chk(struct pollfd *fds, nfds_t count, int timeout, size_t fds_size);
#endif
ssize_t __wrap_read(int fd, void *buffer, size_t count);
/* glibc-only FORTIFY_SOURCE redirects; musl has no __read_chk. */
#ifdef __GLIBC__
ssize_t __wrap___read_chk(int fd, void *buffer, size_t count, size_t buffer_size);
#endif
void *__wrap_malloc(size_t size);
char *__wrap_strsignal(int signo);
void  __real_sessd_log_info(const char *format, ...);
void  __wrap_sessd_log_info(const char *format, ...);
int   __real_sessd_shadow_inotify_fd(const struct sessd_shadow *shadow);
int   __wrap_sessd_shadow_inotify_fd(const struct sessd_shadow *shadow);
int   __real_sessd_shadow_process_events(struct sessd_shadow *shadow, int revents);
int   __wrap_sessd_shadow_process_events(struct sessd_shadow *shadow, int revents);

int
__wrap_pipe(int fds[2])
{
	int rc = __real_pipe(fds);

	if (rc == 0 && g_shrink_signal_pipe) {
		/* T1: force the self-pipe below the number of SIGHUPs we deliver. */
		(void)fcntl(fds[0], F_SETPIPE_SZ, 4096);
		(void)fcntl(fds[1], F_SETPIPE_SZ, 4096);
	}
	return rc;
}

int
__wrap_poll(struct pollfd *fds, nfds_t count, int timeout)
{
	if (g_poll_eintr_budget > 0) {
		g_poll_eintr_budget -= 1;
		errno = EINTR;
		return -1;
	}
	return __real_poll(fds, count, timeout);
}

/* glibc-only; musl has no __poll_chk FORTIFY_SOURCE redirect. */
#ifdef __GLIBC__
int
__wrap___poll_chk(struct pollfd *fds, nfds_t count, int timeout, size_t fds_size)
{
	if (g_poll_eintr_budget > 0) {
		g_poll_eintr_budget -= 1;
		errno = EINTR;
		return -1;
	}
	return __real___poll_chk(fds, count, timeout, fds_size);
}
#endif

ssize_t
__wrap_read(int fd, void *buffer, size_t count)
{
	if (g_read_eintr_budget > 0) {
		g_read_eintr_budget -= 1;
		errno = EINTR;
		return -1;
	}
	return __real_read(fd, buffer, count);
}

/* glibc-only; musl has no __read_chk FORTIFY_SOURCE redirect. */
#ifdef __GLIBC__
ssize_t
__wrap___read_chk(int fd, void *buffer, size_t count, size_t buffer_size)
{
	(void)buffer_size;
	if (g_read_eintr_budget > 0) {
		g_read_eintr_budget -= 1;
		errno = EINTR;
		return -1;
	}
	return __real_read(fd, buffer, count);
}
#endif

void *
__wrap_malloc(size_t size)
{
	if (g_async_check_active) {
		g_unsafe_called = true;
	}
	return __real_malloc(size);
}

char *
__wrap_strsignal(int signo)
{
	if (g_async_check_active) {
		g_unsafe_called = true;
	}
	return __real_strsignal(signo);
}

void
__wrap_sessd_log_info(const char *format, ...)
{
	(void)format;
	if (g_async_check_active) {
		g_unsafe_called = true;
	}
}

int
__wrap_sessd_shadow_inotify_fd(const struct sessd_shadow *shadow)
{
	(void)shadow;
	return g_shadow_swapped ? g_shadow_fd_b : g_shadow_fd_a;
}

int
__wrap_sessd_shadow_process_events(struct sessd_shadow *shadow, int revents)
{
	unsigned char byte = 0;
	int           fd;
	int           flags;
	ssize_t       count;

	(void)shadow;
	(void)revents;
	fd = g_shadow_swapped ? g_shadow_fd_b : g_shadow_fd_a;
	if (fd < 0) {
		return 0;
	}
	flags = fcntl(fd, F_GETFL);
	if (flags >= 0) {
		(void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
	}
	count = read(fd, &byte, 1U);
	if (count == 1) {
		if (g_shadow_swapped) {
			g_shadow_reads_b += 1;
			if (g_shadow_notify_fd >= 0) {
				ssize_t written = write(g_shadow_notify_fd, "S", 1U);

				(void)written;
			}
		} else {
			g_shadow_reads_a += 1;
		}
	}
	return 0;
}

// NOLINTEND(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

/* Helpers. */

static void
child_prepare_ready(int ready_write_fd)
{
	char value[16];

	(void)snprintf(value, sizeof(value), "%d", ready_write_fd);
	(void)setenv("SESSD_READY_FD", value, 1);
}

static int
parent_wait_ready(int ready_read_fd)
{
	char    byte = 0;
	ssize_t count;

	do {
		count = read(ready_read_fd, &byte, 1U);
	} while (count < 0 && errno == EINTR);
	return count == 1 ? 0 : -1;
}

static int
write_all(int fd, const void *data, size_t length)
{
	const unsigned char *bytes = (const unsigned char *)data;
	size_t               written = 0U;

	while (written < length) {
		ssize_t count = write(fd, bytes + written, length - written);

		if (count < 0) {
			if (errno == EINTR) {
				continue;
			}
			return -errno;
		}
		if (count == 0) {
			return -EIO;
		}
		written += (size_t)count;
	}
	return 0;
}

static int
read_byte_timeout(int fd, int timeout_ms, char *out)
{
	struct pollfd descriptor = { .fd = fd, .events = POLLIN, .revents = 0 };
	int           ready;
	ssize_t       count;

	do {
		ready = poll(&descriptor, 1, timeout_ms);
	} while (ready < 0 && errno == EINTR);
	if (ready < 0) {
		return -errno;
	}
	if (ready == 0) {
		return -ETIMEDOUT;
	}
	do {
		count = read(fd, out, 1U);
	} while (count < 0 && errno == EINTR);
	if (count < 0) {
		return -errno;
	}
	if (count == 0) {
		return -EPIPE;
	}
	return 0;
}

static int
wait_for_child(pid_t pid, int *status)
{
	pid_t result;

	do {
		result = waitpid(pid, status, 0);
	} while (result < 0 && errno == EINTR);
	return result == pid ? 0 : -1;
}

static int
count_open_fds(void)
{
	int count = 0;

	for (int fd = 0; fd < 1024; ++fd) {
		if (fcntl(fd, F_GETFD) >= 0) {
			count += 1;
		}
	}
	return count;
}

static void
nap(long nanoseconds)
{
	struct timespec delay = { .tv_sec = 0, .tv_nsec = nanoseconds };

	(void)nanosleep(&delay, NULL);
}

/* T1 - saturated self-pipe. */

static int  g_gate_fd = -1;
static bool g_gate_consumed;

static int
gated_reloader(void *userdata)
{
	char    byte = 0;
	ssize_t count;

	(void)userdata;
	if (!g_gate_consumed) {
		g_gate_consumed = true;
		do {
			count = read(g_gate_fd, &byte, 1U);
		} while (count < 0 && errno == EINTR);
	}
	return reload_notifier(NULL);
}

static int
test_saturated_self_pipe(void)
{
	int               gate[2];
	int               ready[2];
	int               notify[2];
	int               status = 0;
	pid_t             pid;
	char              byte = 0;
	struct pollfd     descriptor;
	struct daemon_ctx ctx = { 0 };

	ASSERT_EQ_INT(pipe(gate), 0);
	ASSERT_EQ_INT(pipe(ready), 0);
	ASSERT_EQ_INT(pipe(notify), 0);

	pid = fork();
	ASSERT_TRUE(pid >= 0);
	if (pid == 0) {
		int rc;

		(void)close(gate[1]);
		(void)close(ready[0]);
		(void)close(notify[0]);
		g_gate_fd = gate[0];
		g_gate_consumed = false;
		reload_notify_fd = notify[1];
		ctx.reload = gated_reloader;
		child_prepare_ready(ready[1]);
		g_shrink_signal_pipe = true;
		(void)alarm(20);
		rc = daemon_run(&ctx);
		_exit(rc == 0 ? 0 : 1);
	}

	(void)close(gate[0]);
	(void)close(ready[1]);
	(void)close(notify[1]);
	g_shrink_signal_pipe = false;
	ASSERT_EQ_INT(parent_wait_ready(ready[0]), 0);

	/* 5000 SIGHUPs against a 4096-byte pipe: writes past capacity return
	 * EAGAIN, but the g_reload_pending OR flag must survive. */
	for (int index = 0; index < 5000; ++index) {
		(void)kill(pid, SIGHUP);
	}
	ASSERT_EQ_INT(write_all(gate[1], "G", 1U), 0);

	descriptor.fd = notify[0];
	descriptor.events = POLLIN;
	descriptor.revents = 0;
	{
		int ready_count;

		do {
			ready_count = poll(&descriptor, 1, 5000);
		} while (ready_count < 0 && errno == EINTR);
		ASSERT_TRUE(ready_count > 0);
	}
	ASSERT_EQ_INT(read(notify[0], &byte, 1U), 1);
	ASSERT_EQ_INT(byte, (int)'R');

	ASSERT_EQ_INT(kill(pid, SIGTERM), 0);
	ASSERT_EQ_INT(wait_for_child(pid, &status), 0);
	ASSERT_TRUE(WIFEXITED(status));
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);

	(void)close(gate[1]);
	(void)close(ready[0]);
	(void)close(notify[0]);
	return 0;
}

/* T2 - reload/clear window under a batched signal storm. */

#define SESSD_STORM_BATCHES 8

static int g_storm_batch;
static int g_storm_notify_fd;

static int
storm_reloader(void *userdata)
{
	char byte = 'R';

	(void)userdata;
	g_storm_batch += 1;
	/* A batch of signals lands while the reload callback is running: the
	 * handler must re-arm g_reload_pending for the next loop iteration. */
	for (int index = 0; index < 3; ++index) {
		(void)kill(getpid(), SIGHUP);
		if ((index & 1) == 0) {
			nap(0);
		} else {
			nap(1000);
		}
	}
	{
		ssize_t written = write(g_storm_notify_fd, &byte, 1U);

		(void)written;
	}
	if (g_storm_batch >= SESSD_STORM_BATCHES) {
		(void)kill(getpid(), SIGTERM);
	}
	return 0;
}

static int
test_reload_clear_window(void)
{
	int               ready[2];
	int               notify[2];
	int               status = 0;
	pid_t             pid;
	struct daemon_ctx ctx = { 0 };

	ASSERT_EQ_INT(pipe(ready), 0);
	ASSERT_EQ_INT(pipe(notify), 0);

	pid = fork();
	ASSERT_TRUE(pid >= 0);
	if (pid == 0) {
		int rc;

		(void)close(ready[0]);
		(void)close(notify[0]);
		g_storm_batch = 0;
		g_storm_notify_fd = notify[1];
		ctx.reload = storm_reloader;
		child_prepare_ready(ready[1]);
		(void)alarm(20);
		rc = daemon_run(&ctx);
		_exit(rc == 0 ? 0 : 1);
	}

	(void)close(ready[1]);
	(void)close(notify[1]);
	ASSERT_EQ_INT(parent_wait_ready(ready[0]), 0);
	ASSERT_EQ_INT(kill(pid, SIGHUP), 0);

	/* One byte per reload; the final read is bounded so a lost batch fails
	 * the test instead of hanging it. */
	for (int index = 0; index < SESSD_STORM_BATCHES; ++index) {
		char byte = 0;

		ASSERT_EQ_INT(read_byte_timeout(notify[0], 3000, &byte), 0);
		ASSERT_EQ_INT(byte, (int)'R');
	}

	ASSERT_EQ_INT(wait_for_child(pid, &status), 0);
	ASSERT_TRUE(WIFEXITED(status));
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);

	(void)close(ready[0]);
	(void)close(notify[0]);
	return 0;
}

/* T3 - SIGBUS crash consistency. */

static int g_crash_report_fd = -1;

static int
crash_reloader(void *userdata)
{
	struct sigaction current = { 0 };
	char             byte;

	(void)userdata;
	byte = sigaction(SIGPIPE, NULL, &current) == 0 && current.sa_handler == SIG_IGN ? 'P' : 'X';
	{
		ssize_t written = write(g_crash_report_fd, &byte, 1U);

		(void)written;
	}
	/* Unblock the pending SIGBUS: the default disposition must kill the
	 * daemon without running any clean-shutdown path. */
	{
		sigset_t unblock;

		(void)sigemptyset(&unblock);
		(void)sigaddset(&unblock, SIGBUS);
		(void)sigprocmask(SIG_UNBLOCK, &unblock, NULL);
	}
	return 0;
}

static int
test_sigbus_crash_consistency(void)
{
	/* Sanitizers intercept SIGBUS and convert it into their own abort,
	 * so the native signal-disposition assertion is not meaningful there. */
	if (getenv("SESSD_TEST_SANITIZER_NO_SIGBUS") != NULL) {
		return 77;
	}
	char              directory[] = "/tmp/sessd-signal-races-XXXXXX";
	char              marker[SESSD_MAX_PATH_LEN + 32U];
	int               ready[2];
	int               report[2];
	int               status = 0;
	pid_t             pid;
	char              byte = 0;
	struct stat       information;
	struct daemon_ctx ctx = { 0 };

	if (mkdtemp(directory) == NULL) {
		return 1;
	}
	{
		int written = snprintf(marker, sizeof(marker), "%s/.clean_shutdown", directory);

		ASSERT_TRUE(written > 0 && (size_t)written < sizeof(marker));
	}
	ASSERT_EQ_INT(pipe(ready), 0);
	ASSERT_EQ_INT(pipe(report), 0);

	pid = fork();
	ASSERT_TRUE(pid >= 0);
	if (pid == 0) {
		sigset_t blocked;
		int      rc;

		(void)close(ready[0]);
		(void)close(report[0]);
		g_crash_report_fd = report[1];
		ctx.reload = crash_reloader;
		child_prepare_ready(ready[1]);
		(void)sigemptyset(&blocked);
		(void)sigaddset(&blocked, SIGBUS);
		(void)sigprocmask(SIG_BLOCK, &blocked, NULL);
		(void)alarm(20);
		rc = daemon_run(&ctx);
		(void)rc;
		_exit(1);
	}

	(void)close(ready[1]);
	(void)close(report[1]);
	ASSERT_EQ_INT(parent_wait_ready(ready[0]), 0);

	for (int index = 0; index < 5; ++index) {
		(void)kill(pid, SIGBUS);
	}
	ASSERT_EQ_INT(kill(pid, SIGHUP), 0);
	ASSERT_EQ_INT(read_byte_timeout(report[0], 3000, &byte), 0);
	ASSERT_EQ_INT(byte, (int)'P');

	ASSERT_EQ_INT(wait_for_child(pid, &status), 0);
	ASSERT_TRUE(WIFSIGNALED(status));
	ASSERT_EQ_INT(WTERMSIG(status), SIGBUS);
	ASSERT_TRUE(stat(marker, &information) != 0);
	ASSERT_EQ_INT(errno, ENOENT);

	(void)close(ready[0]);
	(void)close(report[0]);
	(void)rmdir(directory);
	return 0;
}

/* T4 - stale inotify fd after a reload in the same poll tick as SIGHUP. */

#ifdef HAVE_SHADOW
static int  g_shadow_write_b = -1;
static int  g_shadow_gate_fd = -1;
static bool g_shadow_gate_consumed;

static int
swap_reloader(void *userdata)
{
	ssize_t written;

	(void)userdata;
	if (!g_shadow_gate_consumed) {
		char byte = 0;

		g_shadow_gate_consumed = true;
		do {
			written = read(g_shadow_gate_fd, &byte, 1U);
		} while (written < 0 && errno == EINTR);
	}
	g_shadow_swapped = true;
	/* The fd swap also re-arms an event on the new descriptor B. */
	written = write(g_shadow_write_b, "E", 1U);
	(void)written;
	written = write(g_shadow_notify_fd, "R", 1U);
	(void)written;
	return 0;
}
#endif

static int
test_stale_inotify_fd(void)
{
#ifdef HAVE_SHADOW
	int               pipe_a[2];
	int               pipe_b[2];
	int               ready[2];
	int               notify[2];
	int               gate[2];
	int               report[2];
	int               status = 0;
	pid_t             pid;
	char              bytes[4];
	char              report_text[64];
	size_t            received = 0U;
	struct daemon_ctx ctx = { 0 };

	ASSERT_EQ_INT(pipe(pipe_a), 0);
	ASSERT_EQ_INT(pipe(pipe_b), 0);
	ASSERT_EQ_INT(pipe(ready), 0);
	ASSERT_EQ_INT(pipe(notify), 0);
	ASSERT_EQ_INT(pipe(gate), 0);
	ASSERT_EQ_INT(pipe(report), 0);

	pid = fork();
	ASSERT_TRUE(pid >= 0);
	if (pid == 0) {
		int rc;

		(void)close(pipe_a[1]);
		(void)close(ready[0]);
		(void)close(notify[0]);
		(void)close(gate[1]);
		(void)close(report[0]);
		g_shadow_fd_a = pipe_a[0];
		g_shadow_fd_b = pipe_b[0];
		g_shadow_write_b = pipe_b[1];
		g_shadow_notify_fd = notify[1];
		g_shadow_reads_a = 0;
		g_shadow_reads_b = 0;
		g_shadow_swapped = false;
		g_shadow_gate_fd = gate[0];
		g_shadow_gate_consumed = false;
		ctx.shadow = (struct sessd_shadow *)&g_shadow_dummy;
		ctx.reload = swap_reloader;
		child_prepare_ready(ready[1]);
		(void)alarm(20);
		rc = daemon_run(&ctx);
		(void)snprintf(report_text, sizeof(report_text), "%d/%d/%d", g_shadow_reads_a,
		               g_shadow_reads_b, rc);
		(void)write_all(report[1], report_text, strlen(report_text));
		_exit(rc == 0 ? 0 : 1);
	}

	(void)close(pipe_a[0]);
	(void)close(pipe_b[0]);
	(void)close(ready[1]);
	(void)close(notify[1]);
	(void)close(gate[0]);
	(void)close(report[1]);
	g_shadow_write_b = pipe_b[1];
	ASSERT_EQ_INT(parent_wait_ready(ready[0]), 0);
	ASSERT_EQ_INT(kill(pid, SIGHUP), 0);
	/* Hold the reload inside handle_signal_pipe() until both descriptors are
	 * readable, so the stale poll set must be discarded and rebuilt. */
	{
		struct pollfd descriptors[2] = {
			{ .fd = pipe_a[1], .events = POLLOUT, .revents = 0 },
			{ .fd = pipe_b[1], .events = POLLOUT, .revents = 0 },
		};

		ASSERT_TRUE(poll(descriptors, 2, 3000) == 2);
	}
	ASSERT_EQ_INT(write_all(gate[1], "G", 1U), 0);

	/* 'R' from the reload, then 'S' from processing the new fd B. */
	ASSERT_EQ_INT(read_byte_timeout(notify[0], 3000, &bytes[0]), 0);
	ASSERT_EQ_INT(bytes[0], (int)'R');
	ASSERT_EQ_INT(read_byte_timeout(notify[0], 3000, &bytes[1]), 0);
	ASSERT_EQ_INT(bytes[1], (int)'S');

	ASSERT_EQ_INT(kill(pid, SIGTERM), 0);
	ASSERT_EQ_INT(wait_for_child(pid, &status), 0);
	ASSERT_TRUE(WIFEXITED(status));
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);

	while (received + 1U < sizeof(report_text)) {
		ssize_t count = read(report[0], report_text + received,
		                     sizeof(report_text) - received - 1U);

		if (count <= 0) {
			break;
		}
		received += (size_t)count;
	}
	report_text[received] = '\0';
	ASSERT_TRUE(strcmp(report_text, "0/1/0") == 0);

	(void)close(pipe_a[1]);
	(void)close(pipe_b[1]);
	(void)close(ready[0]);
	(void)close(notify[0]);
	(void)close(gate[1]);
	(void)close(report[0]);
	return 0;
#else
	(void)g_shadow_dummy;
	return 0;
#endif
}

/* T5 - async-signal-safety of on_signal(), with daemon.c in this TU. */

static int
test_signal_handler_async_safe(void)
{
	int           signal_pipe[2];
	unsigned char byte = 0;
	int           saved_errno;
	ssize_t       count;

	ASSERT_EQ_INT(pipe(signal_pipe), 0);
	g_signal_pipe_write_fd = signal_pipe[1];
	g_shutdown_requested = 0;
	g_reload_pending = 0;
	g_unsafe_called = false;
	g_async_check_active = true;
	errno = EDOM;
	on_signal(SIGHUP);
	saved_errno = errno;
	g_async_check_active = false;

	ASSERT_EQ_INT(saved_errno, EDOM);
	ASSERT_TRUE(!g_unsafe_called);
	ASSERT_TRUE(g_reload_pending != 0);
	{
		int flags = fcntl(signal_pipe[0], F_GETFL);

		if (flags >= 0) {
			(void)fcntl(signal_pipe[0], F_SETFL, flags | O_NONBLOCK);
		}
	}
	count = read(signal_pipe[0], &byte, 1U);
	ASSERT_EQ_INT(count, 1);
	ASSERT_EQ_INT(byte, (int)SIGHUP);

	g_signal_pipe_write_fd = -1;
	g_reload_pending = 0;
	(void)close(signal_pipe[0]);
	(void)close(signal_pipe[1]);
	return 0;
}

/* T6 - 100 detach iterations with stdio relocation and EINTR storms. */

#define SESSD_DETACH_ITERATIONS 100

static int
fd_is_devnull(int fd)
{
	struct stat target = { 0 };
	struct stat current = { 0 };

	if (stat("/dev/null", &target) != 0 || fstat(fd, &current) != 0) {
		return 0;
	}
	return S_ISCHR(current.st_mode) && current.st_rdev == target.st_rdev ? 1 : 0;
}

static int
test_fork_storm_detach(void)
{
	int before_fds = count_open_fds();

	for (int iteration = 0; iteration < SESSD_DETACH_ITERATIONS; ++iteration) {
		int    report[2];
		pid_t  worker;
		int    status = 0;
		char   message[128];
		size_t used = 0U;

		ASSERT_EQ_INT(pipe(report), 0);
		if (report[1] <= STDERR_FILENO) {
			int moved = fcntl(report[1], F_DUPFD_CLOEXEC, STDERR_FILENO + 1);

			ASSERT_TRUE(moved >= 0);
			(void)close(report[1]);
			report[1] = moved;
		}

		g_poll_eintr_budget = 3;
		g_read_eintr_budget = 2;
		worker = fork();
		ASSERT_TRUE(worker >= 0);
		if (worker == 0) {
			int   rc;
			int   after;
			int   relocated;
			int   zombie;
			int   before = count_open_fds();
			pid_t reaped;

			(void)close(report[0]);
			/* Keep the report pipe above stderr: daemon_detach() relocates
			 * stdio onto /dev/null, which would otherwise clobber it. */
			if (report[1] <= STDERR_FILENO) {
				int moved = fcntl(report[1], F_DUPFD_CLOEXEC, STDERR_FILENO + 1);

				ASSERT_TRUE(moved >= 0);
				(void)close(report[1]);
				report[1] = moved;
			}
			before = count_open_fds();
			rc = daemon_detach();
			after = count_open_fds();
			relocated = fd_is_devnull(STDIN_FILENO) && fd_is_devnull(STDOUT_FILENO) &&
			                            fd_is_devnull(STDERR_FILENO)
			                    ? 1
			                    : 0;
			reaped = waitpid(-1, NULL, WNOHANG);
			zombie = reaped > 0 ? 1 : 0;
			(void)snprintf(message, sizeof(message),
			               "rc=%d zombie=%d relocate=%d %d=%d\n", rc, zombie, relocated,
			               before, after);
			(void)write_all(report[1], message, strlen(message));
			(void)close(report[1]);
			_exit(0);
		}

		(void)close(report[1]);
		g_poll_eintr_budget = 0;
		g_read_eintr_budget = 0;
		while (used + 1U < sizeof(message)) {
			ssize_t count =
				read(report[0], message + used, sizeof(message) - used - 1U);

			if (count < 0) {
				if (errno == EINTR) {
					continue;
				}
				break;
			}
			if (count == 0) {
				break;
			}
			used += (size_t)count;
		}
		message[used] = '\0';
		(void)close(report[0]);
		ASSERT_EQ_INT(wait_for_child(worker, &status), 0);
		ASSERT_TRUE(WIFEXITED(status));
		ASSERT_EQ_INT(WEXITSTATUS(status), 0);
		ASSERT_TRUE(strstr(message, "rc=0 zombie=0 relocate=1 ") != NULL);
		ASSERT_TRUE(strstr(message, " ") != NULL);
		{
			const char *equal = strchr(message, '=');

			ASSERT_TRUE(equal != NULL);
			equal = strchr(equal + 1, '=');
			ASSERT_TRUE(equal != NULL);
			ASSERT_TRUE(strchr(equal + 1, '=') != NULL);
		}
		{
			int before_iteration = 0;
			int after_iteration = 0;

			ASSERT_EQ_INT(sscanf(message, "rc=%*d zombie=%*d relocate=%*d %d=%d",
			                     &before_iteration, &after_iteration),
			              2);
			ASSERT_EQ_INT(before_iteration, after_iteration);
		}
		ASSERT_EQ_INT(count_open_fds(), before_fds);
	}
	return 0;
}

/* T7 - netlink drain property under mixed error conditions. */

#define SESSD_FAKE_NETLINK_FD 55

struct recv_step {
	int   result;
	pid_t pid;
};

static struct recv_step g_steps[64];
static size_t           g_step_count;
static size_t           g_step_index;
static int              g_recv_calls;
static int              g_close_calls;
static bool             g_infinite_eintr;
static bool             g_infinite_events;

static int
fake_read_boot_id(char *out, size_t size)
{
	(void)out;
	(void)size;
	return 0;
}

static int
fake_read_start_ticks(pid_t pid, int64_t *out)
{
	(void)pid;
	*out = 0;
	return 0;
}

static int
fake_probe_alive(pid_t pid)
{
	(void)pid;
	return 0;
}

static int
fake_netlink_open(void)
{
	return SESSD_FAKE_NETLINK_FD;
}

static int
fake_netlink_recv(int fd, pid_t *pid, int64_t *start_ticks, bool *has_start_ticks)
{
	(void)fd;
	g_recv_calls += 1;
	if (g_infinite_eintr) {
		return -EINTR;
	}
	if (g_infinite_events) {
		*pid = 700;
		*start_ticks = 0;
		*has_start_ticks = false;
		return 1;
	}
	if (g_step_index >= g_step_count) {
		return 0;
	}
	{
		struct recv_step step = g_steps[g_step_index];

		g_step_index += 1U;
		if (step.result == 1) {
			*pid = step.pid;
			*start_ticks = 0;
			*has_start_ticks = false;
		}
		return step.result;
	}
}

static void
fake_netlink_close(int fd)
{
	(void)fd;
	g_close_calls += 1;
}

static const struct sessd_pid_monitor_ops fake_ops = {
	.read_boot_id = fake_read_boot_id,
	.read_start_ticks = fake_read_start_ticks,
	.probe_alive = fake_probe_alive,
	.netlink_open = fake_netlink_open,
	.netlink_recv = fake_netlink_recv,
	.netlink_close = fake_netlink_close,
};

static int
insert_process_session(struct sessd_db *db, const char *id, pid_t pid)
{
	struct sessd_event_t event = {
		.event_id = id,
		.session_id = id,
		.timestamp_us = INT64_C(100),
		.type = SESSD_EVENT_LOGIN,
		.status = SESSD_EVENT_CONFIRMED,
		.user = "alice",
		.tty = "pts/0",
		.pid = pid,
	};

	return sessd_db_event_insert(db, &event, NULL);
}

static void
drain_reset(void)
{
	g_step_count = 0U;
	g_step_index = 0U;
	g_recv_calls = 0;
	g_close_calls = 0;
	g_infinite_eintr = false;
	g_infinite_events = false;
}

static int
drain_check(size_t expected_calls, int64_t expected_closed, int expected_fd, int expected_closes)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager session;
	struct sessd_pid_monitor     monitor;
	int64_t                      closed = -1;
	int                          rc;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&session, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	ASSERT_EQ_INT(insert_process_session(db, "nl-a", 700), 0);
	ASSERT_EQ_INT(insert_process_session(db, "nl-b", 701), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_init(&monitor, db, &session, &fake_ops, 1000), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_netlink_fd(&monitor), SESSD_FAKE_NETLINK_FD);

	rc = sessd_pid_monitor_netlink_drain(&monitor, &closed);
	ASSERT_EQ_INT(rc, 0);
	ASSERT_TRUE(g_recv_calls <= 256);
	ASSERT_EQ_INT(g_recv_calls, (int)expected_calls);
	ASSERT_EQ_INT((int)closed, (int)expected_closed);
	ASSERT_EQ_INT(sessd_pid_monitor_netlink_fd(&monitor), expected_fd);
	ASSERT_EQ_INT(g_close_calls, expected_closes);

	sessd_pid_monitor_destroy(&monitor);
	(void)sessd_db_close(db);
	return 0;
}

static int
test_netlink_drain_property(void)
{
	drain_reset();
	g_steps[g_step_count++] = (struct recv_step){ .result = -EINTR };
	g_steps[g_step_count++] = (struct recv_step){ .result = 1, .pid = 700 };
	g_steps[g_step_count++] = (struct recv_step){ .result = -EINTR };
	g_steps[g_step_count++] = (struct recv_step){ .result = 1, .pid = 701 };
	g_steps[g_step_count++] = (struct recv_step){ .result = -ENOBUFS };
	/* EINTR retries, two exits are closed, ENOBUFS keeps the fd. */
	ASSERT_EQ_INT(drain_check(5U, 2, SESSD_FAKE_NETLINK_FD, 0), 0);

	drain_reset();
	g_steps[g_step_count++] = (struct recv_step){ .result = 1, .pid = 700 };
	g_steps[g_step_count++] = (struct recv_step){ .result = -EIO };
	/* EIO closes the fd after accounting for the events already drained. */
	ASSERT_EQ_INT(drain_check(2U, 1, -1, 1), 0);

	drain_reset();
	g_infinite_eintr = true;
	ASSERT_EQ_INT(drain_check(256U, 0, SESSD_FAKE_NETLINK_FD, 0), 0);

	drain_reset();
	g_infinite_events = true;
	/* Endless events are bounded; only the first pid closes a session. */
	ASSERT_EQ_INT(drain_check(256U, 1, SESSD_FAKE_NETLINK_FD, 0), 0);
	drain_reset();
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_saturated_self_pipe),       RUN_TEST(test_reload_clear_window),
	RUN_TEST(test_sigbus_crash_consistency),  RUN_TEST(test_stale_inotify_fd),
	RUN_TEST(test_signal_handler_async_safe), RUN_TEST(test_fork_storm_detach),
	RUN_TEST(test_netlink_drain_property),
};

TEST_MAIN(cases)
