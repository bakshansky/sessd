/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "sessd/daemon.h"

enum detach_scenario {
	SCENARIO_NORMAL,
	SCENARIO_FIRST_FORK_FAIL,
	SCENARIO_SETSID_FAIL,
	SCENARIO_SECOND_FORK_FAIL,
	SCENARIO_DUP2_FAIL,
	SCENARIO_WRITE_FAIL,
	SCENARIO_OPEN_FAIL,
	SCENARIO_READ_TIMEOUT,
};

static enum detach_scenario g_scenario;
static int                  g_fork_calls;
static char                 g_start_cwd[PATH_MAX];
static pid_t                g_start_sid;

// NOLINTBEGIN(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

pid_t   __wrap_fork(void);
int     __wrap_setsid(void);
int     __wrap_dup2(int oldfd, int newfd);
ssize_t __wrap_write(int fd, const void *buffer, size_t size);
int     __wrap_open(const char *path, int flags, ...);
int     __wrap_poll(struct pollfd *fds, nfds_t count, int timeout);

/* glibc-only; musl has no open64/FORTIFY_chk redirects. */
#ifdef __GLIBC__
int __wrap_open64(const char *path, int flags, ...);
int __wrap___open_2(const char *path, int flags);
int __wrap___open64_2(const char *path, int flags);
int __wrap___poll_chk(struct pollfd *fds, nfds_t count, int timeout, size_t fds_size);
#endif

pid_t   __real_fork(void);
int     __real_setsid(void);
int     __real_dup2(int oldfd, int newfd);
ssize_t __real_write(int fd, const void *buffer, size_t size);
int     __real_open(const char *path, int flags, ...);
int     __real_poll(struct pollfd *fds, nfds_t count, int timeout);

/* glibc-only; musl has no open64/FORTIFY_chk redirects. */
#ifdef __GLIBC__
int __real___poll_chk(struct pollfd *fds, nfds_t count, int timeout, size_t fds_size);
#endif

pid_t
__wrap_fork(void)
{
	g_fork_calls += 1;
	if (g_scenario == SCENARIO_FIRST_FORK_FAIL && g_fork_calls == 1) {
		errno = EAGAIN;
		return -1;
	}
	if (g_scenario == SCENARIO_SECOND_FORK_FAIL && g_fork_calls == 2) {
		errno = EAGAIN;
		return -1;
	}
	return __real_fork();
}

int
__wrap_setsid(void)
{
	if (g_scenario == SCENARIO_SETSID_FAIL) {
		errno = EPERM;
		return -1;
	}
	return __real_setsid();
}

int
__wrap_dup2(int oldfd, int newfd)
{
	if (g_scenario == SCENARIO_DUP2_FAIL) {
		errno = EBADF;
		return -1;
	}
	return __real_dup2(oldfd, newfd);
}

ssize_t
__wrap_write(int fd, const void *buffer, size_t size)
{
	if (g_scenario == SCENARIO_WRITE_FAIL) {
		errno = EPIPE;
		return -1;
	}
	return __real_write(fd, buffer, size);
}

int
__wrap_open(const char *path, int flags, ...)
{
	if (g_scenario == SCENARIO_OPEN_FAIL) {
		errno = EACCES;
		return -1;
	}
	return __real_open(path, flags);
}

/* glibc-only; musl has no open64/FORTIFY_chk redirects. */
#ifdef __GLIBC__
int
__wrap_open64(const char *path, int flags, ...)
{
	if (g_scenario == SCENARIO_OPEN_FAIL) {
		errno = EACCES;
		return -1;
	}
	return __real_open(path, flags);
}

int
__wrap___open_2(const char *path, int flags)
{
	return __wrap_open(path, flags);
}

int
__wrap___open64_2(const char *path, int flags)
{
	return __wrap_open64(path, flags);
}
#endif

int
__wrap_poll(struct pollfd *fds, nfds_t count, int timeout)
{
	(void)fds;
	(void)count;
	(void)timeout;
	return g_scenario == SCENARIO_READ_TIMEOUT ? 0 : 1;
}

/* glibc-only; musl has no open64/FORTIFY_chk redirects. */
#ifdef __GLIBC__
int
__wrap___poll_chk(struct pollfd *fds, nfds_t count, int timeout, size_t fds_size)
{
	(void)fds;
	(void)count;
	(void)timeout;
	(void)fds_size;
	return g_scenario == SCENARIO_READ_TIMEOUT ? 0 : 1;
}
#endif

static const struct {
	const char          *name;
	enum detach_scenario scenario;
} scenario_names[] = {
	{ "normal", SCENARIO_NORMAL },
	{ "first_fork_fail", SCENARIO_FIRST_FORK_FAIL },
	{ "setsid_fail", SCENARIO_SETSID_FAIL },
	{ "second_fork_fail", SCENARIO_SECOND_FORK_FAIL },
	{ "dup2_fail", SCENARIO_DUP2_FAIL },
	{ "write_fail", SCENARIO_WRITE_FAIL },
	{ "open_fail", SCENARIO_OPEN_FAIL },
	{ "read_timeout", SCENARIO_READ_TIMEOUT },
	{ "handshake_ok", SCENARIO_NORMAL },
	{ "handshake_fail", SCENARIO_SETSID_FAIL },
	{ "grandchild_setsid", SCENARIO_NORMAL },
	{ "chdir_not_called", SCENARIO_NORMAL },
};

static bool
lookup_scenario(const char *name, enum detach_scenario *out)
{
	for (size_t index = 0; index < SESSD_ARRAY_SIZE(scenario_names); ++index) {
		if (strcmp(scenario_names[index].name, name) == 0) {
			*out = scenario_names[index].scenario;
			return true;
		}
	}
	return false;
}

static void
write_report(int fd, const char *text)
{
	size_t length = strlen(text);
	size_t written = 0;

	while (written < length) {
		/* Bypass the wrapped write: SCENARIO_WRITE_FAIL fakes EPIPE to test
		 * the daemon, but the report pipe must still carry the result out. */
		ssize_t count = __real_write(fd, text + written, length - written);

		if (count <= 0) {
			break;
		}
		written += (size_t)count;
	}
}

static void
run_outer_child(int report_fd, pid_t parent_pid)
{
	int   rc;
	char  report[256];
	int   zombie = 0;
	pid_t reaped;

	(void)close(STDIN_FILENO);
	(void)close(STDERR_FILENO);
	g_fork_calls = 0;
	rc = daemon_detach();
	reaped = waitpid(-1, NULL, WNOHANG);
	if (reaped > 0) {
		zombie = 1;
	}
	if (rc == 0) {
		char  cwd[PATH_MAX];
		pid_t sid = getsid(0);
		int   session_changed = sid != g_start_sid ? 1 : 0;
		int   session_leader = sid == getpid() ? 1 : 0;
		int   pid_differs = getpid() != parent_pid ? 1 : 0;
		int   cwd_ok =
			getcwd(cwd, sizeof(cwd)) != NULL && strcmp(cwd, g_start_cwd) == 0 ? 1 : 0;

		(void)snprintf(report, sizeof(report),
		               "rc=0 zombie=%d session_changed=%d session_leader=%d pid_differs=%d "
		               "cwd_ok=%d\n",
		               zombie, session_changed, session_leader, pid_differs, cwd_ok);
	} else {
		(void)snprintf(report, sizeof(report), "rc=%d zombie=%d\n", rc, zombie);
	}
	write_report(report_fd, report);
	(void)close(report_fd);
	_exit(0);
}

int
main(int argc, char **argv)
{
	static const char    prefix[] = "scenario=";
	enum detach_scenario scenario;
	char                 report[256];
	int                  report_pipe[2];
	pid_t                parent_pid = getpid();
	pid_t                child;
	size_t               used = 0;

	if (argc != 3 || strcmp(argv[1], "--scenario") != 0 ||
	    !lookup_scenario(argv[2], &scenario)) {
		return 2;
	}
	if (getcwd(g_start_cwd, sizeof(g_start_cwd)) == NULL) {
		return 1;
	}
	g_start_sid = getsid(0);
	g_scenario = scenario;
	if (pipe(report_pipe) != 0) {
		return 1;
	}
	child = __real_fork();
	if (child < 0) {
		return 1;
	}
	if (child == 0) {
		(void)close(report_pipe[0]);
		run_outer_child(report_pipe[1], parent_pid);
	}
	(void)close(report_pipe[1]);
	while (used + 1U < sizeof(report)) {
		ssize_t count = read(report_pipe[0], report + used, sizeof(report) - used - 1U);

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
	report[used] = '\0';
	(void)close(report_pipe[0]);
	(void)waitpid(child, NULL, 0);
	{
		const char *result = report;

		if (scenario == SCENARIO_READ_TIMEOUT) {
			char *failure = strstr(report, "rc=-110");

			if (failure != NULL) {
				char *newline = strchr(failure, '\n');

				if (newline != NULL) {
					newline[1] = '\0';
				}
				result = failure;
			}
		}
		(void)printf("%s%s\n", prefix, argv[2]);
		(void)printf("result=%s", result);
	}
	return 0;
}

// NOLINTEND(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
