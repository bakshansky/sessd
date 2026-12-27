/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sqlite3.h>
#include <time.h>
#include <unistd.h>

#include "sessd/common.h"
#include "sessd/daemon.h"
#include "sessd/db.h"
#include "sessd/maintenance.h"
#include "sessd/live_state.h"
#include "sessd/pid_monitor.h"
#include "sessd/session.h"
#include "sessd/util_string.h"
#include "sessd/varlink.h"

static bool fake_pipe_failure;
static bool fake_poll_failure;
/* Reload callback writes one byte per invocation so a parent can verify that
 * SIGHUP was serviced even when the self-pipe is saturated. Counting on the
 * pipe alone is not enough: a full pipe can drop the notification byte. */
static int reload_notify_fd = -1;

/* Every forked daemon child is registered here so that an assertion failure
 * or watchdog abort cannot leave it alive holding Meson's stdout pipe open. */
static volatile sig_atomic_t g_active_daemon_pid;

static void
register_daemon_child(pid_t pid)
{
	g_active_daemon_pid = (sig_atomic_t)pid;
}

static void
reap_daemon_child(pid_t pid)
{
	if (g_active_daemon_pid == (sig_atomic_t)pid) {
		g_active_daemon_pid = 0;
	}
}

static void
cleanup_active_daemon(void)
{
	pid_t pid = (pid_t)g_active_daemon_pid;

	if (pid > 0) {
		(void)kill(pid, SIGKILL);
		(void)waitpid(pid, NULL, WNOHANG);
		g_active_daemon_pid = 0;
	}
}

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

// NOLINTBEGIN(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
int __real_pipe(int fds[2]);
int __wrap_pipe(int fds[2]);
int __real_poll(struct pollfd *fds, nfds_t count, int timeout);
int __wrap_poll(struct pollfd *fds, nfds_t count, int timeout);

/* glibc-only; musl has no open64/FORTIFY_chk redirects. */
#ifdef __GLIBC__
int __real___poll_chk(struct pollfd *fds, nfds_t count, int timeout, size_t fds_size);
int __wrap___poll_chk(struct pollfd *fds, nfds_t count, int timeout, size_t fds_size);
#endif

int
__wrap_pipe(int fds[2])
{
	if (fake_pipe_failure) {
		errno = EIO;
		return -1;
	}
	return __real_pipe(fds);
}

int
__wrap_poll(struct pollfd *fds, nfds_t count, int timeout)
{
	if (fake_poll_failure) {
		errno = EIO;
		return -1;
	}
	return __real_poll(fds, count, timeout);
}

/* glibc-only; musl has no open64/FORTIFY_chk redirects. */
#ifdef __GLIBC__
int
__wrap___poll_chk(struct pollfd *fds, nfds_t count, int timeout, size_t fds_size)
{
	if (fake_poll_failure) {
		errno = EIO;
		return -1;
	}
	return __real___poll_chk(fds, count, timeout, fds_size);
}
#endif
// NOLINTEND(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

struct daemon_fixture {
	char                         directory[SESSD_MAX_PATH_LEN];
	char                         socket_path[SESSD_MAX_PATH_LEN];
	struct sessd_db             *db;
	struct sessd_session_manager session;
	struct sessd_live_state     *live;
	struct sessd_varlink_server *server;
	struct daemon_ctx            ctx;
};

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
fixture_start_with_ops(struct daemon_fixture *fixture, int idle_timeout_ms,
                       const struct sessd_varlink_io_ops *ops)
{
	char  template[] = "/tmp/sessd-daemon-run-XXXXXX";
	char *directory = mkdtemp(template);

	*fixture = (struct daemon_fixture){ 0 };
	if (directory == NULL) {
		return -errno;
	}
	if (strlen(directory) >= sizeof(fixture->directory)) {
		return -ENAMETOOLONG;
	}
	ASSERT_EQ_INT(sessd_strlcpy(fixture->directory, sizeof(fixture->directory), directory), 0);
	if (join_path(directory, "io.sessd", fixture->socket_path, sizeof(fixture->socket_path)) !=
	    0) {
		return -ENAMETOOLONG;
	}
	ASSERT_EQ_INT(sessd_db_open(":memory:", &fixture->db), 0);
	ASSERT_EQ_INT(sessd_session_init(&fixture->session, fixture->db,
	                                 SESSD_SESSION_DEFAULT_TIMEOUT_US),
	              0);
	ASSERT_EQ_INT(sessd_live_state_init(SESSD_LIVE_STATE_STANDALONE, fixture->db,
	                                    &fixture->session, NULL, &fixture->live),
	              0);
	ASSERT_EQ_INT(sessd_varlink_server_init_with_ops(
			      &fixture->server, fixture->db, &fixture->session, fixture->live, NULL,
			      fixture->socket_path, idle_timeout_ms, ops),
	              0);
	fixture->ctx.varlink = fixture->server;
	fixture->ctx.live_state = fixture->live;
	return 0;
}

static int
fixture_start(struct daemon_fixture *fixture, int idle_timeout_ms)
{
	return fixture_start_with_ops(fixture, idle_timeout_ms, NULL);
}

static void
fixture_destroy(struct daemon_fixture *fixture)
{
	sessd_varlink_server_destroy(fixture->server);
	sessd_live_state_destroy(fixture->live);
	(void)sessd_db_close(fixture->db);
	(void)rmdir(fixture->directory);
}

static bool
deadline_reached(const struct timespec *deadline)
{
	struct timespec now;

	if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
		return true;
	}
	return now.tv_sec > deadline->tv_sec ||
	       (now.tv_sec == deadline->tv_sec && now.tv_nsec >= deadline->tv_nsec);
}

static int
wait_for_ready(int fd)
{
	struct timespec deadline;

	if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) {
		return -errno;
	}
	deadline.tv_sec += 10;
	for (;;) {
		struct pollfd descriptor = { .fd = fd, .events = POLLIN, .revents = 0 };
		char          byte = 0;
		int           rc = poll(&descriptor, 1, 100);

		if (rc < 0) {
			if (errno == EINTR) {
				continue;
			}
			return -errno;
		}
		if (rc == 0) {
			if (deadline_reached(&deadline)) {
				return -ETIMEDOUT;
			}
			continue;
		}
		{
			ssize_t count = read(fd, &byte, 1);

			if (count < 0 && errno == EINTR) {
				continue;
			}
			return count == 1 ? 0 : -EIO;
		}
	}
}

static pid_t
start_daemon(struct daemon_fixture *fixture)
{
	int   ready_pipe[2];
	char  value[16];
	pid_t pid;

	ASSERT_EQ_INT(pipe(ready_pipe), 0);
	pid = fork();
	ASSERT_TRUE(pid >= 0);
	if (pid > 0) {
		register_daemon_child(pid);
	}
	if (pid == 0) {
		int rc;

		(void)close(ready_pipe[0]);
		(void)snprintf(value, sizeof(value), "%d", ready_pipe[1]);
		ASSERT_EQ_INT(setenv("SESSD_READY_FD", value, 1), 0);
		rc = daemon_run(&fixture->ctx);
		fixture_destroy(fixture);
		_exit(rc == 0 ? 0 : 1);
	}
	(void)close(ready_pipe[1]);
	register_daemon_child(pid);
	ASSERT_EQ_INT(wait_for_ready(ready_pipe[0]), 0);
	(void)close(ready_pipe[0]);
	return pid;
}

static int
wait_for_child(pid_t pid, int *status)
{
	pid_t result;

	do {
		result = waitpid(pid, status, 0);
	} while (result < 0 && errno == EINTR);
	return result;
}

/* Bounded wait for a daemon child that received SIGTERM. A hung child must
 * fail its test case in seconds, not stall the whole suite until Meson's
 * process-group cleanup hits a permission error. */
static pid_t
wait_for_child_bounded(pid_t pid, int *status)
{
	struct timespec deadline;

	if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) {
		return wait_for_child(pid, status);
	}
	deadline.tv_sec += 5;
	for (;;) {
		pid_t waited = waitpid(pid, status, WNOHANG);

		if (waited == pid || waited < 0) {
			return waited;
		}
		if (deadline_reached(&deadline)) {
			(void)kill(pid, SIGKILL);
			return wait_for_child(pid, status);
		}
		{
			struct timespec pause = { 0, 10000000L };

			(void)nanosleep(&pause, NULL);
		}
	}
}

static int
client_connect(const char *path)
{
	struct sockaddr_un address = { 0 };
	int                fd;

	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0) {
		return -errno;
	}
	address.sun_family = AF_UNIX;
	for (size_t index = 0; index <= strlen(path); ++index) {
		address.sun_path[index] = path[index];
	}
	if (connect(fd, (const struct sockaddr *)&address, sizeof(address)) != 0) {
		int rc = -errno;

		(void)close(fd);
		return rc;
	}
	return fd;
}

static int
wait_for_socket(const char *path)
{
	for (int attempt = 0; attempt < 200; ++attempt) {
		int fd = client_connect(path);

		if (fd >= 0) {
			(void)close(fd);
			return 0;
		}
		struct timespec delay = { .tv_sec = 0, .tv_nsec = 10000000L };

		(void)nanosleep(&delay, NULL);
	}
	return -ETIMEDOUT;
}

static int
client_send(int fd, const char *request)
{
	size_t length = strlen(request) + 1U;
	size_t sent = 0;

	while (sent < length) {
		ssize_t count = send(fd, request + sent, length - sent, MSG_NOSIGNAL);

		if (count < 0) {
			if (errno == EINTR) {
				continue;
			}
			return -errno;
		}
		if (count == 0) {
			return -EPIPE;
		}
		sent += (size_t)count;
	}
	return 0;
}

static int
client_send_raw(int fd, const char *data, size_t length)
{
	size_t sent = 0;

	while (sent < length) {
		ssize_t count = send(fd, data + sent, length - sent, MSG_NOSIGNAL);

		if (count < 0) {
			if (errno == EINTR) {
				continue;
			}
			return -errno;
		}
		if (count == 0) {
			return -EPIPE;
		}
		sent += (size_t)count;
	}
	return 0;
}

static int
client_read(int fd, char *buffer, size_t size, int timeout_ms)
{
	size_t total = 0;

	while (total + 1U < size) {
		struct pollfd descriptor = { .fd = fd, .events = POLLIN, .revents = 0 };
		int           rc = poll(&descriptor, 1, timeout_ms);

		if (rc < 0) {
			if (errno == EINTR) {
				continue;
			}
			return -errno;
		}
		if (rc == 0) {
			return -ETIMEDOUT;
		}
		{
			ssize_t count = recv(fd, buffer + total, size - total - 1U, 0);

			if (count < 0) {
				if (errno == EINTR) {
					continue;
				}
				return -errno;
			}
			if (count == 0) {
				return -ECONNRESET;
			}
			total += (size_t)count;
			buffer[total] = '\0';
			if (memchr(buffer, '\0', total) != NULL) {
				return 0;
			}
		}
	}
	return -EMSGSIZE;
}

static int
test_pending_sigterm_before_run(void)
{
	struct daemon_fixture fixture;
	sigset_t              set;
	pid_t                 pid;
	int                   status = 0;

	if (getenv("SESSD_UNDER_VALGRIND") != NULL) {
		/* Valgrind virtualizes signals and can leave the pending TERM blocked. */
		TEST_SKIP();
	}
	ASSERT_EQ_INT(fixture_start(&fixture, 1000), 0);
	pid = fork();
	ASSERT_TRUE(pid >= 0);
	if (pid > 0) {
		register_daemon_child(pid);
	}
	if (pid == 0) {
		int rc;

		(void)alarm(5);
		ASSERT_EQ_INT(sigemptyset(&set), 0);
		ASSERT_EQ_INT(sigaddset(&set, SIGTERM), 0);
		ASSERT_EQ_INT(sigprocmask(SIG_BLOCK, &set, NULL), 0);
		ASSERT_EQ_INT(raise(SIGTERM), 0);
		rc = daemon_run(&fixture.ctx);
		fixture_destroy(&fixture);
		_exit(rc == 0 ? 0 : 1);
	}
	ASSERT_TRUE(wait_for_child_bounded(pid, &status) == pid);
	reap_daemon_child(pid);
	ASSERT_TRUE(WIFEXITED(status));
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_shutdown_sigterm(void)
{
	struct daemon_fixture fixture;
	int                   status = 0;
	pid_t                 pid;

	ASSERT_EQ_INT(fixture_start(&fixture, 1000), 0);
	pid = start_daemon(&fixture);
	ASSERT_EQ_INT(wait_for_socket(fixture.socket_path), 0);
	ASSERT_EQ_INT(kill(pid, SIGTERM), 0);
	ASSERT_TRUE(wait_for_child_bounded(pid, &status) == pid);
	reap_daemon_child(pid);
	ASSERT_TRUE(WIFEXITED(status));
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_shutdown_sigint(void)
{
	struct daemon_fixture fixture;
	int                   status = 0;
	pid_t                 pid;

	ASSERT_EQ_INT(fixture_start(&fixture, 1000), 0);
	pid = start_daemon(&fixture);
	ASSERT_EQ_INT(wait_for_socket(fixture.socket_path), 0);
	ASSERT_EQ_INT(kill(pid, SIGINT), 0);
	ASSERT_TRUE(wait_for_child_bounded(pid, &status) == pid);
	reap_daemon_child(pid);
	ASSERT_TRUE(WIFEXITED(status));
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_sighup_does_not_exit(void)
{
	struct daemon_fixture fixture;
	int                   status = 0;
	pid_t                 pid;

	ASSERT_EQ_INT(fixture_start(&fixture, 1000), 0);
	pid = start_daemon(&fixture);
	ASSERT_EQ_INT(wait_for_socket(fixture.socket_path), 0);
	ASSERT_EQ_INT(kill(pid, SIGHUP), 0);
	{
		struct timespec delay = { .tv_sec = 0, .tv_nsec = 50000000L };

		(void)nanosleep(&delay, NULL);
	}
	ASSERT_EQ_INT(kill(pid, 0), 0);
	ASSERT_EQ_INT(kill(pid, SIGTERM), 0);
	ASSERT_TRUE(wait_for_child_bounded(pid, &status) == pid);
	reap_daemon_child(pid);
	ASSERT_TRUE(WIFEXITED(status));
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_five_clients(void)
{
	struct daemon_fixture fixture;
	int                   status = 0;
	pid_t                 pid;
	int                   clients[5];

	ASSERT_EQ_INT(fixture_start(&fixture, 1000), 0);
	pid = start_daemon(&fixture);
	ASSERT_EQ_INT(wait_for_socket(fixture.socket_path), 0);
	for (size_t index = 0; index < 5; ++index) {
		char response[1024];

		clients[index] = client_connect(fixture.socket_path);
		ASSERT_TRUE(clients[index] >= 0);
		ASSERT_EQ_INT(client_send(clients[index], "{\"method\":\"io.sessd.Who\"}"), 0);
		ASSERT_EQ_INT(client_read(clients[index], response, sizeof(response), 1000), 0);
		ASSERT_TRUE(strstr(response, "\"sessions\"") != NULL);
	}
	for (size_t index = 0; index < 5; ++index) {
		(void)close(clients[index]);
	}
	ASSERT_EQ_INT(kill(pid, SIGTERM), 0);
	ASSERT_TRUE(wait_for_child_bounded(pid, &status) == pid);
	reap_daemon_child(pid);
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_eof_mid_request(void)
{
	struct daemon_fixture fixture;
	int                   status = 0;
	pid_t                 pid;
	int                   fd;

	ASSERT_EQ_INT(fixture_start(&fixture, 1000), 0);
	pid = start_daemon(&fixture);
	ASSERT_EQ_INT(wait_for_socket(fixture.socket_path), 0);
	fd = client_connect(fixture.socket_path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(client_send(fd, "{\"method\":"), 0);
	(void)close(fd);
	{
		char response[1024];

		fd = client_connect(fixture.socket_path);
		ASSERT_TRUE(fd >= 0);
		ASSERT_EQ_INT(client_send(fd, "{\"method\":\"io.sessd.Who\"}"), 0);
		ASSERT_EQ_INT(client_read(fd, response, sizeof(response), 1000), 0);
		ASSERT_TRUE(strstr(response, "\"sessions\"") != NULL);
		(void)close(fd);
	}
	ASSERT_EQ_INT(kill(pid, SIGTERM), 0);
	ASSERT_TRUE(wait_for_child_bounded(pid, &status) == pid);
	reap_daemon_child(pid);
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_message_too_large(void)
{
	struct daemon_fixture fixture;
	int                   status = 0;
	pid_t                 pid;
	int                   fd;
	char                 *large;

	ASSERT_EQ_INT(fixture_start(&fixture, 1000), 0);
	pid = start_daemon(&fixture);
	ASSERT_EQ_INT(wait_for_socket(fixture.socket_path), 0);
	fd = client_connect(fixture.socket_path);
	ASSERT_TRUE(fd >= 0);
	large = malloc(70000U);
	ASSERT_TRUE(large != NULL);
	for (size_t index = 0; index < 70000U; ++index) {
		large[index] = 'a';
	}
	ASSERT_EQ_INT(client_send_raw(fd, large, 70000U), 0);
	free(large);
	{
		char response[1024];

		ASSERT_EQ_INT(client_read(fd, response, sizeof(response), 1000), 0);
		ASSERT_TRUE(strstr(response, "MessageTooLarge") != NULL);
	}
	(void)close(fd);
	ASSERT_EQ_INT(kill(pid, SIGTERM), 0);
	ASSERT_TRUE(wait_for_child_bounded(pid, &status) == pid);
	reap_daemon_child(pid);
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_too_many_connections(void)
{
	struct daemon_fixture fixture;
	int                   status = 0;
	pid_t                 pid;
	int                   clients[SESSD_MAX_CONNECTIONS];
	int                   extra;

	ASSERT_EQ_INT(fixture_start(&fixture, 1000), 0);
	pid = start_daemon(&fixture);
	ASSERT_EQ_INT(wait_for_socket(fixture.socket_path), 0);
	for (size_t index = 0; index < SESSD_MAX_CONNECTIONS; ++index) {
		char response[1024];

		clients[index] = client_connect(fixture.socket_path);
		ASSERT_TRUE(clients[index] >= 0);
		ASSERT_EQ_INT(client_send(clients[index], "{\"method\":\"io.sessd.Who\"}"), 0);
		ASSERT_EQ_INT(client_read(clients[index], response, sizeof(response), 3000), 0);
	}
	extra = client_connect(fixture.socket_path);
	ASSERT_TRUE(extra >= 0);
	{
		char response[1024];
		int  rc = client_read(extra, response, sizeof(response), 3000);

		(void)close(extra);
		for (size_t index = 0; index < SESSD_MAX_CONNECTIONS; ++index) {
			(void)close(clients[index]);
		}
		ASSERT_EQ_INT(rc, 0);
		ASSERT_TRUE(strstr(response, "TooManyConnections") != NULL);
	}
	ASSERT_EQ_INT(kill(pid, SIGTERM), 0);
	ASSERT_TRUE(wait_for_child_bounded(pid, &status) == pid);
	reap_daemon_child(pid);
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_idle_timeout(void)
{
	struct daemon_fixture fixture;
	int                   status = 0;
	pid_t                 pid;
	int                   fd;
	char                  byte = 0;

	ASSERT_EQ_INT(fixture_start(&fixture, 100), 0);
	pid = start_daemon(&fixture);
	ASSERT_EQ_INT(wait_for_socket(fixture.socket_path), 0);
	fd = client_connect(fixture.socket_path);
	ASSERT_TRUE(fd >= 0);
	{
		struct pollfd descriptor = { .fd = fd, .events = POLLIN, .revents = 0 };

		ASSERT_TRUE(poll(&descriptor, 1, 1000) >= 1);
		ASSERT_TRUE(recv(fd, &byte, 1, 0) == 0);
	}
	(void)close(fd);
	ASSERT_EQ_INT(kill(pid, SIGTERM), 0);
	ASSERT_TRUE(wait_for_child_bounded(pid, &status) == pid);
	reap_daemon_child(pid);
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_db_degraded_continues(void)
{
	struct daemon_fixture fixture;
	int                   status = 0;
	pid_t                 pid;
	int                   fd;
	char                  response[2048];

	ASSERT_EQ_INT(fixture_start(&fixture, 1000), 0);
	fixture.session.db_ok = false;
	fixture.session.db_degraded = true;
	fixture.session.db_degraded_reason = SESSD_DB_DEGRADED_CORRUPTION;
	pid = start_daemon(&fixture);
	ASSERT_EQ_INT(wait_for_socket(fixture.socket_path), 0);

	fd = client_connect(fixture.socket_path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(client_send(fd, "{\"method\":\"io.sessd.Who\"}"), 0);
	ASSERT_EQ_INT(client_read(fd, response, sizeof(response), 1000), 0);
	ASSERT_TRUE(strstr(response, "\"sessions\"") != NULL);
	(void)close(fd);

	fd = client_connect(fixture.socket_path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(client_send(fd, "{\"method\":\"io.sessd.Status\"}"), 0);
	ASSERT_EQ_INT(client_read(fd, response, sizeof(response), 1000), 0);
	ASSERT_TRUE(strstr(response, "\"db_degraded\":true") != NULL);
	ASSERT_TRUE(strstr(response, "\"healthy\":false") != NULL);
	ASSERT_TRUE(strstr(response, "\"db_degraded_reason\":\"corruption\"") != NULL);
	(void)close(fd);

	ASSERT_EQ_INT(kill(pid, SIGTERM), 0);
	ASSERT_TRUE(wait_for_child_bounded(pid, &status) == pid);
	reap_daemon_child(pid);
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_double_shutdown(void)
{
	struct daemon_fixture fixture;
	int                   status = 0;
	pid_t                 pid;

	ASSERT_EQ_INT(fixture_start(&fixture, 1000), 0);
	pid = start_daemon(&fixture);
	ASSERT_EQ_INT(wait_for_socket(fixture.socket_path), 0);
	ASSERT_EQ_INT(kill(pid, SIGTERM), 0);
	ASSERT_EQ_INT(kill(pid, SIGTERM), 0);
	ASSERT_TRUE(wait_for_child_bounded(pid, &status) == pid);
	reap_daemon_child(pid);
	ASSERT_TRUE(WIFEXITED(status));
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_sighup_then_request(void)
{
	struct daemon_fixture fixture;
	int                   status = 0;
	pid_t                 pid;
	int                   fd;
	char                  response[1024];

	ASSERT_EQ_INT(fixture_start(&fixture, 1000), 0);
	pid = start_daemon(&fixture);
	ASSERT_EQ_INT(wait_for_socket(fixture.socket_path), 0);
	ASSERT_EQ_INT(kill(pid, SIGHUP), 0);
	fd = client_connect(fixture.socket_path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(client_send(fd, "{\"method\":\"io.sessd.Who\"}"), 0);
	ASSERT_EQ_INT(client_read(fd, response, sizeof(response), 1000), 0);
	ASSERT_TRUE(strstr(response, "\"sessions\"") != NULL);
	(void)close(fd);
	ASSERT_EQ_INT(kill(pid, SIGTERM), 0);
	ASSERT_TRUE(wait_for_child_bounded(pid, &status) == pid);
	reap_daemon_child(pid);
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);
	fixture_destroy(&fixture);
	return 0;
}

static bool eagain_once;

static ssize_t
fake_write_eagain_once(int fd, const void *buffer, size_t length)
{
	if (!eagain_once) {
		eagain_once = true;
		errno = EAGAIN;
		return -1;
	}
	return send(fd, buffer, length, MSG_NOSIGNAL);
}

static int
test_slow_reader_gets_queued_response(void)
{
	static const struct sessd_varlink_io_ops ops = { .write = fake_write_eagain_once };
	struct daemon_fixture                    fixture;
	int                                      status = 0;
	pid_t                                    pid;
	int                                      fd;
	char                                     response[1024];

	eagain_once = false;
	ASSERT_EQ_INT(fixture_start_with_ops(&fixture, 1000, &ops), 0);
	pid = start_daemon(&fixture);
	ASSERT_EQ_INT(wait_for_socket(fixture.socket_path), 0);
	fd = client_connect(fixture.socket_path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(client_send(fd, "{\"method\":\"io.sessd.Who\"}"), 0);
	ASSERT_EQ_INT(client_read(fd, response, sizeof(response), 1000), 0);
	ASSERT_TRUE(strstr(response, "\"sessions\"") != NULL);
	(void)close(fd);
	ASSERT_EQ_INT(kill(pid, SIGTERM), 0);
	ASSERT_TRUE(wait_for_child_bounded(pid, &status) == pid);
	reap_daemon_child(pid);
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_shutdown_drains_queued_response(void)
{
	struct daemon_fixture fixture;
	int                   status = 0;
	pid_t                 pid;
	int                   fd;
	char                  response[1024];

	ASSERT_EQ_INT(fixture_start(&fixture, 1000), 0);
	pid = start_daemon(&fixture);
	ASSERT_EQ_INT(wait_for_socket(fixture.socket_path), 0);
	fd = client_connect(fixture.socket_path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(client_send(fd, "{\"method\":\"io.sessd.Who\"}"), 0);
	ASSERT_EQ_INT(kill(pid, SIGTERM), 0);
	ASSERT_EQ_INT(client_read(fd, response, sizeof(response), 1000), 0);
	ASSERT_TRUE(strstr(response, "\"sessions\"") != NULL);
	(void)close(fd);
	ASSERT_TRUE(wait_for_child_bounded(pid, &status) == pid);
	reap_daemon_child(pid);
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_partial_frame_completion(void)
{
	struct daemon_fixture fixture;
	int                   status = 0;
	pid_t                 pid;
	int                   fd;
	char                  response[1024];

	ASSERT_EQ_INT(fixture_start(&fixture, 1000), 0);
	pid = start_daemon(&fixture);
	ASSERT_EQ_INT(wait_for_socket(fixture.socket_path), 0);
	fd = client_connect(fixture.socket_path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(client_send_raw(fd, "{\"method\":\"io.sessd.", 20), 0);
	{
		struct timespec delay = { .tv_sec = 0, .tv_nsec = 50000000L };

		(void)nanosleep(&delay, NULL);
	}
	ASSERT_EQ_INT(client_send(fd, "Who\"}"), 0);
	ASSERT_EQ_INT(client_read(fd, response, sizeof(response), 1000), 0);
	ASSERT_TRUE(strstr(response, "\"sessions\"") != NULL);
	(void)close(fd);
	ASSERT_EQ_INT(kill(pid, SIGTERM), 0);
	ASSERT_TRUE(wait_for_child_bounded(pid, &status) == pid);
	reap_daemon_child(pid);
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_client_reconnect_reuses_slot(void)
{
	struct daemon_fixture fixture;
	int                   status = 0;
	pid_t                 pid;
	int                   fd;
	char                  response[1024];

	ASSERT_EQ_INT(fixture_start(&fixture, 1000), 0);
	pid = start_daemon(&fixture);
	ASSERT_EQ_INT(wait_for_socket(fixture.socket_path), 0);
	fd = client_connect(fixture.socket_path);
	ASSERT_TRUE(fd >= 0);
	(void)close(fd);
	{
		struct timespec delay = { .tv_sec = 0, .tv_nsec = 50000000L };

		(void)nanosleep(&delay, NULL);
	}
	fd = client_connect(fixture.socket_path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(client_send(fd, "{\"method\":\"io.sessd.Who\"}"), 0);
	ASSERT_EQ_INT(client_read(fd, response, sizeof(response), 1000), 0);
	ASSERT_TRUE(strstr(response, "\"sessions\"") != NULL);
	(void)close(fd);
	ASSERT_EQ_INT(kill(pid, SIGTERM), 0);
	ASSERT_TRUE(wait_for_child_bounded(pid, &status) == pid);
	reap_daemon_child(pid);
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_client_close_before_response(void)
{
	struct daemon_fixture fixture;
	int                   status = 0;
	pid_t                 pid;
	int                   fd;
	char                  response[1024];

	ASSERT_EQ_INT(fixture_start(&fixture, 1000), 0);
	pid = start_daemon(&fixture);
	ASSERT_EQ_INT(wait_for_socket(fixture.socket_path), 0);
	fd = client_connect(fixture.socket_path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(client_send(fd, "{\"method\":\"io.sessd.Who\"}"), 0);
	(void)close(fd);
	{
		struct timespec delay = { .tv_sec = 0, .tv_nsec = 50000000L };

		(void)nanosleep(&delay, NULL);
	}
	fd = client_connect(fixture.socket_path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(client_send(fd, "{\"method\":\"io.sessd.Who\"}"), 0);
	ASSERT_EQ_INT(client_read(fd, response, sizeof(response), 1000), 0);
	ASSERT_TRUE(strstr(response, "\"sessions\"") != NULL);
	(void)close(fd);
	ASSERT_EQ_INT(kill(pid, SIGTERM), 0);
	ASSERT_TRUE(wait_for_child_bounded(pid, &status) == pid);
	reap_daemon_child(pid);
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_accept_then_shutdown(void)
{
	struct daemon_fixture fixture;
	int                   status = 0;
	pid_t                 pid;
	int                   fd;

	ASSERT_EQ_INT(fixture_start(&fixture, 1000), 0);
	pid = start_daemon(&fixture);
	ASSERT_EQ_INT(wait_for_socket(fixture.socket_path), 0);
	fd = client_connect(fixture.socket_path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(kill(pid, SIGTERM), 0);
	(void)close(fd);
	ASSERT_TRUE(wait_for_child_bounded(pid, &status) == pid);
	reap_daemon_child(pid);
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_two_clients_independent(void)
{
	struct daemon_fixture fixture;
	int                   status = 0;
	pid_t                 pid;
	int                   first;
	int                   second;
	char                  response[1024];

	ASSERT_EQ_INT(fixture_start(&fixture, 1000), 0);
	pid = start_daemon(&fixture);
	ASSERT_EQ_INT(wait_for_socket(fixture.socket_path), 0);
	first = client_connect(fixture.socket_path);
	second = client_connect(fixture.socket_path);
	ASSERT_TRUE(first >= 0 && second >= 0);
	(void)close(first);
	ASSERT_EQ_INT(client_send(second, "{\"method\":\"io.sessd.Who\"}"), 0);
	ASSERT_EQ_INT(client_read(second, response, sizeof(response), 1000), 0);
	ASSERT_TRUE(strstr(response, "\"sessions\"") != NULL);
	(void)close(second);
	ASSERT_EQ_INT(kill(pid, SIGTERM), 0);
	ASSERT_TRUE(wait_for_child_bounded(pid, &status) == pid);
	reap_daemon_child(pid);
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_sigterm_drains_two_clients(void)
{
	struct daemon_fixture fixture;
	int                   status = 0;
	pid_t                 pid;
	int                   first;
	int                   second;
	char                  response[1024];

	ASSERT_EQ_INT(fixture_start(&fixture, 1000), 0);
	pid = start_daemon(&fixture);
	ASSERT_EQ_INT(wait_for_socket(fixture.socket_path), 0);
	first = client_connect(fixture.socket_path);
	second = client_connect(fixture.socket_path);
	ASSERT_TRUE(first >= 0 && second >= 0);
	ASSERT_EQ_INT(client_send(first, "{\"method\":\"io.sessd.Who\"}"), 0);
	ASSERT_EQ_INT(client_send(second, "{\"method\":\"io.sessd.Who\"}"), 0);
	ASSERT_EQ_INT(kill(pid, SIGTERM), 0);
	ASSERT_EQ_INT(client_read(first, response, sizeof(response), 1000), 0);
	ASSERT_TRUE(strstr(response, "\"sessions\"") != NULL);
	ASSERT_EQ_INT(client_read(second, response, sizeof(response), 1000), 0);
	ASSERT_TRUE(strstr(response, "\"sessions\"") != NULL);
	(void)close(first);
	(void)close(second);
	ASSERT_TRUE(wait_for_child_bounded(pid, &status) == pid);
	reap_daemon_child(pid);
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_sighup_multiple(void)
{
	struct daemon_fixture fixture;
	int                   status = 0;
	pid_t                 pid;

	ASSERT_EQ_INT(fixture_start(&fixture, 1000), 0);
	pid = start_daemon(&fixture);
	ASSERT_EQ_INT(wait_for_socket(fixture.socket_path), 0);
	for (int index = 0; index < 3; ++index) {
		ASSERT_EQ_INT(kill(pid, SIGHUP), 0);
	}
	ASSERT_EQ_INT(kill(pid, 0), 0);
	ASSERT_EQ_INT(kill(pid, SIGTERM), 0);
	ASSERT_TRUE(wait_for_child_bounded(pid, &status) == pid);
	reap_daemon_child(pid);
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_signal_pipe_failure_preserves_stdin(void)
{
	struct daemon_ctx ctx = { 0 };
	int               fd = open("/dev/null", O_RDONLY);
	int               rc;

	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(dup2(fd, STDIN_FILENO), STDIN_FILENO);
	if (fd != STDIN_FILENO) {
		(void)close(fd);
	}
	fake_pipe_failure = true;
	rc = daemon_run(&ctx);
	fake_pipe_failure = false;
	ASSERT_EQ_INT(rc, -EIO);
	ASSERT_EQ_INT(ctx.signal_pipe[0], -1);
	ASSERT_EQ_INT(ctx.signal_pipe[1], -1);
	/* A failed pipe() must not make cleanup close a stale descriptor 0. */
	ASSERT_TRUE(fcntl(STDIN_FILENO, F_GETFD) >= 0);
	return 0;
}

static int
test_poll_failure_returns_saved_errno(void)
{
	struct daemon_ctx ctx = { 0 };
	int               rc;

	fake_poll_failure = true;
	rc = daemon_run(&ctx);
	fake_poll_failure = false;
	ASSERT_EQ_INT(rc, -EIO);
	ASSERT_EQ_INT(ctx.signal_pipe[0], -1);
	ASSERT_EQ_INT(ctx.signal_pipe[1], -1);
	return 0;
}

/**
 * test_maintenance_without_pid_monitor() - a NULL pid_monitor must not stall
 * PENDING expiry. Uses a file-backed DB so the parent can observe the
 * child's abort result.
 */
static int
test_maintenance_without_pid_monitor(void)
{
	char                         directory[] = "/tmp/sessd-daemon-maint-XXXXXX";
	char                         db_path[SESSD_MAX_PATH_LEN];
	struct sessd_db             *db = NULL;
	struct sessd_session_manager session;
	struct daemon_ctx            ctx = { 0 };
	struct sessd_event_lookup_t  lookup;
	struct sessd_event_t         event = {
		.event_id = "no-monitor-pending",
		.session_id = "no-monitor-pending",
		.timestamp_us = INT64_C(1),
		.type = SESSD_EVENT_LOGIN,
		.status = SESSD_EVENT_PENDING,
		.user = "alice",
		.tty = "pts/0",
	};
	int   status = 0;
	pid_t pid;
	int   rc;

	if (mkdtemp(directory) == NULL) {
		return -errno;
	}
	rc = snprintf(db_path, sizeof(db_path), "%s/history.db", directory);
	ASSERT_TRUE(rc > 0 && (size_t)rc < sizeof(db_path));
	ASSERT_EQ_INT(sessd_db_open(db_path, &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&session, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);

	ctx.db = db;
	ctx.session = &session;
	/* A deadline already in the past forces an immediate abort on the first
	 * loop iteration. */
	ctx.next_abort_ms = 1;

	pid = fork();
	ASSERT_TRUE(pid >= 0);
	if (pid > 0) {
		register_daemon_child(pid);
	}
	if (pid == 0) {
		int child_rc = daemon_run(&ctx);

		(void)sessd_db_close(db);
		_exit(child_rc == 0 ? 0 : 1);
	}
	(void)sessd_db_close(db);
	db = NULL;

	/* Wait for the child to change the row, then stop it. Poll the DB from this
	 * process instead of sleeping a fixed time: under Valgrind maintenance runs
	 * much slower and a fixed sleep would make the test flaky. */
	for (int attempt = 0; attempt < 100; ++attempt) {
		struct timespec delay = { .tv_sec = 0, .tv_nsec = 20000000L };

		(void)nanosleep(&delay, NULL);
		ASSERT_EQ_INT(sessd_db_open(db_path, &db), 0);
		rc = sessd_db_event_find_by_session_id(db, "no-monitor-pending", &lookup);
		(void)sessd_db_close(db);
		db = NULL;
		if (rc == 0 && lookup.status == SESSD_EVENT_ABORTED) {
			break;
		}
	}
	ASSERT_EQ_INT(kill(pid, SIGTERM), 0);
	ASSERT_TRUE(wait_for_child_bounded(pid, &status) == pid);
	reap_daemon_child(pid);
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);
	ASSERT_EQ_INT(sessd_db_open(db_path, &db), 0);
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(db, "no-monitor-pending", &lookup), 0);
	ASSERT_EQ_INT(lookup.status, SESSD_EVENT_ABORTED);
	(void)sessd_db_close(db);
	(void)unlink(db_path);
	(void)rmdir(directory);
	return 0;
}

/**
 * test_sighup_invokes_reload_callback() - SIGHUP must reach ctx->reload.
 *
 * Multiple rapid SIGHUPs coalesce into one service call; the atomic
 * g_reload_pending flag guarantees at least one reload even if a self-pipe
 * write failed because the pipe was full.
 */
static int
test_sighup_invokes_reload_callback(void)
{
	struct daemon_fixture fixture;
	int                   notify[2];
	int                   status = 0;
	pid_t                 pid;
	char                  byte = 0;
	struct pollfd         descriptor;

	ASSERT_EQ_INT(fixture_start(&fixture, 1000), 0);
	ASSERT_EQ_INT(pipe(notify), 0);
	reload_notify_fd = notify[1];
	fixture.ctx.reload = reload_notifier;

	pid = fork();
	ASSERT_TRUE(pid >= 0);
	if (pid > 0) {
		register_daemon_child(pid);
	}
	if (pid == 0) {
		int rc;

		(void)close(notify[0]);
		reload_notify_fd = notify[1];
		rc = daemon_run(&fixture.ctx);
		fixture_destroy(&fixture);
		_exit(rc == 0 ? 0 : 1);
	}
	(void)close(notify[1]);
	reload_notify_fd = -1;

	ASSERT_EQ_INT(wait_for_socket(fixture.socket_path), 0);
	descriptor.fd = notify[0];
	descriptor.events = POLLIN;
	descriptor.revents = 0;
	for (int attempt = 0; attempt < 5; ++attempt) {
		ASSERT_EQ_INT(kill(pid, SIGHUP), 0);
		if (poll(&descriptor, 1, 1000) == 1) {
			ssize_t count = read(notify[0], &byte, 1);

			if (count == 1) {
				break;
			}
		}
		descriptor.revents = 0;
	}
	ASSERT_EQ_INT(byte, (int)'R');

	ASSERT_EQ_INT(kill(pid, SIGTERM), 0);
	ASSERT_TRUE(wait_for_child_bounded(pid, &status) == pid);
	reap_daemon_child(pid);
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);
	(void)close(notify[0]);
	fixture_destroy(&fixture);
	return 0;
}

/**
 * test_pidfd_exit_closes_session_before_socket_hangup() - a dead peer's
 * session must be closed by its SO_PEERPIDFD even when the Varlink socket
 * hangup is serviced in the same or an earlier poll() cycle.
 *
 * io.sessd.LoginConfirmed is root-only, so the body runs on rootful runners;
 * the rootful integration suite covers the same path end-to-end.
 */
static int
test_pidfd_exit_closes_session_before_socket_hangup(void)
{
	struct daemon_fixture    fixture;
	struct sessd_pid_monitor monitor;
	sqlite3                 *reader = NULL;
	char                     template[] = "/tmp/sessd-pidfd-run-XXXXXX";
	char                     db_path[SESSD_MAX_PATH_LEN];
	char                    *directory = mkdtemp(template);
	int                      ready[2];
	struct sockaddr_un       address = { 0 };
	static const char        request[] =
		"{\"method\":\"io.sessd.LoginConfirmed\",\"parameters\":"
		"{\"event_id\":\"pidfd-run-1\",\"user\":\"root\",\"use_peer_identity\":true}}\0";
	pid_t pid;
	pid_t child;
	int   status = 0;
	int   observed = 0;

	ASSERT_TRUE(directory != NULL);
	if (geteuid() != 0) {
		(void)rmdir(directory);
		return 0;
	}
	ASSERT_EQ_INT(sessd_strlcpy(fixture.directory, sizeof(fixture.directory), directory), 0);
	ASSERT_EQ_INT(join_path(directory, "history.db", db_path, sizeof(db_path)), 0);
	ASSERT_EQ_INT(
		join_path(directory, "io.sessd", fixture.socket_path, sizeof(fixture.socket_path)),
		0);
	ASSERT_EQ_INT(sessd_db_open(db_path, &fixture.db), 0);
	ASSERT_EQ_INT(
		sessd_session_init(&fixture.session, fixture.db, SESSD_SESSION_DEFAULT_TIMEOUT_US),
		0);
	ASSERT_EQ_INT(sessd_pid_monitor_init(&monitor, fixture.db, &fixture.session, 0), 0);
	ASSERT_EQ_INT(sessd_live_state_init(SESSD_LIVE_STATE_STANDALONE, fixture.db,
	                                    &fixture.session, NULL, &fixture.live),
	              0);
	ASSERT_EQ_INT(sessd_varlink_server_init_with_ops(&fixture.server, fixture.db,
	                                                 &fixture.session, fixture.live, &monitor,
	                                                 fixture.socket_path, 1000, NULL),
	              0);
	fixture.ctx.varlink = fixture.server;
	fixture.ctx.pid_monitor = &monitor;
	fixture.ctx.live_state = fixture.live;
	fixture.ctx.db = fixture.db;
	fixture.ctx.session = &fixture.session;

	ASSERT_EQ_INT(pipe(ready), 0);
	pid = fork();
	ASSERT_TRUE(pid >= 0);
	if (pid > 0) {
		register_daemon_child(pid);
	}
	if (pid == 0) {
		char value[16];

		(void)close(ready[0]);
		(void)snprintf(value, sizeof(value), "%d", ready[1]);
		ASSERT_EQ_INT(setenv("SESSD_READY_FD", value, 1), 0);
		{
			int rc = daemon_run(&fixture.ctx);

			fixture_destroy(&fixture);
			sessd_pid_monitor_destroy(&monitor);
			_exit(rc == 0 ? 0 : 1);
		}
	}
	(void)close(ready[1]);
	ASSERT_EQ_INT(wait_for_ready(ready[0]), 0);
	(void)close(ready[0]);

	/* Read the same WAL database directly without sessd_db_open(): the daemon
	 * owns the singleton .lock flock, so a second sessd_db_open() would fail
	 * with -EBUSY while the daemon is alive. */
	ASSERT_EQ_INT(sqlite3_open_v2(db_path, &reader, SQLITE_OPEN_READONLY, NULL), SQLITE_OK);

	/* The child writes directly to the Varlink socket; killing it makes the
	 * daemon's SO_PEERPIDFD and socket hangup readable in the same cycle. */
	child = fork();
	ASSERT_TRUE(child >= 0);
	if (child > 0) {
		register_daemon_child(child);
	}
	if (child == 0) {
		char reply[4096];
		int  client;

		client = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
		if (client < 0) {
			_exit(2);
		}
		address.sun_family = AF_UNIX;
		for (size_t index = 0; index <= strlen(fixture.socket_path); ++index) {
			address.sun_path[index] = fixture.socket_path[index];
		}
		if (connect(client, (const struct sockaddr *)&address, sizeof(address)) != 0) {
			_exit(3);
		}
		if (write(client, request, sizeof(request)) != (ssize_t)sizeof(request)) {
			_exit(4);
		}
		/* Reading the reply proves the login committed before the child dies. */
		if (read(client, reply, sizeof(reply)) <= 0) {
			_exit(5);
		}
		for (;;) {
			struct timespec delay = { .tv_sec = 0, .tv_nsec = 10000000L };

			(void)nanosleep(&delay, NULL);
		}
	}
	for (int attempt = 0; attempt < 100; ++attempt) {
		sqlite3_stmt   *statement = NULL;
		struct timespec delay = { .tv_sec = 0, .tv_nsec = 20000000L };

		observed = 0;
		if (sqlite3_prepare_v2(
			    reader,
			    "SELECT status FROM events WHERE type = 1 ORDER BY id DESC LIMIT 1", -1,
			    &statement, NULL) == SQLITE_OK &&
		    sqlite3_step(statement) == SQLITE_ROW) {
			observed = sqlite3_column_int(statement, 0);
		}
		sqlite3_finalize(statement);
		if (observed == SESSD_EVENT_CONFIRMED) {
			break;
		}
		(void)nanosleep(&delay, NULL);
	}
	ASSERT_EQ_INT(observed, SESSD_EVENT_CONFIRMED);

	ASSERT_EQ_INT(kill(child, SIGKILL), 0);
	ASSERT_TRUE(wait_for_child(child, &status) == child);
	reap_daemon_child(child);

	/* Give the daemon time to service the socket hangup and the pidfd exit,
	 * then shut it down cleanly. */
	for (int attempt = 0; attempt < 100; ++attempt) {
		sqlite3_stmt   *statement = NULL;
		struct timespec delay = { .tv_sec = 0, .tv_nsec = 20000000L };

		observed = 0;
		if (sqlite3_prepare_v2(
			    reader,
			    "SELECT status FROM events WHERE type = 1 ORDER BY id DESC LIMIT 1", -1,
			    &statement, NULL) == SQLITE_OK &&
		    sqlite3_step(statement) == SQLITE_ROW) {
			observed = sqlite3_column_int(statement, 0);
		}
		sqlite3_finalize(statement);
		if (observed == SESSD_EVENT_CLOSED) {
			break;
		}
		(void)nanosleep(&delay, NULL);
	}
	ASSERT_EQ_INT(kill(pid, SIGTERM), 0);
	ASSERT_TRUE(wait_for_child_bounded(pid, &status) == pid);
	reap_daemon_child(pid);
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);
	fixture_destroy(&fixture);
	sessd_pid_monitor_destroy(&monitor);

	/* The daemon must have closed the session by pidfd even though the client
	 * socket hangup was serviced in the same poll() cycle. */
	{
		sqlite3_stmt *statement = NULL;

		ASSERT_EQ_INT(
			sqlite3_prepare_v2(
				reader,
				"SELECT status FROM events WHERE type = 1 ORDER BY id DESC LIMIT 1",
				-1, &statement, NULL),
			SQLITE_OK);
		ASSERT_EQ_INT(sqlite3_step(statement), SQLITE_ROW);
		observed = sqlite3_column_int(statement, 0);
		sqlite3_finalize(statement);
		ASSERT_EQ_INT(observed, SESSD_EVENT_CLOSED);
	}
	(void)sqlite3_close(reader);
	(void)unlink(db_path);
	(void)unlink(fixture.socket_path);
	(void)rmdir(directory);
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_signal_pipe_failure_preserves_stdin),
	RUN_TEST(test_poll_failure_returns_saved_errno),
	RUN_TEST(test_pending_sigterm_before_run),
	RUN_TEST(test_shutdown_sigterm),
	RUN_TEST(test_shutdown_sigint),
	RUN_TEST(test_sighup_does_not_exit),
	RUN_TEST(test_five_clients),
	RUN_TEST(test_eof_mid_request),
	RUN_TEST(test_message_too_large),
	RUN_TEST(test_too_many_connections),
	RUN_TEST(test_idle_timeout),
	RUN_TEST(test_db_degraded_continues),
	RUN_TEST(test_double_shutdown),
	RUN_TEST(test_sighup_then_request),
	RUN_TEST(test_slow_reader_gets_queued_response),
	RUN_TEST(test_shutdown_drains_queued_response),
	RUN_TEST(test_partial_frame_completion),
	RUN_TEST(test_client_reconnect_reuses_slot),
	RUN_TEST(test_client_close_before_response),
	RUN_TEST(test_accept_then_shutdown),
	RUN_TEST(test_two_clients_independent),
	RUN_TEST(test_sigterm_drains_two_clients),
	RUN_TEST(test_sighup_multiple),
	RUN_TEST(test_sighup_invokes_reload_callback),
	RUN_TEST(test_maintenance_without_pid_monitor),
	RUN_TEST(test_pidfd_exit_closes_session_before_socket_hangup),
};

/* Emit each TAP line immediately so a hung case leaves the exact failing
 * case name in the runner log instead of being lost in stdio buffers. */
static volatile sig_atomic_t g_case_timed_out;
static volatile sig_atomic_t g_current_case_index;

/* Async-signal-safe decimal formatter for the watchdog marker. */
static size_t
watchdog_decimal(size_t value, char *out, size_t size)
{
	char   digits[32];
	size_t count = 0;
	size_t index;

	do {
		digits[count++] = (char)('0' + (value % 10U));
		value /= 10U;
	} while (value != 0U && count < sizeof(digits));
	if (size <= count + 1U) {
		return 0;
	}
	for (index = 0; index < count; ++index) {
		out[index] = digits[count - 1U - index];
	}
	return count;
}

static void
case_watchdog(int signo)
{
	char    prefix[] = "daemon-run: watchdog timeout in case ";
	char    marker[128];
	size_t  length = 0;
	size_t  digits;
	ssize_t ignored;

	(void)signo;
	cleanup_active_daemon();
	for (size_t index = 0; index < sizeof(prefix) - 1U && length < sizeof(marker); ++index) {
		marker[length++] = prefix[index];
	}
	digits = watchdog_decimal((size_t)g_current_case_index, marker + length,
	                          sizeof(marker) - length);
	if (digits == 0U) {
		_exit(99);
	}
	length += digits;
	marker[length++] = '\n';
	ignored = write(STDERR_FILENO, marker, length);
	(void)ignored;
	g_case_timed_out = 1;
	_exit(99);
}

int
main(void)
{
	struct sigaction action = { 0 };
	size_t           index;

	action.sa_handler = case_watchdog;
	sigemptyset(&action.sa_mask);
	if (sigaction(SIGALRM, &action, NULL) != 0) {
		return 1;
	}
	(void)setvbuf(stdout, NULL, _IONBF, 0);
	printf("1..%zu\n", SESSD_ARRAY_SIZE(cases));
	for (index = 0; index < SESSD_ARRAY_SIZE(cases); ++index) {
		int rc;

		(void)alarm(0);
		atomic_store(&harness_assert_count, 0U);
		g_current_case_index = (int)index + 1;
		(void)alarm(20);
		rc = cases[index].function();
		(void)alarm(0);
		cleanup_active_daemon();
		if (g_case_timed_out) {
			printf("not ok %zu - %s (watchdog timeout)\n", index + 1U,
			       cases[index].name);
			return 99;
		}
		if (rc != 0) {
			printf("not ok %zu - %s\n", index + 1U, cases[index].name);
		} else if (atomic_load(&harness_assert_count) == 0U) {
			printf("not ok %zu - %s (no assertions)\n", index + 1U, cases[index].name);
		} else {
			printf("ok %zu - %s\n", index + 1U, cases[index].name);
		}
	}
	return 0;
}
