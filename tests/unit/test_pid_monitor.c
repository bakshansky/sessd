/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "sessd/common.h"
#include "sessd/db.h"
#include "sessd/maintenance.h"
#include "sessd/pid_monitor.h"
#include "sessd/session.h"
#include "sessd/util_string.h"

/* Linux >= 6.5 defines SO_PEERPIDFD as 77 in asm-generic/socket.h; older libc
 * headers (glibc 2.35 on Ubuntu 22.04, musl 1.2) do not expose it. Keep the
 * numeric value in sync with the kernel UAPI constant. */
#ifndef SO_PEERPIDFD
#	define SO_PEERPIDFD 77
#endif

struct fixture {
	struct sessd_db             *db;
	struct sessd_session_manager session;
	struct sessd_pid_monitor     monitor;
};

static int
fixture_init(struct fixture *fixture, int64_t now_ms)
{
	fixture->db = NULL;
	ASSERT_EQ_INT(sessd_db_open(":memory:", &fixture->db), 0);
	ASSERT_EQ_INT(sessd_session_init(&fixture->session, fixture->db,
	                                 SESSD_SESSION_DEFAULT_TIMEOUT_US),
	              0);
	ASSERT_EQ_INT(
		sessd_pid_monitor_init(&fixture->monitor, fixture->db, &fixture->session, now_ms),
		0);
	return 0;
}

static void
fixture_destroy(struct fixture *fixture)
{
	sessd_pid_monitor_destroy(&fixture->monitor);
	(void)sessd_db_close(fixture->db);
	fixture->db = NULL;
}

static int
session_logout_us(struct fixture *fixture, const char *session_id, int64_t *out_logout_us)
{
	struct sessd_session_filter filter = { .limit = SESSD_DB_MAX_LIMIT };
	struct sessd_session_t     *sessions = NULL;
	size_t                      count = 0;
	int                         rc;

	rc = sessd_db_session_list(fixture->db, &filter, &sessions, &count);
	if (rc != 0) {
		return rc;
	}
	*out_logout_us = -1;
	for (size_t index = 0; index < count; ++index) {
		if (strcmp(sessions[index].session_id, session_id) == 0) {
			*out_logout_us = sessions[index].logout_us;
			break;
		}
	}
	sessd_db_sessions_free(sessions);
	return *out_logout_us >= 0 ? 0 : -ENOENT;
}

static int
insert_process_session(struct fixture *fixture, const char *session_id, int64_t login_us)
{
	struct sessd_event_t event = {
		.event_id = session_id,
		.session_id = session_id,
		.timestamp_us = login_us,
		.type = SESSD_EVENT_LOGIN,
		.status = SESSD_EVENT_CONFIRMED,
		.user = "alice",
		.tty = "pts/0",
		.host = "host-a",
		.service = "sshd",
		.source_ip = "10.0.0.1",
		.container = NULL,
		.pid = 0,
		.boot_id = "boot-a",
		.logout_us = 0,
	};
	int64_t logout_us = -1;

	ASSERT_EQ_INT(sessd_db_event_insert(fixture->db, &event, NULL), 0);
	ASSERT_EQ_INT(session_logout_us(fixture, session_id, &logout_us), 0);
	ASSERT_TRUE(logout_us == 0);
	return 0;
}

/**
 * insert_pending_session() - insert a stale PENDING row for expiry tests.
 */
static int
insert_pending_session(struct fixture *fixture, const char *session_id, int64_t login_us)
{
	struct sessd_event_t event = {
		.event_id = session_id,
		.session_id = session_id,
		.timestamp_us = login_us,
		.type = SESSD_EVENT_LOGIN,
		.status = SESSD_EVENT_PENDING,
		.user = "alice",
		.tty = "pts/0",
		.host = "host-a",
		.service = "sshd",
	};

	return sessd_db_event_insert(fixture->db, &event, NULL);
}

static int
count_open_sessions(struct fixture *fixture)
{
	struct sessd_open_session_t *sessions = NULL;
	size_t                       count = 0;

	if (sessd_db_session_list_open(fixture->db, &sessions, &count) != 0) {
		return -1;
	}
	sessd_db_open_sessions_free(sessions);
	return (int)count;
}

static void
finish_child(pid_t child)
{
	int status = 0;

	(void)kill(child, SIGTERM);
	(void)waitpid(child, &status, 0);
}

/**
 * test_pidfd_exit_closes_session() - a readable pidfd closes its bound session.
 *
 * The child runs until the parent has registered the pidfd and bound the
 * session; SIGTERM then makes the pidfd readable with POLLIN. Only session_id
 * identifies the row, so no host PID or capability is needed.
 */
static int
test_pidfd_exit_closes_session(void)
{
	struct fixture                  fixture;
	struct sessd_maintenance_result result = { 0 };
	pid_t                           child = 0;
	int                             pidfd;
	int64_t                         closed = -1;
	int64_t                         logout_us = -1;
	struct pollfd                   descriptor;

	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	child = fork();
	ASSERT_TRUE(child >= 0);
	if (child == 0) {
		for (;;) {
			struct timespec delay = { .tv_sec = 0, .tv_nsec = 10000000L };

			(void)nanosleep(&delay, NULL);
		}
	}
	pidfd = (int)syscall(SYS_pidfd_open, child, 0U);
	ASSERT_TRUE(pidfd >= 0);
	ASSERT_EQ_INT(sessd_pid_monitor_register_pidfd(&fixture.monitor, pidfd, child), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_bind_session(&fixture.monitor, pidfd, "pidfd-exit-1"), 0);
	ASSERT_EQ_INT(insert_process_session(&fixture, "pidfd-exit-1", 100), 0);
	ASSERT_EQ_INT(insert_process_session(&fixture, "pidfd-other", 200), 0);
	ASSERT_EQ_INT(count_open_sessions(&fixture), 2);
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_count(&fixture.monitor), 1U);
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_at(&fixture.monitor, 0U), pidfd);
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_at(&fixture.monitor, 1U), -1);

	ASSERT_EQ_INT(kill(child, SIGTERM), 0);
	descriptor.fd = pidfd;
	descriptor.events = POLLIN;
	descriptor.revents = 0;
	ASSERT_TRUE(poll(&descriptor, 1, 2000) == 1);
	ASSERT_TRUE((descriptor.revents & POLLIN) != 0);

	ASSERT_EQ_INT(sessd_pid_monitor_handle_pidfd_exit(&fixture.monitor, pidfd, &closed), 0);
	ASSERT_TRUE(closed == 1);
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_count(&fixture.monitor), 0U);
	ASSERT_EQ_INT(session_logout_us(&fixture, "pidfd-exit-1", &logout_us), 0);
	ASSERT_TRUE(logout_us == 100);
	ASSERT_EQ_INT(session_logout_us(&fixture, "pidfd-other", &logout_us), 0);
	ASSERT_TRUE(logout_us == 0);
	ASSERT_EQ_INT(count_open_sessions(&fixture), 1);
	ASSERT_EQ_INT(sessd_pid_monitor_run_due(&fixture.monitor, 1000, 1000000, &result), 0);

	finish_child(child);
	fixture_destroy(&fixture);
	return 0;
}

/**
 * test_pidfd_reuses_no_caps() - table registration, reuse, and failure guards.
 */
static int
test_pidfd_reuses_no_caps(void)
{
	struct fixture fixture;
	pid_t          child = 0;
	int            pidfd;
	int            pipe_fds[2];
	int            first_pidfd;
	int64_t        closed = -1;

	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_register_pidfd(NULL, 0, 0), -EINVAL);
	ASSERT_EQ_INT(sessd_pid_monitor_register_pidfd(&fixture.monitor, -1, 0), -EINVAL);
	ASSERT_EQ_INT(sessd_pid_monitor_bind_session(&fixture.monitor, 42, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_pid_monitor_bind_session(&fixture.monitor, 42, ""), -EINVAL);
	ASSERT_EQ_INT(sessd_pid_monitor_bind_session(&fixture.monitor, 42, "unregistered"),
	              -ENOENT);
	ASSERT_EQ_INT(sessd_pid_monitor_unregister_pidfd(NULL, 42), -EINVAL);
	ASSERT_EQ_INT(sessd_pid_monitor_unregister_pidfd(&fixture.monitor, -1), -EINVAL);
	ASSERT_EQ_INT(sessd_pid_monitor_unregister_pidfd(&fixture.monitor, 42), -ENOENT);
	/* A stale tail slot beyond count must never be matched. */
	ASSERT_EQ_INT(sessd_pid_monitor_bind_session(&fixture.monitor, 42, "stale"), -ENOENT);
	ASSERT_EQ_INT(sessd_pid_monitor_retain_pidfd(&fixture.monitor, 42, 2000), -ENOENT);
	ASSERT_EQ_INT(sessd_pid_monitor_handle_pidfd_exit(&fixture.monitor, 42, &closed), -ENOENT);
	ASSERT_EQ_INT(sessd_pid_monitor_unregister_pidfd(&fixture.monitor, 42), -ENOENT);
	ASSERT_EQ_INT(sessd_pid_monitor_retire_due(&fixture.monitor, 2000), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_handle_pidfd_exit(&fixture.monitor, -1, &closed), -EINVAL);
	ASSERT_EQ_INT(sessd_pid_monitor_handle_pidfd_exit(&fixture.monitor, 42, &closed), -ENOENT);

	child = fork();
	ASSERT_TRUE(child >= 0);
	if (child == 0) {
		for (;;) {
			struct timespec delay = { .tv_sec = 0, .tv_nsec = 10000000L };

			(void)nanosleep(&delay, NULL);
		}
	}
	pidfd = (int)syscall(SYS_pidfd_open, child, 0U);
	ASSERT_TRUE(pidfd >= 0);
	ASSERT_EQ_INT(sessd_pid_monitor_register_pidfd(&fixture.monitor, pidfd, child), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_register_pidfd(&fixture.monitor, pidfd, child), -EEXIST);
	ASSERT_EQ_INT(sessd_pid_monitor_bind_session(&fixture.monitor, pidfd, "reuse-1"), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_bind_session(&fixture.monitor, pidfd, "reuse-2"), 0);
	ASSERT_EQ_INT(insert_process_session(&fixture, "reuse-1", 100), 0);
	ASSERT_EQ_INT(insert_process_session(&fixture, "reuse-2", 200), 0);

	/* Unregister closes the pidfd without touching sessions, freeing the slot
	 * for another peer pidfd. */
	ASSERT_EQ_INT(sessd_pid_monitor_unregister_pidfd(&fixture.monitor, pidfd), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_count(&fixture.monitor), 0U);
	ASSERT_EQ_INT(count_open_sessions(&fixture), 2);

	/* A new pidfd for the same child binds and closes only "reuse-2" (the
	 * latest binding), never the earlier session of that same peer. */
	pidfd = (int)syscall(SYS_pidfd_open, child, 0U);
	ASSERT_TRUE(pidfd >= 0);
	ASSERT_EQ_INT(sessd_pid_monitor_register_pidfd(&fixture.monitor, pidfd, child), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_bind_session(&fixture.monitor, pidfd, "reuse-2"), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_handle_pidfd_exit(&fixture.monitor, pidfd, &closed), 0);
	ASSERT_TRUE(closed == 1);
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_count(&fixture.monitor), 0U);
	ASSERT_EQ_INT(count_open_sessions(&fixture), 1);
	finish_child(child);

	/* A full table rejects a new pidfd with -ENOSPC without taking ownership. */
	ASSERT_EQ_INT(pipe(pipe_fds), 0);
	for (size_t index = 0; index < SESSD_MAX_PIDFDS; ++index) {
		int fds[2];

		ASSERT_EQ_INT(pipe(fds), 0);
		if (index == 0U) {
			first_pidfd = fds[0];
		}
		ASSERT_EQ_INT(sessd_pid_monitor_register_pidfd(&fixture.monitor, fds[0], 0), 0);
		ASSERT_EQ_INT(sessd_pid_monitor_pidfd_at(&fixture.monitor, index), fds[0]);
		(void)close(fds[1]);
	}
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_count(&fixture.monitor), SESSD_MAX_PIDFDS);
	ASSERT_EQ_INT(sessd_pid_monitor_register_pidfd(&fixture.monitor, pipe_fds[0], 0), -ENOSPC);
	ASSERT_EQ_INT(close(pipe_fds[0]), 0);
	ASSERT_EQ_INT(close(pipe_fds[1]), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_unregister_pidfd(&fixture.monitor, first_pidfd), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_count(&fixture.monitor), SESSD_MAX_PIDFDS - 1U);
	fixture_destroy(&fixture);
	return 0;
}

/**
 * test_peer_pidfd_identity() - SO_PEERPIDFD pins the exact peer process.
 *
 * An accepted UNIX socket obtains a pidfd through the same kernel mechanism
 * as the Varlink server; the monitor closes only the session bound to that
 * pidfd, never another session of the same host process.
 */
static int
test_peer_pidfd_identity(void)
{
	struct fixture     fixture;
	int64_t            logout_us = -1;
	struct sockaddr_un address = { 0 };
	char               template[] = "/tmp/sessd-pidfd-peer-XXXXXX";
	char               socket_path[SESSD_MAX_PATH_LEN];
	int                listener;
	int                client;
	int                accepted;
	int                peer = -1;
	socklen_t          length = sizeof(peer);
	int64_t            closed = -1;

	ASSERT_TRUE(mkdtemp(template) != NULL);
	ASSERT_TRUE(strlen(template) + 10U < sizeof(socket_path));
	ASSERT_EQ_INT(sessd_strlcpy(socket_path, sizeof(socket_path), template), 0);
	ASSERT_TRUE(strlen(socket_path) + 10U < sizeof(socket_path));
	(void)strcat(socket_path, "/io.sessd");

	listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	ASSERT_TRUE(listener >= 0);
	address.sun_family = AF_UNIX;
	ASSERT_TRUE(strlen(socket_path) < sizeof(address.sun_path));
	(void)strcpy(address.sun_path, socket_path);
	ASSERT_EQ_INT(bind(listener, (const struct sockaddr *)&address, sizeof(address)), 0);
	ASSERT_EQ_INT(listen(listener, 1), 0);

	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	client = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	ASSERT_TRUE(client >= 0);
	ASSERT_EQ_INT(connect(client, (const struct sockaddr *)&address, sizeof(address)), 0);
	accepted = accept(listener, NULL, NULL);
	ASSERT_TRUE(accepted >= 0);
	ASSERT_EQ_INT(getsockopt(accepted, SOL_SOCKET, SO_PEERPIDFD, &peer, &length), 0);
	ASSERT_TRUE(peer >= 0);
	ASSERT_EQ_INT(length, (socklen_t)sizeof(peer));
	ASSERT_EQ_INT(sessd_pid_monitor_register_pidfd(&fixture.monitor, peer, getpid()), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_bind_session(&fixture.monitor, peer, "peer-1"), 0);
	ASSERT_EQ_INT(insert_process_session(&fixture, "peer-1", 100), 0);
	ASSERT_EQ_INT(insert_process_session(&fixture, "peer-2", 200), 0);

	/* While the peer socket is alive, the pidfd is not readable. */
	{
		struct pollfd descriptor = { .fd = peer, .events = POLLIN, .revents = 0 };

		ASSERT_EQ_INT(poll(&descriptor, 1, 0), 0);
	}
	ASSERT_EQ_INT(close(client), 0);
	ASSERT_EQ_INT(close(accepted), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_handle_pidfd_exit(&fixture.monitor, peer, &closed), 0);
	ASSERT_TRUE(closed == 1);
	ASSERT_EQ_INT(session_logout_us(&fixture, "peer-1", &logout_us), 0);
	ASSERT_TRUE(logout_us == 100);
	ASSERT_EQ_INT(session_logout_us(&fixture, "peer-2", &logout_us), 0);
	ASSERT_TRUE(logout_us == 0);

	(void)close(listener);
	(void)unlink(socket_path);
	(void)rmdir(template);
	fixture_destroy(&fixture);
	return 0;
}

/**
 * test_pending_abort_uses_short_timer() - PENDING expiry is not daily.
 *
 * At 60 seconds the abort deadline is due; at 61 seconds the row is aborted
 * even though the full maintenance pass is not due until later.
 */
static int
test_pending_abort_uses_short_timer(void)
{
	struct fixture                  fixture;
	struct sessd_maintenance_result result = { 0 };
	struct sessd_event_lookup_t     lookup;
	int64_t                         now_us = INT64_C(1000000000);
	int64_t                         pending_us = now_us - INT64_C(120000000);

	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	ASSERT_TRUE(strcmp(sessd_pid_monitor_boot_id(&fixture.monitor), "") != 0);
	ASSERT_EQ_INT(sessd_pid_monitor_timeout_ms(&fixture.monitor, 1000), 60000);
	ASSERT_EQ_INT(insert_pending_session(&fixture, "short-abort", pending_us), 0);

	ASSERT_EQ_INT(sessd_pid_monitor_run_due(&fixture.monitor, 61000, now_us, &result), 0);
	ASSERT_TRUE(result.aborted == 1);
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(fixture.db, "short-abort", &lookup), 0);
	ASSERT_EQ_INT(lookup.status, SESSD_EVENT_ABORTED);

	/* Advance another 60 seconds: the timer is rearmed for the next expired
	 * row, not left as a one-shot daily pass. */
	ASSERT_EQ_INT(sessd_pid_monitor_run_due(&fixture.monitor, 121000, now_us, &result), 0);
	ASSERT_TRUE(result.aborted == 0);
	fixture_destroy(&fixture);
	return 0;
}

/**
 * test_abort_runs_when_db_degraded() - PENDING expiry is not gated by health.
 */
static int
test_abort_runs_when_db_degraded(void)
{
	struct fixture                  fixture;
	int64_t                         aborted = 0;
	int64_t                         now_us = INT64_C(1000000000);
	int64_t                         pending_us = now_us - INT64_C(120000000);
	struct sessd_maintenance_result result = { 0 };

	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	ASSERT_EQ_INT(insert_pending_session(&fixture, "degraded-abort", pending_us), 0);
	fixture.session.db_degraded = true;
	fixture.session.db_ok = false;
	fixture.session.db_degraded_reason = SESSD_DB_DEGRADED_CORRUPTION;

	ASSERT_EQ_INT(sessd_maintenance_abort_expired(&fixture.session, now_us, &aborted), 0);
	ASSERT_TRUE(aborted == 1);
	ASSERT_TRUE(fixture.session.db_degraded);

	/* The monitor's short timer must also fire while degraded, otherwise a
	 * broken DB would leave PENDING rows stuck forever. */
	ASSERT_EQ_INT(insert_pending_session(&fixture, "degraded-abort-2", pending_us), 0);
	fixture.monitor.next_abort_ms = 1000;
	ASSERT_EQ_INT(sessd_pid_monitor_run_due(&fixture.monitor, 1000, now_us, &result), 0);
	ASSERT_TRUE(result.aborted == 1);

	fixture_destroy(&fixture);
	return 0;
}

static int
test_guards(void)
{
	struct sessd_maintenance_result result;
	int64_t                         closed = 0;

	ASSERT_EQ_INT(sessd_pid_monitor_init(NULL, NULL, NULL, 0), -EINVAL);
	ASSERT_EQ_INT(sessd_pid_monitor_timeout_ms(NULL, 0), -1);
	ASSERT_TRUE(strcmp(sessd_pid_monitor_boot_id(NULL), "") == 0);
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_count(NULL), 0U);
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_at(NULL, 0U), -1);
	ASSERT_EQ_INT(sessd_pid_monitor_handle_pidfd_exit(NULL, 1, &closed), -EINVAL);
	ASSERT_EQ_INT(sessd_pid_monitor_run_due(NULL, 0, 0, &result), -EINVAL);
	sessd_pid_monitor_destroy(NULL);
	return 0;
}

/**
 * test_retained_pidfd_bounded_capacity() - a closed Varlink socket leaves its
 * peer pidfd retained for a bounded grace period so a live PAM process can
 * still be observed on exit. When the fixed table fills, registering a new
 * peer evicts the oldest retained descriptor, never a bound session.
 */
static int
test_retained_pidfd_bounded_capacity(void)
{
	struct fixture fixture;
	int            first_retained;
	int            bound_pidfd;
	int            fresh_pidfd;

	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	first_retained = (int)syscall(SYS_pidfd_open, getpid(), 0U);
	ASSERT_TRUE(first_retained >= 0);
	ASSERT_EQ_INT(sessd_pid_monitor_register_pidfd(&fixture.monitor, first_retained, getpid()),
	              0);

	/* Fill all slots with bound sessions. */
	for (size_t index = 1; index < SESSD_MAX_PIDFDS; ++index) {
		int fd = (int)syscall(SYS_pidfd_open, getpid(), 0U);

		ASSERT_TRUE(fd >= 0);
		ASSERT_EQ_INT(sessd_pid_monitor_register_pidfd(&fixture.monitor, fd, getpid()), 0);
		ASSERT_EQ_INT(sessd_pid_monitor_bind_session(&fixture.monitor, fd, "bound-session"),
		              0);
	}
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_count(&fixture.monitor), SESSD_MAX_PIDFDS);
	/* A full table of bound sessions fails closed. */
	bound_pidfd = (int)syscall(SYS_pidfd_open, getpid(), 0U);
	ASSERT_TRUE(bound_pidfd >= 0);
	ASSERT_EQ_INT(sessd_pid_monitor_register_pidfd(&fixture.monitor, bound_pidfd, getpid()),
	              -ENOSPC);
	(void)close(bound_pidfd);

	/* Mark the first descriptor as retained from a closed socket, with a
	 * later deadline than the others, so it is evicted first. */
	ASSERT_EQ_INT(sessd_pid_monitor_retain_pidfd(&fixture.monitor, first_retained, 3000), 0);
	fresh_pidfd = (int)syscall(SYS_pidfd_open, getpid(), 0U);
	ASSERT_TRUE(fresh_pidfd >= 0);
	ASSERT_EQ_INT(sessd_pid_monitor_register_pidfd(&fixture.monitor, fresh_pidfd, getpid()), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_count(&fixture.monitor), SESSD_MAX_PIDFDS);
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_at(&fixture.monitor, SESSD_MAX_PIDFDS - 1U),
	              fresh_pidfd);

	/* Retired entries leave the poll set without touching bound sessions. */
	ASSERT_EQ_INT(sessd_pid_monitor_retain_pidfd(&fixture.monitor, fresh_pidfd, 2000), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_retire_due(&fixture.monitor, 1999), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_count(&fixture.monitor), SESSD_MAX_PIDFDS);
	ASSERT_EQ_INT(sessd_pid_monitor_retire_due(&fixture.monitor, 2000), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_count(&fixture.monitor), SESSD_MAX_PIDFDS - 1U);

	fixture_destroy(&fixture);
	return 0;
}

/**
 * test_explicit_logout_unbinds_pidfd() - an explicit io.sessd.Logout clears
 * the pidfd binding so a later pidfd exit cannot close a different session
 * that reused the same session id or double-close the same row.
 */
static int
test_explicit_logout_unbinds_pidfd(void)
{
	struct fixture fixture;
	int            pidfd;

	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	pidfd = (int)syscall(SYS_pidfd_open, getpid(), 0U);
	ASSERT_TRUE(pidfd >= 0);
	ASSERT_EQ_INT(sessd_pid_monitor_register_pidfd(&fixture.monitor, pidfd, getpid()), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_bind_session(&fixture.monitor, pidfd, "logout-unbind"), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_count(&fixture.monitor), 1U);

	ASSERT_EQ_INT(sessd_pid_monitor_unbind_session(&fixture.monitor, "logout-unbind"), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_count(&fixture.monitor), 0U);
	/* Idempotent when no binding remains. */
	ASSERT_EQ_INT(sessd_pid_monitor_unbind_session(&fixture.monitor, "logout-unbind"), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_unbind_session(NULL, "logout-unbind"), -EINVAL);
	ASSERT_EQ_INT(sessd_pid_monitor_unbind_session(&fixture.monitor, NULL), -EINVAL);

	fixture_destroy(&fixture);
	return 0;
}

static int
test_retire_due_never_closes_out_of_range_slot(void)
{
	struct fixture fixture;
	int64_t        deadline = 1000;
	int64_t        now_ms = 1000;

	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	/* Register and retain one pidfd, then drive retire_due across many
	 * iterations. A stale or miscounted slot must never be closed or read
	 * beyond the live table, no matter how many due slots exist. */
	for (int round = 0; round < 16; ++round) {
		int pidfd = (int)syscall(SYS_pidfd_open, getpid(), 0U);

		ASSERT_TRUE(pidfd >= 0);
		ASSERT_EQ_INT(sessd_pid_monitor_register_pidfd(&fixture.monitor, pidfd, getpid()),
		              0);
		ASSERT_EQ_INT(sessd_pid_monitor_retain_pidfd(&fixture.monitor, pidfd, deadline), 0);
		deadline += 1000;
	}
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_count(&fixture.monitor), 16U);
	for (int round = 0; round < 32; ++round) {
		int64_t expected = 16 - (round < 16 ? round + 1 : 16);

		ASSERT_EQ_INT(sessd_pid_monitor_retire_due(&fixture.monitor, now_ms), 0);
		ASSERT_EQ_INT(sessd_pid_monitor_pidfd_count(&fixture.monitor), (int)expected);
		now_ms += 1000;
	}
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_count(&fixture.monitor), 0U);

	fixture_destroy(&fixture);
	return 0;
}

/**
 * test_recycled_pidfd_does_not_hit_stale_slot() - a compacted table must not
 * leave stale descriptors beyond count that a recycled numeric fd can match.
 * Otherwise find_pidfd_slot() returns an out-of-range index and
 * retire_pidfd_slot() underflows count, making retire_due() close garbage fds.
 */
static int
test_recycled_pidfd_does_not_hit_stale_slot(void)
{
	struct fixture fixture;
	int            first;
	int            second;
	int            recycled;
	int64_t        closed = 0;

	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	first = (int)syscall(SYS_pidfd_open, getpid(), 0U);
	ASSERT_TRUE(first >= 0);
	ASSERT_EQ_INT(sessd_pid_monitor_register_pidfd(&fixture.monitor, first, getpid()), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_retain_pidfd(&fixture.monitor, first, 2000), 0);
	second = (int)syscall(SYS_pidfd_open, getpid(), 0U);
	ASSERT_TRUE(second >= 0);
	ASSERT_EQ_INT(sessd_pid_monitor_register_pidfd(&fixture.monitor, second, getpid()), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_retain_pidfd(&fixture.monitor, second, 2000), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_count(&fixture.monitor), 2U);

	/* Fill the remaining slots so 64 live descriptors are present. */
	for (size_t index = 2; index < SESSD_MAX_PIDFDS; ++index) {
		int fd = (int)syscall(SYS_pidfd_open, getpid(), 0U);

		ASSERT_TRUE(fd >= 0);
		ASSERT_EQ_INT(sessd_pid_monitor_register_pidfd(&fixture.monitor, fd, getpid()), 0);
	}
	/* Retire the first slot: the tail shifts down and index 63 must no longer
	 * hold a stale numeric descriptor. */
	ASSERT_EQ_INT(sessd_pid_monitor_retire_due(&fixture.monitor, 2000), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_count(&fixture.monitor), SESSD_MAX_PIDFDS - 2U);
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_at(&fixture.monitor, SESSD_MAX_PIDFDS - 1U), -1);
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_at(&fixture.monitor, SESSD_MAX_PIDFDS - 2U), -1);

	/* Reopen a pidfd; the kernel may recycle the numeric value of `first`.
	 * A stale slot beyond count would be found by an unscoped lookup. */
	recycled = (int)syscall(SYS_pidfd_open, getpid(), 0U);
	ASSERT_TRUE(recycled >= 0);
	ASSERT_EQ_INT(sessd_pid_monitor_register_pidfd(&fixture.monitor, recycled, getpid()), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_count(&fixture.monitor), SESSD_MAX_PIDFDS - 1U);
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_at(&fixture.monitor, SESSD_MAX_PIDFDS - 1U), -1);
	ASSERT_EQ_INT(sessd_pid_monitor_bind_session(&fixture.monitor, recycled, "recycled"), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_handle_pidfd_exit(&fixture.monitor, recycled, &closed), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_count(&fixture.monitor), SESSD_MAX_PIDFDS - 2U);

	/* A full sweep of retire_due must stay bounded and never read past count. */
	ASSERT_EQ_INT(sessd_pid_monitor_retire_due(&fixture.monitor, 2000), 0);
	ASSERT_TRUE(sessd_pid_monitor_pidfd_count(&fixture.monitor) <= SESSD_MAX_PIDFDS);

	fixture_destroy(&fixture);
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_pidfd_exit_closes_session),
	RUN_TEST(test_pidfd_reuses_no_caps),
	RUN_TEST(test_peer_pidfd_identity),
	RUN_TEST(test_pending_abort_uses_short_timer),
	RUN_TEST(test_abort_runs_when_db_degraded),
	RUN_TEST(test_guards),
	RUN_TEST(test_retained_pidfd_bounded_capacity),
	RUN_TEST(test_explicit_logout_unbinds_pidfd),
	RUN_TEST(test_retire_due_never_closes_out_of_range_slot),
	RUN_TEST(test_recycled_pidfd_does_not_hit_stale_slot),
};

TEST_MAIN(cases)
