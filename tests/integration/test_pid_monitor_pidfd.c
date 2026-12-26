/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "sessd/common.h"
#include "sessd/db.h"
#include "sessd/pid_monitor.h"
#include "sessd/session.h"

static int
open_child_pidfd(pid_t *out_child)
{
	pid_t child = fork();
	int   pidfd;

	if (child < 0) {
		return -errno;
	}
	if (child == 0) {
		for (;;) {
			struct timespec delay = { .tv_sec = 0, .tv_nsec = 10000000L };

			(void)nanosleep(&delay, NULL);
		}
	}
	pidfd = (int)syscall(SYS_pidfd_open, child, 0U);
	if (pidfd < 0) {
		int rc = -errno;

		(void)kill(child, SIGTERM);
		(void)waitpid(child, NULL, 0);
		return rc;
	}
	*out_child = child;
	return pidfd;
}

int
main(void)
{
	static const char            session_id[] = "00000000-0000-7000-8000-000000000001";
	struct sessd_db             *db = NULL;
	struct sessd_session_manager session;
	struct sessd_pid_monitor     monitor;
	struct sessd_event_t         event = {
		.event_id = session_id,
		.session_id = session_id,
		.timestamp_us = INT64_C(100),
		.type = SESSD_EVENT_LOGIN,
		.status = SESSD_EVENT_CONFIRMED,
		.user = "alice",
		.tty = "pts/0",
	};
	struct sessd_event_lookup_t lookup;
	struct pollfd               descriptor;
	int64_t                     closed = -1;
	pid_t                       child = 0;
	int                         pidfd;
	int                         status = 0;

	printf("1..1\n");
	/* No root, no CAP_NET_ADMIN, no /proc/<other>/stat: pidfd_open() on a
	 * child only needs the process to be our own. */
	pidfd = open_child_pidfd(&child);
	if (pidfd < 0) {
		printf("not ok 1 - pidfd_open failed: %s\n", strerror(-pidfd));
		return 1;
	}
	if (sessd_db_open(":memory:", &db) != 0 ||
	    sessd_session_init(&session, db, SESSD_SESSION_DEFAULT_TIMEOUT_US) != 0 ||
	    sessd_pid_monitor_init(&monitor, db, &session, 0) != 0 ||
	    sessd_db_event_insert(db, &event, NULL) != 0 ||
	    sessd_pid_monitor_register_pidfd(&monitor, pidfd, child) != 0 ||
	    sessd_pid_monitor_bind_session(&monitor, pidfd, session_id) != 0) {
		printf("not ok 1 - fixture setup failed\n");
		(void)close(pidfd);
		(void)kill(child, SIGTERM);
		(void)waitpid(child, &status, 0);
		(void)sessd_db_close(db);
		return 1;
	}

	if (kill(child, SIGTERM) != 0) {
		printf("not ok 1 - kill child failed\n");
		(void)sessd_pid_monitor_destroy(&monitor);
		(void)waitpid(child, &status, 0);
		(void)sessd_db_close(db);
		return 1;
	}
	descriptor.fd = pidfd;
	descriptor.events = POLLIN;
	descriptor.revents = 0;
	if (poll(&descriptor, 1, 2000) != 1 || descriptor.revents != POLLIN) {
		printf("not ok 1 - child pidfd did not become readable\n");
		(void)sessd_pid_monitor_destroy(&monitor);
		(void)waitpid(child, &status, 0);
		(void)sessd_db_close(db);
		return 1;
	}
	if (sessd_pid_monitor_handle_pidfd_exit(&monitor, pidfd, &closed) != 0 || closed != 1 ||
	    sessd_db_event_find_by_session_id(db, session_id, &lookup) != 0 ||
	    lookup.status != SESSD_EVENT_CLOSED) {
		printf("not ok 1 - pidfd exit did not close the session\n");
		(void)sessd_pid_monitor_destroy(&monitor);
		(void)waitpid(child, &status, 0);
		(void)sessd_db_close(db);
		return 1;
	}

	(void)waitpid(child, &status, 0);
	sessd_pid_monitor_destroy(&monitor);
	(void)sessd_db_close(db);
	printf("ok 1 - pidfd exit closes session\n");
	return 0;
}
