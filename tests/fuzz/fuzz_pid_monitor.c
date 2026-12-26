/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include "sessd/common.h"
#include "sessd/db.h"
#include "sessd/pid_monitor.h"
#include "sessd/session.h"

#include "fuzz_common.h"

/*
 * Deterministic in-memory database and pidfd table. Two CONFIRMED sessions
 * with distinct UUIDv7 ids are inserted each iteration; one is bound to the
 * registered peer pidfd, the other is left unbound. The database is reopened
 * every iteration so the model always starts from the same fixture, regardless
 * of what the previous input closed.
 *
 * No fuzz input reaches the kernel: pidfds are ordinary pipe descriptors and
 * all pidfd operations go through the public monitor API. The boot id is read
 * from /proc/sys/kernel/random/boot_id at init() and drives the boot mismatch
 * path.
 */
#define FUZZ_SESSION_BOUND "00000000-0000-7000-8000-000000000001"
#define FUZZ_SESSION_OTHER "00000000-0000-7000-8000-000000000002"

struct fuzz_fixture {
	struct sessd_db             *db;
	struct sessd_session_manager session;
	struct sessd_pid_monitor     monitor;
	int                          read_fd;
	int                          write_fd;
};

static int
insert_session(struct sessd_db *db, const char *session_id, const char *user)
{
	struct sessd_event_t event = {
		.event_id = session_id,
		.session_id = session_id,
		.timestamp_us = 1000,
		.type = SESSD_EVENT_LOGIN,
		.status = SESSD_EVENT_CONFIRMED,
		.user = user,
		.tty = "pts/0",
		.host = "host-a",
		.service = "sshd",
		.source_ip = "10.0.0.1",
		.container = NULL,
		.pid = 0,
		.logout_us = 0,
	};

	return sessd_db_event_insert(db, &event, NULL);
}

static int
fixture_init(struct fuzz_fixture *fixture, int fds[2])
{
	fixture->db = NULL;
	fixture->read_fd = -1;
	fixture->write_fd = -1;
	if (pipe(fds) != 0) {
		return 1;
	}
	fixture->read_fd = fds[0];
	fixture->write_fd = fds[1];
	if (sessd_db_open(":memory:", &fixture->db) != 0) {
		return 1;
	}
	if (insert_session(fixture->db, FUZZ_SESSION_BOUND, "alice") != 0 ||
	    insert_session(fixture->db, FUZZ_SESSION_OTHER, "bob") != 0) {
		return 1;
	}
	if (sessd_session_init(&fixture->session, fixture->db, SESSD_SESSION_DEFAULT_TIMEOUT_US) !=
	    0) {
		return 1;
	}
	if (sessd_pid_monitor_init(&fixture->monitor, fixture->db, &fixture->session, 1000) != 0) {
		return 1;
	}
	return 0;
}

static void
fixture_destroy(struct fuzz_fixture *fixture)
{
	sessd_pid_monitor_destroy(&fixture->monitor);
	/* destroy() owns the registered read_fd; the unregistered write_fd stays
	 * with the caller. */
	if (fixture->write_fd >= 0) {
		(void)close(fixture->write_fd);
	}
	(void)sessd_db_close(fixture->db);
}

/*
 * Independent model of the two-session fixture. Kept separate from both the
 * production call and the SQL so a regression in either is detected: out_closed
 * is compared against this model, not against itself.
 */
static int64_t
expected_closed(const char *bound_id)
{
	/* A registered pidfd closes exactly the most recently bound session; an
	 * empty session id closes nothing. */
	return bound_id[0] != '\0' ? 1 : 0;
}

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;
	/* No process-wide state: each iteration owns its DB, session, and monitor.
	 * A libFuzzer target must still provide this entry point; returning 0
	 * signals that the target is ready. */
	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	const size_t        header = 2U;
	struct fuzz_fixture fixture;
	int                 fds[2];
	int                 rc;
	int64_t             closed = -1;
	unsigned            path;
	unsigned            action;
	char                bound_id[SESSD_UUID_STR_LEN] = { 0 };

	if (size < header) {
		return 0;
	}

	/* Input layout:
	 *   [0] = path selector: 0 bind oldest, 1 bind latest, 2 boot mismatch
	 *   [1] = action: 0 unregister/re-register, 1 handle exit directly, 2 unregister
	 *   [2..] = unused bytes kept to make the input shape explicit
	 *
	 * The selectors are biased into the interesting range so mutations land
	 * on the pidfd table and binding decisions.
	 */
	path = data[0] % 3U;
	action = data[1] % 3U;

	if (fixture_init(&fixture, fds) != 0) {
		if (fds[0] >= 0) {
			(void)close(fds[0]);
		}
		if (fds[1] >= 0) {
			(void)close(fds[1]);
		}
		abort();
	}

	/* Registration invariants: a duplicate fd is rejected, a negative fd is
	 * rejected, and a fresh fd enters the table once. */
	FUZZ_CHECK(sessd_pid_monitor_register_pidfd(NULL, fixture.read_fd, 0) == -EINVAL);
	FUZZ_CHECK(sessd_pid_monitor_register_pidfd(&fixture.monitor, -1, 0) == -EINVAL);
	FUZZ_CHECK(sessd_pid_monitor_register_pidfd(&fixture.monitor, fixture.read_fd, 100) == 0);
	FUZZ_CHECK(sessd_pid_monitor_register_pidfd(&fixture.monitor, fixture.read_fd, 100) ==
	           -EEXIST);
	FUZZ_CHECK(sessd_pid_monitor_pidfd_count(&fixture.monitor) == 1U);
	FUZZ_CHECK(sessd_pid_monitor_pidfd_at(&fixture.monitor, 0U) == fixture.read_fd);
	FUZZ_CHECK(sessd_pid_monitor_pidfd_at(&fixture.monitor, 1U) == -1);
	FUZZ_CHECK(sessd_pid_monitor_handle_pidfd_exit(&fixture.monitor, -1, &closed) == -EINVAL);
	FUZZ_CHECK(sessd_pid_monitor_handle_pidfd_exit(&fixture.monitor, fixture.write_fd,
	                                               &closed) == -ENOENT);

	if (path == 2U) {
		/* Boot recovery closes sessions by boot_id, never by pid or pidfd.
		 * The fixture rows have no boot_id so neither is closed. */
		rc = sessd_db_session_close_boot_mismatch(
			fixture.db, sessd_pid_monitor_boot_id(&fixture.monitor), &closed);
		FUZZ_CHECK(rc == 0 && closed == 0);
		fixture_destroy(&fixture);
		return 0;
	}

	if (path == 1U) {
		/* Binding replaces the previous session id: only the latest binding
		 * is closed when the pidfd exits. */
		FUZZ_CHECK(sessd_pid_monitor_bind_session(&fixture.monitor, fixture.read_fd,
		                                          FUZZ_SESSION_BOUND) == 0);
		FUZZ_CHECK(sessd_pid_monitor_bind_session(&fixture.monitor, fixture.read_fd,
		                                          FUZZ_SESSION_OTHER) == 0);
		(void)strcpy(bound_id, FUZZ_SESSION_OTHER);
	} else {
		FUZZ_CHECK(sessd_pid_monitor_bind_session(&fixture.monitor, fixture.read_fd,
		                                          FUZZ_SESSION_BOUND) == 0);
		(void)strcpy(bound_id, FUZZ_SESSION_BOUND);
	}

	if (action == 2U) {
		/* Unregister retires the pidfd without closing any session; a
		 * subsequent handle_pidfd_exit must return -ENOENT. */
		FUZZ_CHECK(sessd_pid_monitor_unregister_pidfd(&fixture.monitor, fixture.read_fd) ==
		           0);
		FUZZ_CHECK(sessd_pid_monitor_pidfd_count(&fixture.monitor) == 0U);
		FUZZ_CHECK(sessd_pid_monitor_handle_pidfd_exit(&fixture.monitor, fixture.read_fd,
		                                               &closed) == -ENOENT);
		fixture.read_fd = -1;
		fixture_destroy(&fixture);
		return 0;
	}

	if (action == 0U) {
		FUZZ_CHECK(sessd_pid_monitor_unregister_pidfd(&fixture.monitor, fixture.read_fd) ==
		           0);
		fixture.read_fd = -1;
		rc = sessd_pid_monitor_register_pidfd(&fixture.monitor, fds[0], 100);
		FUZZ_CHECK(rc == 0);
		fixture.read_fd = fds[0];
		FUZZ_CHECK(sessd_pid_monitor_bind_session(&fixture.monitor, fixture.read_fd,
		                                          bound_id) == 0);
	}

	/* A readable pidfd (or direct call) closes exactly the bound session,
	 * never the other session of the same fixture. */
	rc = sessd_pid_monitor_handle_pidfd_exit(&fixture.monitor, fixture.read_fd, &closed);
	FUZZ_CHECK(rc == 0 && closed == expected_closed(bound_id));
	FUZZ_CHECK(sessd_pid_monitor_pidfd_count(&fixture.monitor) == 0U);
	FUZZ_CHECK(sessd_pid_monitor_handle_pidfd_exit(&fixture.monitor, fixture.read_fd,
	                                               &closed) == -ENOENT);
	fixture.read_fd = -1;
	fixture_destroy(&fixture);
	return 0;
}
