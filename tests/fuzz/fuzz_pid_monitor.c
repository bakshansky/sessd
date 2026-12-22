/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#include "sessd/common.h"
#include "sessd/db.h"
#include "sessd/pid_monitor.h"
#include "sessd/session.h"

#include "fuzz_common.h"

/*
 * Deterministic in-memory database and injected kernel surface. Two open
 * CONFIRMED sessions share pid 100 but carry different start ticks (5 and 9).
 * They are the PID-reuse pair from ADR-0009: a start-time match closes exactly
 * one of them, while a netlink exit (match=false) closes both. The database is
 * reopened every iteration so the model always starts from the same fixture,
 * regardless of what the previous input closed.
 *
 * An in-memory DB is cheap (no file, no flock) and keeps the fuzz loop off the
 * filesystem, exactly like fuzz_varlink.c uses ":memory:".
 */
#define FUZZ_DB_BOOT_ID "boot-a"
#define FUZZ_TICKS_OLD 5
#define FUZZ_TICKS_NEW 9
#define FUZZ_SESSION_OLD "00000000-0000-7000-8000-000000000005"
#define FUZZ_SESSION_NEW "00000000-0000-7000-8000-000000000009"

struct fuzz_fixture {
	struct sessd_db             *db;
	struct sessd_session_manager session;
	struct sessd_pid_monitor     monitor;
};

/*
 * The injected ops keep monitor init()/destroy() off the real kernel. No fuzz
 * input reaches netlink or /proc: handle_exit() and close_boot_mismatch() only
 * touch the in-memory DB. The boot id that read_boot_id() returns is selected
 * by the fuzz input (selected from fuzz_ops at init()), so boot recovery is
 * driven through the same seam the daemon uses at startup.
 */
static int
fuzz_read_start_ticks(pid_t pid, int64_t *out)
{
	(void)pid;
	*out = 0;
	return 0;
}

static int
fuzz_probe_alive(pid_t pid)
{
	(void)pid;
	return -ESRCH;
}

static int
fuzz_netlink_open(void)
{
	return -EPERM;
}

static int
fuzz_netlink_recv(int fd, pid_t *pid, int64_t *start_ticks, bool *has_start_ticks)
{
	(void)fd;
	(void)pid;
	(void)start_ticks;
	(void)has_start_ticks;
	return 0;
}

static void
fuzz_netlink_close(int fd)
{
	(void)fd;
}

/* Keep the injected boot id bounded like production's sessd_strlcpy() would.
 * The literals here are short, so the destination is always large enough; the
 * size guard keeps the callback safe if SESSD_MAX_BOOT_ID_LEN ever shrinks. */
static int
copy_boot_id(char *out, size_t size, const char *value)
{
	size_t length = strlen(value);

	if (out == NULL || size == 0U || length >= size) {
		return -EINVAL;
	}
	memcpy(out, value, length + 1U);
	return 0;
}

static int
fuzz_read_boot_id(char *out, size_t size)
{
	return copy_boot_id(out, size, FUZZ_DB_BOOT_ID);
}

static const struct sessd_pid_monitor_ops fuzz_ops = {
	.read_boot_id = fuzz_read_boot_id,
	.read_start_ticks = fuzz_read_start_ticks,
	.probe_alive = fuzz_probe_alive,
	.netlink_open = fuzz_netlink_open,
	.netlink_recv = fuzz_netlink_recv,
	.netlink_close = fuzz_netlink_close,
};

static int
fuzz_read_boot_id_other(char *out, size_t size)
{
	return copy_boot_id(out, size, "boot-b");
}

static int
fuzz_read_boot_id_empty(char *out, size_t size)
{
	if (size == 0U) {
		return -EINVAL;
	}
	out[0] = '\0';
	return 0;
}

static const struct sessd_pid_monitor_ops fuzz_ops_boot_b = {
	.read_boot_id = fuzz_read_boot_id_other,
	.read_start_ticks = fuzz_read_start_ticks,
	.probe_alive = fuzz_probe_alive,
	.netlink_open = fuzz_netlink_open,
	.netlink_recv = fuzz_netlink_recv,
	.netlink_close = fuzz_netlink_close,
};

static const struct sessd_pid_monitor_ops fuzz_ops_boot_empty = {
	.read_boot_id = fuzz_read_boot_id_empty,
	.read_start_ticks = fuzz_read_start_ticks,
	.probe_alive = fuzz_probe_alive,
	.netlink_open = fuzz_netlink_open,
	.netlink_recv = fuzz_netlink_recv,
	.netlink_close = fuzz_netlink_close,
};

static int
insert_session(struct sessd_db *db, const char *session_id, const char *user, int64_t ticks,
               const char *boot_id)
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
		.pid = 100,
		.pid_start_ticks = ticks,
		.boot_id = boot_id,
		.logout_us = 0,
	};

	return sessd_db_event_insert(db, &event, NULL);
}

static int
fixture_init(struct fuzz_fixture *fixture, const struct sessd_pid_monitor_ops *ops)
{
	fixture->db = NULL;
	if (sessd_db_open(":memory:", &fixture->db) != 0) {
		return 1;
	}
	if (insert_session(fixture->db, FUZZ_SESSION_OLD, "alice", FUZZ_TICKS_OLD,
	                   FUZZ_DB_BOOT_ID) != 0 ||
	    insert_session(fixture->db, FUZZ_SESSION_NEW, "bob", FUZZ_TICKS_NEW, FUZZ_DB_BOOT_ID) !=
	            0) {
		return 1;
	}
	if (sessd_session_init(&fixture->session, fixture->db, SESSD_SESSION_DEFAULT_TIMEOUT_US) !=
	    0) {
		return 1;
	}
	/* Fixed now_ms keeps every timer in the future; no maintenance or /proc
	 * poll can fire from handle_exit() or close_boot_mismatch(). */
	return sessd_pid_monitor_init(&fixture->monitor, fixture->db, &fixture->session, ops, 1000);
}

static void
fixture_destroy(struct fuzz_fixture *fixture)
{
	sessd_pid_monitor_destroy(&fixture->monitor);
	(void)sessd_db_close(fixture->db);
}

/*
 * Independent model of the two-session fixture. Kept separate from both the
 * production call and the SQL so a regression in either is detected: out_closed
 * is compared against this model, not against itself.
 */
static int64_t
expected_closed(pid_t pid, int64_t ticks, bool has_start_ticks, bool boot_path, unsigned boot_sel)
{
	if (boot_path) {
		return boot_sel == 2U ? 2 : 0;
	}
	if (pid <= 0) {
		return 0;
	}
	if (has_start_ticks && ticks <= 0) {
		return 0;
	}
	if (pid != 100) {
		return 0;
	}
	if (has_start_ticks) {
		return (ticks == FUZZ_TICKS_OLD || ticks == FUZZ_TICKS_NEW) ? 1 : 0;
	}
	return 2;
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
	const size_t                        header = 1U + 8U + 8U + 1U + 1U + 1U;
	struct fuzz_fixture                 fixture;
	const struct sessd_pid_monitor_ops *ops;
	bool                                has_start_ticks;
	bool                                boot_path;
	pid_t                               pid;
	int64_t                             ticks;
	int64_t                             closed = -1;
	int                                 rc;
	unsigned                            boot_sel;

	if (size < header) {
		return 0;
	}

	/* Input layout:
	 *   [0]      = path selector: 0 netlink exit, 1 /proc exit, 2 boot mismatch
	 *   [1..8]   = little-endian uint64 pid (biased to [-1000, 1000])
	 *   [9..16]  = little-endian uint64 ticks (biased to [-20, 20])
	 *   [17]     = has_start_ticks (bit 0; 0 for netlink exits)
	 *   [18]     = boot id selector: 0 empty, 1 current, 2 other boot
	 *   [19]     = cmd selector (folds into boot id for the boot path)
	 *   [20..]   = unused cmd bytes, kept to make the input shape explicit
	 *
	 * The numeric fields are biased into the interesting range so mutations
	 * land on the pid/tick comparison and the zero/negative edges, instead of
	 * on large values that can never match the fixture. */
	{
		uint64_t raw_pid = 0;
		uint64_t raw_ticks = 0;

		for (size_t index = 0; index < 8U; ++index) {
			raw_pid |= (uint64_t)data[1U + index] << (8U * index);
		}
		for (size_t index = 0; index < 8U; ++index) {
			raw_ticks |= (uint64_t)data[9U + index] << (8U * index);
		}
		pid = (pid_t)((int64_t)(raw_pid % 2001U) - 1000);
		ticks = (int64_t)(raw_ticks % 41U) - 20;
	}
	has_start_ticks = (data[17] & 1U) != 0U;
	boot_path = (data[0] % 3U) == 2U;
	boot_sel = data[18] % 3U;
	/* The cmd byte drives the boot path through read_boot_id(): a non-zero
	 * cmd forces the mismatch boot id. On the exit paths cmd is irrelevant. */
	if (data[19] != 0U) {
		boot_sel = 2U;
	}

	ops = boot_sel == 0U ? &fuzz_ops_boot_empty
	                     : (boot_sel == 1U ? &fuzz_ops : &fuzz_ops_boot_b);
	if (fixture_init(&fixture, ops) != 0) {
		abort();
	}

	/* Abort invariant: with a known start time, zero ticks means "unknown" and
	 * must NEVER close a session. handle_exit() passes match_start_ticks =
	 * has_start_ticks && start_ticks > 0, but the contract is stronger: an
	 * event claiming a zero start tick cannot turn into a PID-only close. */
	if (has_start_ticks && ticks == 0) {
		rc = sessd_pid_monitor_handle_exit(&fixture.monitor, pid, ticks, has_start_ticks,
		                                   &closed);
		if (rc != 0 || closed != 0) {
			abort();
		}
		fixture_destroy(&fixture);
		return 0;
	}

	/* Abort invariant: non-positive pids match nothing, on either exit path. */
	if (pid <= 0) {
		rc = sessd_pid_monitor_handle_exit(&fixture.monitor, pid, ticks, has_start_ticks,
		                                   &closed);
		if (rc != 0 || closed != 0) {
			abort();
		}
		fixture_destroy(&fixture);
		return 0;
	}

	if (boot_path) {
		/* Boot recovery is a separate path: it closes sessions by boot_id,
		 * never by pid or start ticks. The monitor's cached boot id is the
		 * fuzzed one (injected via ops->read_boot_id at init()), so use it
		 * for the mismatch check the daemon performs at startup. */
		rc = sessd_db_session_close_boot_mismatch(
			fixture.db, sessd_pid_monitor_boot_id(&fixture.monitor), &closed);
		if (rc != 0 ||
		    closed != expected_closed(pid, ticks, has_start_ticks, true, boot_sel)) {
			abort();
		}
		fixture_destroy(&fixture);
		return 0;
	}

	/* Abort invariant: boot mismatch is only handled on the boot path. Here
	 * boot_id is irrelevant to handle_exit(); the model must agree. */
	rc = sessd_pid_monitor_handle_exit(&fixture.monitor, pid, ticks, has_start_ticks, &closed);
	if (rc != 0 || closed != expected_closed(pid, ticks, has_start_ticks, false, boot_sel)) {
		abort();
	}

	/* Abort invariant: close_by_pid(match=true, ticks=0) is fail-closed. Pin
	 * the DB contract directly, even when handle_exit() is not the caller
	 * supplying the zero. */
	if (has_start_ticks) {
		int64_t direct = -1;

		rc = sessd_db_session_close_by_pid(fixture.db, pid, 0, true, &direct);
		if (rc != 0 || direct != 0) {
			abort();
		}
	}

	fixture_destroy(&fixture);
	return 0;
}
