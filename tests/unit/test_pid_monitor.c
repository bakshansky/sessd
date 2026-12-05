/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <linux/cn_proc.h>
#include <linux/connector.h>
#include <linux/netlink.h>

#include "sessd/common.h"
#include "sessd/db.h"
#include "sessd/maintenance.h"
#include "sessd/pid_monitor.h"
#include "sessd/session.h"

struct fake_event {
	pid_t   pid;
	int64_t start_ticks;
	bool    has_start_ticks;
};

struct fake_state {
	int               boot_result;
	char              boot_id[SESSD_MAX_BOOT_ID_LEN];
	int               probe_result;
	int               ticks_result;
	int64_t           ticks;
	int               open_result;
	int               recv_error;
	struct fake_event events[8];
	size_t            event_count;
	size_t            event_index;
	int               close_calls;
	/* Keep netlink_recv returning an event forever, so the drain loop cannot
	 * rely on the fake running out of data to stop. */
	bool infinite_events;
	/* Same idea for EINTR: retrying must also respect the iteration cap. */
	bool infinite_eintr;
	int  recv_calls;
};

static struct fake_state fake;

struct fixture {
	struct sessd_db             *db;
	struct sessd_session_manager session;
	struct sessd_pid_monitor     monitor;
};

static void
fake_reset(void)
{
	fake = (struct fake_state){ 0 };
	fake.boot_result = 0;
	fake.boot_id[0] = '\0';
	fake.open_result = -EPERM;
}

static int
fake_read_boot_id(char *out, size_t size)
{
	size_t index;

	if (fake.boot_result != 0) {
		return fake.boot_result;
	}
	for (index = 0; index + 1U < size && fake.boot_id[index] != '\0'; ++index) {
		out[index] = fake.boot_id[index];
	}
	out[index] = '\0';
	return 0;
}

static int
fake_read_start_ticks(pid_t pid, int64_t *out)
{
	(void)pid;
	if (fake.ticks_result != 0) {
		return fake.ticks_result;
	}
	*out = fake.ticks;
	return 0;
}

static int
fake_probe_alive(pid_t pid)
{
	(void)pid;
	return fake.probe_result;
}

static int
fake_netlink_open(void)
{
	return fake.open_result;
}

static int
fake_netlink_recv(int fd, pid_t *pid, int64_t *start_ticks, bool *has_start_ticks)
{
	(void)fd;
	fake.recv_calls += 1;
	if (fake.infinite_eintr) {
		return -EINTR;
	}
	if (fake.infinite_events) {
		*pid = 4242;
		*start_ticks = 0;
		*has_start_ticks = false;
		return 1;
	}
	if (fake.recv_error != 0) {
		int error = fake.recv_error;

		fake.recv_error = 0;
		return error;
	}
	if (fake.event_index >= fake.event_count) {
		return 0;
	}
	*pid = fake.events[fake.event_index].pid;
	*start_ticks = fake.events[fake.event_index].start_ticks;
	*has_start_ticks = fake.events[fake.event_index].has_start_ticks;
	fake.event_index += 1U;
	return 1;
}

static void
fake_netlink_close(int fd)
{
	(void)fd;
	fake.close_calls += 1;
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
fixture_init(struct fixture *fixture, int64_t now_ms)
{
	fixture->db = NULL;
	ASSERT_EQ_INT(sessd_db_open(":memory:", &fixture->db), 0);
	ASSERT_EQ_INT(sessd_session_init(&fixture->session, fixture->db,
	                                 SESSD_SESSION_DEFAULT_TIMEOUT_US),
	              0);
	ASSERT_EQ_INT(sessd_pid_monitor_init(&fixture->monitor, fixture->db, &fixture->session,
	                                     &fake_ops, now_ms),
	              0);
	return 0;
}

static void
fixture_destroy(struct fixture *fixture)
{
	sessd_pid_monitor_destroy(&fixture->monitor);
	(void)sessd_db_close(fixture->db);
}

static int
insert_process_session(struct fixture *fixture, const char *session_id, const char *user,
                       int64_t login_us, pid_t pid, int64_t start_ticks, const char *boot_id)
{
	struct sessd_event_t event = {
		.event_id = session_id,
		.session_id = session_id,
		.timestamp_us = login_us,
		.type = SESSD_EVENT_LOGIN,
		.status = SESSD_EVENT_CONFIRMED,
		.user = user,
		.tty = "pts/0",
		.host = "host-a",
		.service = "sshd",
		.source_ip = "10.0.0.1",
		.container = NULL,
		.pid = pid,
		.pid_start_ticks = start_ticks,
		.boot_id = boot_id,
		.logout_us = 0,
	};

	return sessd_db_event_insert(fixture->db, &event, NULL);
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

static int
test_parse_stat(void)
{
	static const char normal[] =
		"321 (bash) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 777 20";
	static const char spaced[] =
		"322 (my prog) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 888 20";
	static const char paren[] =
		"323 (a)b) R 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 999 20";
	pid_t   pid = 0;
	int64_t ticks = 0;

	ASSERT_EQ_INT(sessd_pid_monitor_parse_stat(normal, &pid, &ticks), 0);
	ASSERT_TRUE(pid == 321);
	ASSERT_TRUE(ticks == 777);
	ASSERT_EQ_INT(sessd_pid_monitor_parse_stat(spaced, &pid, &ticks), 0);
	ASSERT_TRUE(pid == 322);
	ASSERT_TRUE(ticks == 888);
	ASSERT_EQ_INT(sessd_pid_monitor_parse_stat(paren, &pid, &ticks), 0);
	ASSERT_TRUE(pid == 323);
	ASSERT_TRUE(ticks == 999);
	ASSERT_EQ_INT(sessd_pid_monitor_parse_stat("garbage", &pid, &ticks), -EINVAL);
	ASSERT_EQ_INT(sessd_pid_monitor_parse_stat("1 (x) S 1", &pid, &ticks), -EINVAL);
	ASSERT_EQ_INT(sessd_pid_monitor_parse_stat(NULL, &pid, &ticks), -EINVAL);
	ASSERT_EQ_INT(sessd_pid_monitor_parse_stat(normal, NULL, &ticks), -EINVAL);
	return 0;
}

static int
test_default_proc_ops(void)
{
	const struct sessd_pid_monitor_ops *ops = sessd_pid_monitor_default_ops();
	char                                boot_id[SESSD_MAX_BOOT_ID_LEN];
	int64_t                             ticks = 0;
	int                                 rc;

	ASSERT_EQ_INT(ops->read_start_ticks(getpid(), &ticks), 0);
	ASSERT_TRUE(ticks > 0);
	ASSERT_EQ_INT(ops->probe_alive(getpid()), 0);
	ASSERT_EQ_INT(ops->probe_alive(0), -ESRCH);
	rc = ops->read_boot_id(boot_id, sizeof(boot_id));
	ASSERT_EQ_INT(rc, 0);
	ASSERT_TRUE(boot_id[0] != '\0');
	return 0;
}

static int
test_handle_exit(void)
{
	struct fixture fixture;

	fake_reset();
	int64_t closed = 0;

	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	ASSERT_EQ_INT(insert_process_session(&fixture, "exit-1", "alice", 100, 500, 50, "boot-a"),
	              0);
	ASSERT_EQ_INT(insert_process_session(&fixture, "exit-2", "bob", 200, 500, 50, "boot-a"), 0);
	ASSERT_EQ_INT(insert_process_session(&fixture, "exit-3", "carol", 300, 600, 60, "boot-a"),
	              0);
	ASSERT_EQ_INT(insert_process_session(&fixture, "exit-4", "dave", 400, 0, 0, "boot-a"), 0);

	ASSERT_EQ_INT(sessd_pid_monitor_handle_exit(&fixture.monitor, 500, 50, true, &closed), 0);
	ASSERT_TRUE(closed == 2);
	ASSERT_EQ_INT(sessd_pid_monitor_handle_exit(&fixture.monitor, 600, 61, true, &closed), 0);
	ASSERT_TRUE(closed == 0);
	ASSERT_EQ_INT(sessd_pid_monitor_handle_exit(&fixture.monitor, 0, 0, false, &closed), 0);
	ASSERT_TRUE(closed == 0);
	ASSERT_EQ_INT(sessd_pid_monitor_handle_exit(&fixture.monitor, 600, 60, true, &closed), 0);
	ASSERT_TRUE(closed == 1);
	ASSERT_EQ_INT(count_open_sessions(&fixture), 1);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_netlink_drain(void)
{
	struct fixture fixture;
	int64_t        closed = 0;

	fake_reset();
	fake.open_result = 42;
	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_netlink_fd(&fixture.monitor), 42);
	ASSERT_EQ_INT(insert_process_session(&fixture, "nl-1", "alice", 100, 700, 70, "boot-a"), 0);

	fake.events[0] =
		(struct fake_event){ .pid = 700, .start_ticks = 0, .has_start_ticks = false };
	fake.event_count = 1;
	ASSERT_EQ_INT(sessd_pid_monitor_netlink_drain(&fixture.monitor, &closed), 0);
	ASSERT_TRUE(closed == 1);

	fake.recv_error = -ENOBUFS;
	ASSERT_EQ_INT(sessd_pid_monitor_netlink_drain(&fixture.monitor, &closed), 0);
	ASSERT_TRUE(closed == 0);
	ASSERT_EQ_INT(sessd_pid_monitor_netlink_fd(&fixture.monitor), 42);

	fake.recv_error = -EINTR;
	fake.event_index = 0;
	fake.event_count = 0;
	ASSERT_EQ_INT(sessd_pid_monitor_netlink_drain(&fixture.monitor, &closed), 0);

	fake.recv_error = -EIO;
	ASSERT_EQ_INT(sessd_pid_monitor_netlink_drain(&fixture.monitor, &closed), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_netlink_fd(&fixture.monitor), -1);
	ASSERT_TRUE(fake.close_calls == 1);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_poll_dead(void)
{
	struct fixture fixture;

	fake_reset();
	int64_t closed = 0;

	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	ASSERT_EQ_INT(insert_process_session(&fixture, "poll-1", "a", 100, 800, 80, "boot-a"), 0);
	ASSERT_EQ_INT(insert_process_session(&fixture, "poll-2", "b", 200, 801, 81, "boot-a"), 0);
	ASSERT_EQ_INT(insert_process_session(&fixture, "poll-3", "c", 300, 802, 82, "boot-a"), 0);
	ASSERT_EQ_INT(insert_process_session(&fixture, "poll-4", "d", 400, 803, 83, "boot-a"), 0);
	ASSERT_EQ_INT(insert_process_session(&fixture, "poll-5", "e", 500, 804, 84, "boot-a"), 0);
	ASSERT_EQ_INT(insert_process_session(&fixture, "poll-6", "f", 600, 0, 0, "boot-a"), 0);

	/* probe_alive is shared by all rows, so a single ESRCH close every pid row
	 * at once; the count below checks they all get closed. */
	fake.probe_result = -ESRCH;
	ASSERT_EQ_INT(sessd_pid_monitor_poll_dead(&fixture.monitor, &closed), 0);
	ASSERT_TRUE(closed == 5);
	ASSERT_EQ_INT(count_open_sessions(&fixture), 1);

	ASSERT_EQ_INT(insert_process_session(&fixture, "poll-7", "g", 700, 805, 85, "boot-a"), 0);
	fake.probe_result = 0;
	fake.ticks_result = 0;
	fake.ticks = 86;
	ASSERT_EQ_INT(sessd_pid_monitor_poll_dead(&fixture.monitor, &closed), 0);
	ASSERT_TRUE(closed == 1);

	ASSERT_EQ_INT(insert_process_session(&fixture, "poll-8", "h", 800, 806, 86, "boot-a"), 0);
	fake.ticks = 86;
	ASSERT_EQ_INT(sessd_pid_monitor_poll_dead(&fixture.monitor, &closed), 0);
	ASSERT_TRUE(closed == 0);

	ASSERT_EQ_INT(insert_process_session(&fixture, "poll-9", "i", 900, 807, 87, "boot-a"), 0);
	fake.probe_result = -EPERM;
	ASSERT_EQ_INT(sessd_pid_monitor_poll_dead(&fixture.monitor, &closed), 0);
	ASSERT_TRUE(closed == 0);

	fake.probe_result = -EINVAL;
	ASSERT_EQ_INT(sessd_pid_monitor_poll_dead(&fixture.monitor, &closed), 0);
	ASSERT_TRUE(closed == 0);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_run_due(void)
{
	struct fixture                  fixture;
	struct sessd_maintenance_result result = { 0 };

	fake_reset();
	fake.boot_result = 0;
	fake.boot_id[0] = 'b';
	fake.boot_id[1] = '\0';
	fake.probe_result = -ESRCH;
	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	ASSERT_TRUE(strcmp(sessd_pid_monitor_boot_id(&fixture.monitor), "b") == 0);
	ASSERT_EQ_INT(sessd_pid_monitor_timeout_ms(&fixture.monitor, 1000), 30000);
	ASSERT_EQ_INT(insert_process_session(&fixture, "due-1", "alice", 100, 900, 90, "a"), 0);

	ASSERT_EQ_INT(sessd_pid_monitor_run_due(&fixture.monitor, 31000, 1000000, &result), 0);
	ASSERT_EQ_INT(count_open_sessions(&fixture), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_run_due(&fixture.monitor, 61000, 1000000, &result), 0);
	ASSERT_EQ_INT(count_open_sessions(&fixture), 0);
	ASSERT_TRUE(result.recovered == 0);

	ASSERT_EQ_INT(insert_process_session(&fixture, "due-2", "bob", 200, 901, 91, "old"), 0);
	fake.probe_result = 0;
	fake.ticks = 91;
	ASSERT_EQ_INT(
		sessd_pid_monitor_run_due(&fixture.monitor, 61000 + 86400000, 2000000, &result), 0);
	ASSERT_TRUE(result.recovered == 1);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_guards(void)
{
	pid_t                           pid = 0;
	int64_t                         ticks = 0;
	int64_t                         closed = 0;
	struct sessd_maintenance_result result;

	ASSERT_EQ_INT(sessd_pid_monitor_init(NULL, NULL, NULL, NULL, 0), -EINVAL);
	ASSERT_EQ_INT(sessd_pid_monitor_timeout_ms(NULL, 0), -1);
	ASSERT_EQ_INT(sessd_pid_monitor_netlink_fd(NULL), -1);
	ASSERT_TRUE(strcmp(sessd_pid_monitor_boot_id(NULL), "") == 0);
	ASSERT_EQ_INT(sessd_pid_monitor_handle_exit(NULL, 1, 0, false, &closed), -EINVAL);
	ASSERT_EQ_INT(sessd_pid_monitor_poll_dead(NULL, &closed), -EINVAL);
	ASSERT_EQ_INT(sessd_pid_monitor_run_due(NULL, 0, 0, &result), -EINVAL);
	ASSERT_EQ_INT(sessd_pid_monitor_netlink_drain(NULL, &closed), 0);
	sessd_pid_monitor_destroy(NULL);
	ASSERT_EQ_INT(sessd_pid_monitor_parse_stat("", &pid, &ticks), -EINVAL);
	return 0;
}

static int
test_netlink_rejects_short_payload(void)
{
	const struct sessd_pid_monitor_ops *ops = sessd_pid_monitor_default_ops();
	union {
		struct nlmsghdr alignment;
		unsigned char bytes[NLMSG_SPACE(sizeof(struct cn_msg) + sizeof(struct proc_event))];
	} message;
	struct nlmsghdr  *header;
	struct cn_msg    *connector;
	struct proc_event event = { 0 };
	int               sockets[2];
	pid_t             pid = 0;
	int64_t           ticks = 0;
	bool              has_start_ticks = false;

	ASSERT_TRUE(ops != NULL && ops->netlink_recv != NULL);
	ASSERT_EQ_INT(socketpair(AF_UNIX, SOCK_DGRAM, 0, sockets), 0);
	memset(&message, 0, sizeof(message));
	header = (struct nlmsghdr *)message.bytes;
	connector = (struct cn_msg *)NLMSG_DATA(header);

	header->nlmsg_len = NLMSG_LENGTH(sizeof(struct cn_msg) + sizeof(struct proc_event));
	header->nlmsg_type = NLMSG_DONE;
	header->nlmsg_pid = (uint32_t)getpid();
	connector->id.idx = CN_IDX_PROC;
	connector->id.val = CN_VAL_PROC;
	connector->len = (uint16_t)sizeof(event);
	event.what = PROC_EVENT_EXIT;
	event.event_data.exit.process_pid = 4242;
	/* cn_msg.data is only 4-byte aligned, so build proc_event on the stack and
	 * memcpy it in: a cast here would be an unaligned access on strict ABIs. */
	memcpy(connector->data, &event, sizeof(event));

	ASSERT_TRUE(send(sockets[0], message.bytes, header->nlmsg_len, 0) ==
	            (ssize_t)header->nlmsg_len);
	ASSERT_EQ_INT(ops->netlink_recv(sockets[1], &pid, &ticks, &has_start_ticks), 1);
	ASSERT_EQ_INT((int)pid, 4242);

	/* A truncated netlink frame must not be parsed from the previous event's
	 * leftover stack bytes. */
	header->nlmsg_len = NLMSG_LENGTH(sizeof(struct cn_msg));
	ASSERT_TRUE(send(sockets[0], message.bytes, header->nlmsg_len, 0) ==
	            (ssize_t)header->nlmsg_len);
	ASSERT_EQ_INT(ops->netlink_recv(sockets[1], &pid, &ticks, &has_start_ticks), 0);

	ASSERT_EQ_INT(close(sockets[0]), 0);
	ASSERT_EQ_INT(close(sockets[1]), 0);
	return 0;
}

/**
 * test_netlink_drain_is_bounded() - a stream of exits cannot stall the loop.
 *
 * With an endlessly readable socket the drain must stop after 256 iterations
 * and return control to poll(). The next call resumes the queue.
 */
static int
test_netlink_drain_is_bounded(void)
{
	struct fixture fixture;
	int64_t        closed = 0;

	fake_reset();
	fake.open_result = 42;
	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);

	fake.infinite_events = true;
	fake.recv_calls = 0;
	ASSERT_EQ_INT(sessd_pid_monitor_netlink_drain(&fixture.monitor, &closed), 0);
	ASSERT_EQ_INT(fake.recv_calls, 256);

	/* The fd stays open, so the next drain resumes the queue rather than
	 * losing the events that did not fit in this batch. */
	ASSERT_EQ_INT(sessd_pid_monitor_netlink_fd(&fixture.monitor), 42);
	fake.recv_calls = 0;
	fake.infinite_events = false;
	fake.event_index = 0;
	fake.event_count = 0;
	ASSERT_EQ_INT(sessd_pid_monitor_netlink_drain(&fixture.monitor, &closed), 0);
	ASSERT_EQ_INT(fake.recv_calls, 1);

	fixture_destroy(&fixture);
	return 0;
}

/**
 * test_pending_abort_uses_short_timer() - PENDING expiry is not daily.
 *
 * At 60 seconds the abort deadline is due; at 61 seconds the row is aborted
 * even though the daily maintenance deadline (60s first delay is shared, but
 * full maintenance recovery/prune path) is not due until much later.
 */
static int
test_pending_abort_uses_short_timer(void)
{
	struct fixture                  fixture;
	struct sessd_maintenance_result result = { 0 };
	struct sessd_event_lookup_t     lookup;
	int64_t                         now_us = INT64_C(1000000000);
	int64_t                         pending_us = now_us - INT64_C(120000000);

	fake_reset();
	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	ASSERT_EQ_INT(insert_pending_session(&fixture, "short-abort", pending_us), 0);

	/* 60 seconds later the abort timer fires, before the /proc poll (30s)
	 * or the daily maintenance pass. */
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

	fake_reset();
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

/**
 * test_drain_eintr_bounded() - even EINTR retries respect the 256 cap.
 */
static int
test_drain_eintr_bounded(void)
{
	struct fixture fixture;
	int64_t        closed = 0;

	fake_reset();
	fake.open_result = 42;
	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	fake.infinite_eintr = true;
	fake.recv_calls = 0;
	fake.infinite_events = false;
	ASSERT_EQ_INT(sessd_pid_monitor_netlink_drain(&fixture.monitor, &closed), 0);
	ASSERT_EQ_INT(fake.recv_calls, 256);
	fixture_destroy(&fixture);
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_parse_stat),
	RUN_TEST(test_default_proc_ops),
	RUN_TEST(test_handle_exit),
	RUN_TEST(test_netlink_drain),
	RUN_TEST(test_poll_dead),
	RUN_TEST(test_run_due),
	RUN_TEST(test_guards),
	RUN_TEST(test_netlink_rejects_short_payload),
	RUN_TEST(test_netlink_drain_is_bounded),
	RUN_TEST(test_pending_abort_uses_short_timer),
	RUN_TEST(test_abort_runs_when_db_degraded),
	RUN_TEST(test_drain_eintr_bounded),
};

TEST_MAIN(cases)
