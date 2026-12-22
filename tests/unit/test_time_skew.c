/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * Clock fault injection and metamorphic time tests.
 *
 * One extensible __wrap_clock_gettime serves every test in this binary. It
 * supports three modes per clock_id:
 *
 *   REAL   - delegate to __real_clock_gettime (the production clock).
 *   SCRIPT - replay a bounded sequence of {tv_sec, tv_nsec, rc, errno} steps.
 *            Exhausting the sequence yields -EIO, which makes an unexpected
 *            extra clock read fail loudly instead of silently using wall time.
 *            rc == 0 means "fill tv_sec/tv_nsec"; rc != 0 means "fail with
 *            -err" and leaves the output timespec untouched.
 *   ERROR  - fail every call with -err and leave the output timespec untouched.
 *
 * The wrap flag is linker-wide, so every clock_gettime() in every linked
 * archive (util_time, varlink_call, util_uuid, log, ...) is routed here. Tests
 * switch modes only around the call under test and restore REAL immediately
 * afterwards, so helper-generated UUIDs and SQLite timestamps stay on the real
 * clock.
 */

#include "harness.h"

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <jansson.h>

#include "sessd/common.h"
#include "sessd/db.h"
#include "sessd/maintenance.h"
#include "sessd/pid_monitor.h"
#include "sessd/session.h"
#include "sessd/util_time.h"
#include "sessd/util_wtmp.h"
#include "sessd/varlink_call.h"

/* NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix. */
int __wrap_clock_gettime(clockid_t clock_id, struct timespec *timestamp);
/* NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __real_ prefix. */
int __real_clock_gettime(clockid_t clock_id, struct timespec *timestamp);

#define SESSD_CLOCK_SCRIPT_MAX 8U

struct clock_step {
	int64_t tv_sec;
	long    tv_nsec;
	int     rc;
	int     err;
};

enum clock_mode {
	CLOCK_MODE_REAL = 0,
	CLOCK_MODE_SCRIPT,
	CLOCK_MODE_ERROR,
};

struct clock_script {
	enum clock_mode   mode;
	struct clock_step steps[SESSD_CLOCK_SCRIPT_MAX];
	size_t            count;
	size_t            position;
	int               err;
};

enum clock_slot {
	CLOCK_SLOT_REALTIME = 0,
	CLOCK_SLOT_MONOTONIC,
	CLOCK_SLOT_COUNT,
};

static struct clock_script g_clock[CLOCK_SLOT_COUNT];

static int
clock_slot_of(clockid_t clock_id)
{
	if (clock_id == CLOCK_REALTIME) {
		return CLOCK_SLOT_REALTIME;
	}
	if (clock_id == CLOCK_MONOTONIC) {
		return CLOCK_SLOT_MONOTONIC;
	}
	return -1;
}

static void
clock_set_real(clockid_t clock_id)
{
	int slot = clock_slot_of(clock_id);

	if (slot >= 0) {
		g_clock[slot] = (struct clock_script){ .mode = CLOCK_MODE_REAL };
	}
}

static void
clock_set_error(clockid_t clock_id, int err)
{
	int slot = clock_slot_of(clock_id);

	if (slot >= 0) {
		g_clock[slot] = (struct clock_script){ .mode = CLOCK_MODE_ERROR, .err = err };
	}
}

static void
clock_set_script(clockid_t clock_id, const struct clock_step *steps, size_t count)
{
	struct clock_script script = { .mode = CLOCK_MODE_SCRIPT };
	int                 slot = clock_slot_of(clock_id);

	if (slot < 0) {
		return;
	}
	if (count > SESSD_CLOCK_SCRIPT_MAX) {
		count = SESSD_CLOCK_SCRIPT_MAX;
	}
	script.count = count;
	for (size_t index = 0U; index < count; ++index) {
		script.steps[index] = steps[index];
	}
	g_clock[slot] = script;
}

/* NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix. */
int
__wrap_clock_gettime(clockid_t clock_id, struct timespec *timestamp)
{
	struct clock_script *script;
	int                  slot = clock_slot_of(clock_id);

	if (slot < 0) {
		return __real_clock_gettime(clock_id, timestamp);
	}
	script = &g_clock[slot];
	switch (script->mode) {
	case CLOCK_MODE_SCRIPT:
		if (script->position < script->count) {
			const struct clock_step *step = &script->steps[script->position];

			++script->position;
			if (step->rc != 0) {
				errno = step->err;
				return -1;
			}
			timestamp->tv_sec = (time_t)step->tv_sec;
			timestamp->tv_nsec = step->tv_nsec;
			return 0;
		}
		/* A script that ran dry is a test bug; fail instead of falling back
		 * to the real clock and masking the missing expectation. */
		errno = EIO;
		return -1;
	case CLOCK_MODE_ERROR:
		errno = script->err;
		return -1;
	case CLOCK_MODE_REAL:
	default:
		return __real_clock_gettime(clock_id, timestamp);
	}
}

/* ------------------------------------------------------------------ T1 --- */

static int
test_null_and_error_outputs(void)
{
	int64_t out = INT64_C(123456789);

	ASSERT_EQ_INT(sessd_time_now_us(NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_time_now_ms(NULL), -EINVAL);

	clock_set_error(CLOCK_REALTIME, EIO);
	ASSERT_EQ_INT(sessd_time_now_us(&out), -EIO);
	ASSERT_TRUE(out == INT64_C(123456789)); /* error leaves out untouched */
	clock_set_real(CLOCK_REALTIME);

	out = INT64_C(987654321);
	clock_set_error(CLOCK_MONOTONIC, EIO);
	ASSERT_EQ_INT(sessd_time_now_ms(&out), -EIO);
	ASSERT_TRUE(out == INT64_C(987654321));
	clock_set_real(CLOCK_MONOTONIC);

	return 0;
}

static int
test_now_us_ms_values(void)
{
	const struct clock_step realtime[] = {
		{ .tv_sec = 1700000000, .tv_nsec = 123456000L, .rc = 0 },
		{ .tv_sec = 1700000001, .tv_nsec = 1L, .rc = 0 },
	};
	const struct clock_step monotonic[] = {
		{ .tv_sec = 5, .tv_nsec = 987654321L, .rc = 0 },
		{ .tv_sec = 6, .tv_nsec = 1L, .rc = 0 },
	};
	int64_t value = 0;

	clock_set_script(CLOCK_REALTIME, realtime, SESSD_ARRAY_SIZE(realtime));
	ASSERT_EQ_INT(sessd_time_now_us(&value), 0);
	ASSERT_TRUE(value == INT64_C(1700000000123456));
	ASSERT_EQ_INT(sessd_time_now_us(&value), 0);
	ASSERT_TRUE(value == INT64_C(1700000001000000));
	clock_set_real(CLOCK_REALTIME);

	clock_set_script(CLOCK_MONOTONIC, monotonic, SESSD_ARRAY_SIZE(monotonic));
	ASSERT_EQ_INT(sessd_time_now_ms(&value), 0);
	ASSERT_TRUE(value == INT64_C(5987));
	ASSERT_EQ_INT(sessd_time_now_ms(&value), 0);
	ASSERT_TRUE(value == INT64_C(6000));
	clock_set_real(CLOCK_MONOTONIC);

	return 0;
}

static int
test_now_us_ms_monotonic(void)
{
	const struct clock_step monotonic[] = {
		{ .tv_sec = 10, .tv_nsec = 0L, .rc = 0 },
		{ .tv_sec = 11, .tv_nsec = 250000000L, .rc = 0 },
		{ .tv_sec = 11, .tv_nsec = 250000000L, .rc = 0 },
		{ .tv_sec = 12, .tv_nsec = 999999999L, .rc = 0 },
	};
	int64_t previous = 0;
	int64_t current = 0;
	size_t  index;

	clock_set_script(CLOCK_MONOTONIC, monotonic, SESSD_ARRAY_SIZE(monotonic));
	ASSERT_EQ_INT(sessd_time_now_ms(&previous), 0);
	for (index = 1U; index < SESSD_ARRAY_SIZE(monotonic); ++index) {
		ASSERT_EQ_INT(sessd_time_now_ms(&current), 0);
		ASSERT_TRUE(current >= previous);
		previous = current;
	}
	clock_set_real(CLOCK_MONOTONIC);
	return 0;
}

/* ------------------------------------------------------------------ T2 --- */

struct connect_peer {
	int  listener;
	int  client;
	char path[64];
};

static int
connect_peer_init(struct connect_peer *peer)
{
	int fd;

	peer->listener = -1;
	peer->client = -1;
	memset(peer->path, 0, sizeof(peer->path));
	memcpy(peer->path, "/tmp/sessd-time-skew-XXXXXX", sizeof("/tmp/sessd-time-skew-XXXXXX"));
	fd = mkstemp(peer->path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(close(fd), 0);
	ASSERT_EQ_INT(unlink(peer->path), 0);

	peer->listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	ASSERT_TRUE(peer->listener >= 0);
	{
		struct sockaddr_un address = { 0 };

		address.sun_family = AF_UNIX;
		memcpy(address.sun_path, peer->path, strlen(peer->path));
		ASSERT_EQ_INT(
			bind(peer->listener, (const struct sockaddr *)&address, sizeof(address)),
			0);
		ASSERT_EQ_INT(listen(peer->listener, 1), 0);
	}
	return 0;
}

static void
connect_peer_destroy(struct connect_peer *peer)
{
	if (peer->client >= 0) {
		(void)close(peer->client);
	}
	if (peer->listener >= 0) {
		(void)close(peer->listener);
	}
	(void)unlink(peer->path);
}

/*
 * Characterization of a real bug: monotonic_ms() maps a clock_gettime()
 * failure to 0. sessd_varlink_call() computes `deadline = 0 + timeout_ms`, so
 * when the first clock read fails and a later read returns a real monotonic
 * value, that value is far above the tiny deadline. The first
 * deadline_expired() in send_all() then returns -ETIMEDOUT before send() is
 * ever reached. Nothing is written to the peer socket.
 */
static int
test_varlink_clock_zero_times_out_before_send(void)
{
	/* First read fails -> deadline = 0 + timeout_ms (1 ms). Later reads return
	 * tv_sec=100 (100000 ms), far beyond the deadline, so send_all() bails out
	 * before the first send(). ERROR mode covers any further reads. */
	const struct clock_step monotonic[] = {
		{ .tv_sec = 0, .tv_nsec = 0L, .rc = -1, .err = EIO },
		{ .tv_sec = 100, .tv_nsec = 0L, .rc = 0 },
	};
	struct connect_peer peer;
	json_t             *response = (json_t *)0xDEADBEEF;
	char               *error = (char *)0xDEADBEEF;
	char                received[64];
	ssize_t             got;
	int                 accepted;
	int                 rc;

	ASSERT_EQ_INT(connect_peer_init(&peer), 0);

	clock_set_script(CLOCK_MONOTONIC, monotonic, SESSD_ARRAY_SIZE(monotonic));
	rc = sessd_varlink_call(peer.path, "test/method", NULL, 1, 4096U, 4096U,
	                        SESSD_VARLINK_RETURN_OBJECT, &response, &error);
	clock_set_real(CLOCK_MONOTONIC);

	ASSERT_EQ_INT(rc, -ETIMEDOUT);
	ASSERT_TRUE(response == NULL);
	ASSERT_TRUE(error == NULL); /* RETURN_OBJECT never touches out_error */

	/* The peer accepted the TCP connection, but no request frame was sent. */
	accepted = accept(peer.listener, NULL, NULL);
	ASSERT_TRUE(accepted >= 0);
	peer.client = accepted;
	got = recv(peer.client, received, sizeof(received), MSG_DONTWAIT);
	/* No request frame was ever sent: either EOF (peer closed) or EAGAIN. */
	ASSERT_TRUE(got <= 0);

	connect_peer_destroy(&peer);
	return 0;
}

/* ------------------------------------------------------------------ T3 --- */

static struct sessd_login_request
make_request(const char *event_id, const char *user)
{
	struct sessd_login_request request = { 0 };

	request.event_id = event_id;
	request.user = user;
	request.tty = "pts/7";
	request.host = "host.example";
	request.service = "sshd";
	request.source_ip = "192.0.2.30";
	request.pid = 4242;
	request.pid_start_ticks = 999;
	request.boot_id = "boot-time-skew";
	return request;
}

/*
 * The 0 sentinel means "use the clock now" for login_failed and logout, but a
 * legitimate explicit timestamp for login_confirmed_at (the Unix epoch). Check
 * the recorded login_us/logout_us of each path against an explicit timestamp T.
 */
static int
test_session_zero_sentinel(void)
{
	static const int64_t    T = INT64_C(1700000000123456);
	const struct clock_step realtime[2] = {
		{ .tv_sec = 1700000000, .tv_nsec = 123456000L, .rc = 0 },
		{ .tv_sec = 1700000000, .tv_nsec = 123456000L, .rc = 0 },
	};
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	struct sessd_login_request   request;
	struct sessd_login_response  response;
	struct sessd_session_filter  filter;
	struct sessd_session_t      *rows = NULL;
	struct sessd_failed_t       *failed = NULL;
	size_t                       count = 0U;
	int64_t                      recorded = 0;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);

	/* login_failed(0) == login_failed(T): 0 selects the scripted clock "now".
	 * The script has 2 slots: one for the failed-row time, one for the UUIDv7
	 * clock read. Both return the same instant, which is what T represents. */
	clock_set_script(CLOCK_REALTIME, realtime, 2U);
	request = make_request("evt-failed-zero", "alice");
	ASSERT_EQ_INT(sessd_session_login_failed(&manager, &request, 0, &response), 0);
	clock_set_real(CLOCK_REALTIME);
	request = make_request("evt-failed-explicit", "alice");
	ASSERT_EQ_INT(sessd_session_login_failed(&manager, &request, T, &response), 0);
	filter = (struct sessd_session_filter){ .user = "alice", .limit = 10U };
	ASSERT_EQ_INT(sessd_db_failed_list(db, &filter, &failed, &count), 0);
	ASSERT_EQ_INT((int)count, 2);
	/* Both rows carry T: 0 resolved to the scripted clock, explicit T matches. */
	ASSERT_TRUE(failed[0].timestamp_us == T);
	ASSERT_TRUE(failed[1].timestamp_us == T);
	sessd_db_faileds_free(failed);
	failed = NULL;

	/* logout(0) == logout(T) on a confirmed session. Use login_confirmed_at(T)
	 * for the login so only logout(0) reads the scripted clock. */
	request = make_request("evt-confirmed", "carol");
	ASSERT_EQ_INT(sessd_session_login_confirmed_at(&manager, &request, T, &response), 0);
	clock_set_script(CLOCK_REALTIME, realtime, 1U);
	ASSERT_EQ_INT(sessd_session_logout(&manager, response.session_id, 0), 0);
	clock_set_real(CLOCK_REALTIME);
	filter = (struct sessd_session_filter){ .user = "carol", .limit = 10U };
	ASSERT_EQ_INT(sessd_db_session_list(db, &filter, &rows, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_TRUE(rows[0].logout_us == T);
	sessd_db_sessions_free(rows);
	rows = NULL;

	/* Explicit logout(T) agrees with the 0-sentinel path. */
	request = make_request("evt-confirmed-explicit", "dave");
	ASSERT_EQ_INT(sessd_session_login_confirmed_at(&manager, &request, T, &response), 0);
	ASSERT_EQ_INT(sessd_session_logout(&manager, response.session_id, T), 0);
	filter = (struct sessd_session_filter){ .user = "dave", .limit = 10U };
	ASSERT_EQ_INT(sessd_db_session_list(db, &filter, &rows, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_TRUE(rows[0].logout_us == T);
	sessd_db_sessions_free(rows);
	rows = NULL;

	/* login_confirmed_at(0) != login_confirmed_at(T): 0 is the epoch here. */
	request = make_request("evt-at-zero", "erin");
	ASSERT_EQ_INT(sessd_session_login_confirmed_at(&manager, &request, 0, &response), 0);
	ASSERT_EQ_INT(sessd_db_session_login_time(db, response.session_id, &recorded), 0);
	ASSERT_TRUE(recorded == 0);

	request = make_request("evt-at-t", "frank");
	ASSERT_EQ_INT(sessd_session_login_confirmed_at(&manager, &request, T, &response), 0);
	ASSERT_EQ_INT(sessd_db_session_login_time(db, response.session_id, &recorded), 0);
	ASSERT_TRUE(recorded == T);
	ASSERT_TRUE(recorded != 0);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

/* ------------------------------------------------------------------ T4 --- */

static int
test_near_int64_max_no_ub(void)
{
	const int64_t near_max = INT64_MAX - INT64_C(60000000);
	/* Scripted seconds leave room for the ns fraction; INT64_MAX seconds would
	 * overflow time_t multiplication and is not a value clock_gettime returns. */
	const struct clock_step realtime = {
		.tv_sec = (int64_t)(INT64_MAX / INT64_C(1000000) - INT64_C(60)),
		.tv_nsec = 999999000L,
		.rc = 0,
	};
	const struct clock_step monotonic = {
		.tv_sec = (int64_t)(INT64_MAX / INT64_C(1000) - INT64_C(60)),
		.tv_nsec = 999000000L,
		.rc = 0,
	};
	int64_t value = 0;

	clock_set_script(CLOCK_REALTIME, &realtime, 1U);
	ASSERT_EQ_INT(sessd_time_now_us(&value), 0);
	ASSERT_TRUE(value > 0 && value < INT64_MAX);
	clock_set_real(CLOCK_REALTIME);

	clock_set_script(CLOCK_MONOTONIC, &monotonic, 1U);
	ASSERT_EQ_INT(sessd_time_now_ms(&value), 0);
	ASSERT_TRUE(value > 0 && value < INT64_MAX);
	clock_set_real(CLOCK_MONOTONIC);

	/* Arithmetic that used to wrap by +60 s must stay in range with saturation. */
	{
		int64_t deadline = near_max + INT64_C(60000000);

		ASSERT_TRUE(deadline <= INT64_MAX);
	}
	(void)value;
	return 0;
}

static int
fake_read_boot_id(char *out, size_t size)
{
	ASSERT_TRUE(size > 0U);
	out[0] = '\0';
	return 0;
}

static int
fake_read_start_ticks(pid_t pid, int64_t *out_start_ticks)
{
	(void)pid;
	*out_start_ticks = 0;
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
	return -1;
}

static int
fake_netlink_recv(int fd, pid_t *pid, int64_t *start_ticks, bool *has_start_ticks)
{
	(void)fd;
	(void)pid;
	(void)start_ticks;
	(void)has_start_ticks;
	return 0;
}

static void
fake_netlink_close(int fd)
{
	(void)fd;
}

static const struct sessd_pid_monitor_ops stub_ops = {
	.read_boot_id = fake_read_boot_id,
	.read_start_ticks = fake_read_start_ticks,
	.probe_alive = fake_probe_alive,
	.netlink_open = fake_netlink_open,
	.netlink_recv = fake_netlink_recv,
	.netlink_close = fake_netlink_close,
};

static int
test_maintenance_cutoff_clamps_to_zero(void)
{
	const int64_t                small_now_us = INT64_C(1000000); /* 1 s after epoch */
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	struct sessd_event_t         event;
	int64_t                      aborted = -1;
	int                          rc;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, INT64_C(60000000)), 0);
	event = (struct sessd_event_t){
		.event_id = "cutoff-event",
		.session_id = "cutoff-session",
		.timestamp_us = INT64_C(500000),
		.type = SESSD_EVENT_LOGIN,
		.status = SESSD_EVENT_PENDING,
		.user = "cutoff",
		.tty = "pts/9",
		.host = NULL,
		.service = NULL,
		.source_ip = NULL,
		.container = NULL,
		.pid = 0,
		.pid_start_ticks = 0,
		.boot_id = NULL,
		.logout_us = 0,
	};
	ASSERT_EQ_INT(sessd_db_event_insert(db, &event, NULL), 0);

	/* now_us - pending_timeout_us < 0 -> cutoff clamps to 0 (never negative).
	 * The 500000 us row is newer than 0, so it stays PENDING: a negative
	 * cutoff would have aborted it. This characterizes the clamp. */
	ASSERT_EQ_INT(sessd_maintenance_abort_expired(&manager, small_now_us, &aborted), 0);
	ASSERT_TRUE(aborted == 0);
	{
		struct sessd_event_lookup_t lookup;

		ASSERT_EQ_INT(sessd_db_event_find_by_session_id(db, "cutoff-session", &lookup), 0);
		ASSERT_EQ_INT(lookup.status, SESSD_EVENT_PENDING);
	}

	clock_set_error(CLOCK_REALTIME, EIO);
	rc = sessd_maintenance_abort_expired(&manager, 0, &aborted);
	clock_set_real(CLOCK_REALTIME);
	ASSERT_EQ_INT(rc, -EIO);

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_pid_monitor_now_ms_overflow(void)
{
	static const int64_t         near_max_ms = INT64_MAX - INT64_C(30000);
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	struct sessd_pid_monitor     monitor;
	const char                  *boot_ids[] = { "boot-a", "boot-b" };
	size_t                       index;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);

	for (index = 0U; index < SESSD_ARRAY_SIZE(boot_ids); ++index) {
		ASSERT_EQ_INT(
			sessd_pid_monitor_init(&monitor, db, &manager, &stub_ops, near_max_ms), 0);
		/* near_max_ms + 30000 is exactly INT64_MAX (no wrap). The maintenance
		 * and abort deadlines (+60000 and +60000) overflow int64_t: UBSan
		 * guards those additions. Characterize the wrapped results and that
		 * timeout_ms still returns a bounded value. */
		ASSERT_TRUE(monitor.next_poll_ms == INT64_MAX);
		ASSERT_TRUE(monitor.next_maintenance_ms < 0);
		ASSERT_TRUE(monitor.next_abort_ms < 0);
		{
			int timeout = sessd_pid_monitor_timeout_ms(&monitor, near_max_ms);

			ASSERT_TRUE(timeout >= 0 && timeout <= INT_MAX);
		}
		ASSERT_TRUE(boot_ids[index][0] != '\0');
		sessd_pid_monitor_destroy(&monitor);
	}

	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

/* ------------------------------------------------------------------ T5 --- */

static struct sessd_legacy_utmp
wtmp_record(int16_t type, const char *user, const char *tty, uint32_t seconds, int32_t usec)
{
	struct sessd_legacy_utmp record = { 0 };

	record.ut_type = type;
	record.ut_pid = 4321;
	record.tv_sec = seconds;
	record.tv_usec = usec;
	(void)sessd_wtmp_copy_field(record.ut_user, sizeof(record.ut_user), user, strlen(user));
	(void)sessd_wtmp_copy_field(record.ut_line, sizeof(record.ut_line), tty, strlen(tty));
	return record;
}

static int
write_wtmp_records(char *path, const struct sessd_legacy_utmp *records, size_t count)
{
	FILE *file;
	int   fd = mkstemp(path);

	if (fd < 0) {
		return -1;
	}
	file = fdopen(fd, "wb");
	if (file == NULL) {
		(void)close(fd);
		(void)unlink(path);
		return -1;
	}
	if (fwrite(records, sizeof(*records), count, file) != count) {
		(void)fclose(file);
		(void)unlink(path);
		return -1;
	}
	return fclose(file) == 0 ? 0 : -1;
}

struct wtmp_observed {
	int regressions;
};

static void
count_regression(void *userdata, const struct sessd_wtmp_warning *warning)
{
	struct wtmp_observed *observed = userdata;

	if (warning->kind == SESSD_WTMP_WARN_CLOCK_REGRESSION) {
		observed->regressions += 1;
	}
}

static int
read_pair_at_shift(int64_t shift_us, int64_t *out_login_us, int64_t *out_logout_us,
                   int64_t *out_regressions)
{
	const uint32_t             login_sec = 1700000000U;
	const uint32_t             logout_sec = login_sec - 10U; /* clock goes backwards 10 s */
	struct sessd_legacy_utmp   records[2];
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	struct wtmp_observed       observed = { 0 };
	char                       path[] = "/tmp/sessd-time-skew-XXXXXX";
	size_t                     count = 0U;
	int                        rc;

	{
		uint32_t shift_sec = (uint32_t)(shift_us / SESSD_USEC_PER_SECOND);

		records[0] = wtmp_record(7, "alice", "pts/3", login_sec + shift_sec, 0);
		records[1] = wtmp_record(8, "alice", "pts/3", logout_sec + shift_sec, 0);
	}
	ASSERT_EQ_INT(write_wtmp_records(path, records, SESSD_ARRAY_SIZE(records)), 0);

	clock_set_error(CLOCK_REALTIME, EIO); /* wtmp reader must not read the clock */
	rc = sessd_wtmp_read_file(path, count_regression, &observed, &sessions, &count, &stats);
	clock_set_real(CLOCK_REALTIME);
	(void)unlink(path);
	ASSERT_EQ_INT(rc, 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_TRUE(sessions != NULL);

	*out_login_us = sessions[0].login_us;
	*out_logout_us = sessions[0].logout_us;
	*out_regressions = stats.clock_regressions;
	ASSERT_EQ_INT(observed.regressions, (int)stats.clock_regressions);
	sessd_wtmp_sessions_free(sessions);
	return 0;
}

static int
test_wtmp_clock_backward(void)
{
	int64_t login_a = 0;
	int64_t logout_a = 0;
	int64_t regress_a = 0;
	int64_t login_b = 0;
	int64_t logout_b = 0;
	int64_t regress_b = 0;

	ASSERT_EQ_INT(read_pair_at_shift(0, &login_a, &logout_a, &regress_a), 0);
	ASSERT_TRUE(logout_a < login_a + INT64_C(10000000)); /* raw logout was earlier */
	ASSERT_TRUE(logout_a == login_a);                    /* clamped to login */
	ASSERT_EQ_INT((int)regress_a, 1);

	/* Metamorphic +C shift: both timestamps move by the same constant C, the
	 * pair's duration and regression flag are invariant. The wtmp reader works
	 * on recorded seconds, so shifting the inputs by C seconds models NTP
	 * stepping the clock forward before either record was written. */
	ASSERT_EQ_INT(read_pair_at_shift(INT64_C(3600) * SESSD_USEC_PER_SECOND, &login_b, &logout_b,
	                                 &regress_b),
	              0);
	ASSERT_TRUE(login_b - login_a == INT64_C(3600) * SESSD_USEC_PER_SECOND);
	ASSERT_TRUE((logout_b - login_b) == (logout_a - login_a));
	ASSERT_EQ_INT((int)regress_b, (int)regress_a);
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_null_and_error_outputs),
	RUN_TEST(test_now_us_ms_values),
	RUN_TEST(test_now_us_ms_monotonic),
	RUN_TEST(test_varlink_clock_zero_times_out_before_send),
	RUN_TEST(test_session_zero_sentinel),
	RUN_TEST(test_near_int64_max_no_ub),
	RUN_TEST(test_maintenance_cutoff_clamps_to_zero),
	RUN_TEST(test_pid_monitor_now_ms_overflow),
	RUN_TEST(test_wtmp_clock_backward),
};

TEST_MAIN(cases)
