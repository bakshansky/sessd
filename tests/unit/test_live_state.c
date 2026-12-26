/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <errno.h>
#include <poll.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "sessd/db.h"
#include "sessd/live_state.h"
#include "sessd/log.h"
#include "sessd/session.h"

enum fake_field {
	FAKE_USER,
	FAKE_TTY,
	FAKE_SERVICE,
	FAKE_HOST,
	FAKE_LEADER,
	FAKE_FIELD_COUNT,
};

struct fake_logind {
	int         get_sessions_rc;
	const char *ids[3];
	const char *users[3];
	const char *ttys[3];
	const char *services[3];
	const char *hosts[3];
	pid_t       leaders[3];
	int64_t     idles[3];
	bool        idle_known[3];
	int64_t     start_times[3];
	int         fetch_rc[3][FAKE_FIELD_COUNT];
	size_t      count;
};

static struct fake_logind fake;
static int                fake_bus_open_result;
static int                fake_bus_process_calls;
static int                fake_bus_fd_result = -1;

static int
fake_get_sessions(char ***out)
{
	if (fake.get_sessions_rc != 0) {
		return fake.get_sessions_rc;
	}
	if (fake.count == 0) {
		*out = NULL;
		return 0;
	}
	*out = (char **)calloc(fake.count + 1U, sizeof(**out));
	if (*out == NULL) {
		return -ENOMEM;
	}
	for (size_t index = 0; index < fake.count; ++index) {
		(*out)[index] = strdup(fake.ids[index]);
		if ((*out)[index] == NULL) {
			return -ENOMEM;
		}
	}
	/* Match sd_get_sessions(): a non-negative count means success, and zero
	 * sessions is not an error. If we returned -ENOENT here the code would
	 * treat a healthy but empty logind as a failure. */
	return (int)fake.count;
}

static void
fake_free_sessions(char **sessions)
{
	if (sessions == NULL) {
		return;
	}
	for (size_t index = 0; sessions[index] != NULL; ++index) {
		free(sessions[index]);
	}
	free((void *)sessions);
}

static int
fake_get_string(const char *session, char **out, const char *const *values, enum fake_field field)
{
	for (size_t index = 0; index < fake.count; ++index) {
		if (strcmp(session, fake.ids[index]) == 0) {
			if (fake.fetch_rc[index][field] != 0) {
				return fake.fetch_rc[index][field];
			}
			*out = strdup(values[index]);
			return *out == NULL ? -ENOMEM : 0;
		}
	}
	return -ENOENT;
}

static int
fake_get_user(const char *session, char **out)
{
	return fake_get_string(session, out, fake.users, FAKE_USER);
}

static int
fake_get_tty(const char *session, char **out)
{
	return fake_get_string(session, out, fake.ttys, FAKE_TTY);
}

static int
fake_get_service(const char *session, char **out)
{
	return fake_get_string(session, out, fake.services, FAKE_SERVICE);
}

static int
fake_get_host(const char *session, char **out)
{
	return fake_get_string(session, out, fake.hosts, FAKE_HOST);
}

static int
fake_get_leader(const char *session, pid_t *out)
{
	for (size_t index = 0; index < fake.count; ++index) {
		if (strcmp(session, fake.ids[index]) == 0) {
			if (fake.fetch_rc[index][FAKE_LEADER] != 0) {
				return fake.fetch_rc[index][FAKE_LEADER];
			}
			*out = fake.leaders[index];
			return 0;
		}
	}
	return -ENOENT;
}

static int
fake_get_start_time(const char *session, int64_t *out_us)
{
	for (size_t index = 0; index < fake.count; ++index) {
		if (strcmp(session, fake.ids[index]) == 0) {
			*out_us = fake.start_times[index];
			return 0;
		}
	}
	return -ENOENT;
}

static int
fake_get_idle(void *bus, const char *session, bool *known, int64_t *idle_us)
{
	(void)bus;
	for (size_t index = 0; index < fake.count; ++index) {
		if (strcmp(session, fake.ids[index]) == 0) {
			*known = fake.idle_known[index];
			*idle_us = fake.idles[index];
			return 0;
		}
	}
	return -ENOENT;
}

static const struct sessd_logind_ops fake_logind_ops = {
	.get_sessions = fake_get_sessions,
	.free_sessions = fake_free_sessions,
	.get_user = fake_get_user,
	.get_tty = fake_get_tty,
	.get_service = fake_get_service,
	.get_host = fake_get_host,
	.get_leader = fake_get_leader,
	.get_start_time = fake_get_start_time,
	.get_idle = fake_get_idle,
};

static int
fake_bus_open(void **bus)
{
	if (fake_bus_open_result != 0) {
		return fake_bus_open_result;
	}
	*bus = (void *)0x1;
	return 0;
}

static int
fake_bus_fd(void *bus)
{
	(void)bus;
	return fake_bus_fd_result;
}

static int
fake_bus_get_events(void *bus)
{
	(void)bus;
	return POLLOUT;
}

static int
fake_bus_process(void *bus)
{
	(void)bus;
	fake_bus_process_calls += 1;
	return 0;
}

static int
fake_bus_match(void *bus, void *userdata)
{
	(void)bus;
	(void)userdata;
	return 0;
}

static void
fake_bus_close(void *bus)
{
	(void)bus;
}

static const struct sessd_live_state_ops fake_ops = {
	.logind = &fake_logind_ops,
	.bus_open = fake_bus_open,
	.bus_fd = fake_bus_fd,
	.bus_get_events = fake_bus_get_events,
	.bus_process = fake_bus_process,
	.bus_match_name_owner = fake_bus_match,
	.bus_close = fake_bus_close,
};

struct fixture {
	struct sessd_db             *db;
	struct sessd_session_manager session;
};

static int
fixture_init(struct fixture *fixture)
{
	fixture->db = NULL;
	ASSERT_EQ_INT(sessd_db_open(":memory:", &fixture->db), 0);
	ASSERT_EQ_INT(sessd_session_init(&fixture->session, fixture->db,
	                                 SESSD_SESSION_DEFAULT_TIMEOUT_US),
	              0);
	return 0;
}

static int
add_session(struct fixture *fixture, const char *event_id, const char *user, const char *tty,
            pid_t pid)
{
	struct sessd_login_request request = {
		.event_id = event_id,
		.user = user,
		.tty = tty,
		.service = "sshd",
		.pid_log = pid,
		.boot_id_log = "",
	};
	struct sessd_login_response response;

	return sessd_session_login_confirmed(&fixture->session, &request, &response);
}

static int
add_pam_session_fixed(struct fixture *fixture, const char *event_id, const char *session_id,
                      const char *user, const char *tty, pid_t pid, int64_t login_us)
{
	(void)pid;
	struct sessd_event_t event = {
		.event_id = event_id,
		.session_id = session_id,
		.timestamp_us = login_us,
		.type = SESSD_EVENT_LOGIN,
		.status = SESSD_EVENT_CONFIRMED,
		.user = user,
		.tty = tty,
		.host = "pam-host",
		.service = "sshd",
		.pid = pid,
	};

	return sessd_db_event_insert(fixture->db, &event, NULL);
}

static int
add_container_session_fixed(struct fixture *fixture, const char *event_id, const char *session_id,
                            const char *user, const char *tty, pid_t pid, const char *container,
                            int64_t login_us)
{
	(void)pid;
	struct sessd_event_t event = {
		.event_id = event_id,
		.session_id = session_id,
		.timestamp_us = login_us,
		.type = SESSD_EVENT_LOGIN,
		.status = SESSD_EVENT_CONFIRMED,
		.user = user,
		.tty = tty,
		.host = "pam-host",
		.service = "sshd",
		.container = container,
		.pid = pid,
	};

	return sessd_db_event_insert(fixture->db, &event, NULL);
}

static void
fake_reset(void)
{
	fake = (struct fake_logind){ 0 };
	fake_bus_open_result = 0;
	fake_bus_process_calls = 0;
	fake_bus_fd_result = 42;
}

static int
test_standalone(void)
{
	struct fixture                 fixture;
	struct sessd_live_state       *live = NULL;
	struct sessd_live_session     *sessions = NULL;
	struct sessd_live_state_status status;
	size_t                         count = 0;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	ASSERT_EQ_INT(add_session(&fixture, "pam-1", "alice", "pts/1", 100), 0);
	ASSERT_EQ_INT(add_session(&fixture, "pam-2", "bob", "pts/2", 200), 0);
	fake_reset();
	ASSERT_EQ_INT(sessd_live_state_init(SESSD_LIVE_STATE_STANDALONE, fixture.db,
	                                    &fixture.session, &fake_ops, &live),
	              0);
	ASSERT_EQ_INT(sessd_live_state_list_active(live, &sessions, &count), 0);
	ASSERT_EQ_INT((int)count, 2);
	ASSERT_EQ_INT(sessions[0].source, SESSD_LIVE_SOURCE_PAM);
	ASSERT_EQ_INT(sessions[1].source, SESSD_LIVE_SOURCE_PAM);
	sessd_live_sessions_free(sessions);
	ASSERT_EQ_INT(sessd_live_state_status(live, &status), 0);
	ASSERT_TRUE(strcmp(status.mode, "standalone") == 0);
	ASSERT_TRUE(status.logind_healthy == false);
	ASSERT_EQ_INT((int)status.active_sessions_pam, 2);
	ASSERT_EQ_INT((int)status.active_sessions_logind, 0);
	sessd_live_state_destroy(live);
	ASSERT_EQ_INT(sessd_db_close(fixture.db), 0);
	return 0;
}

static int
test_systemd_dedup(void)
{
	struct fixture                 fixture;
	struct sessd_live_state       *live = NULL;
	struct sessd_live_session     *sessions = NULL;
	struct sessd_live_state_status status;
	size_t                         count = 0;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	{
		struct sessd_event_t ev = { 0 };

		ev.event_id = "pam-1";
		ev.session_id = "pam-session-1";
		ev.timestamp_us = 1700000000000000;
		ev.type = SESSD_EVENT_LOGIN;
		ev.status = SESSD_EVENT_CONFIRMED;
		ev.user = "alice";
		ev.tty = "pts/1";
		ev.service = "sshd";
		ev.pid = 100;
		ASSERT_EQ_INT(sessd_db_event_insert(fixture.db, &ev, NULL), 0);
	}
	fake_reset();
	fake.count = 2;
	fake.ids[0] = "c1";
	fake.users[0] = "alice";
	fake.ttys[0] = "pts/1";
	fake.services[0] = "sshd";
	fake.hosts[0] = "host";
	fake.leaders[0] = 100;
	fake.idles[0] = INT64_C(9000000);
	fake.idle_known[0] = true;
	fake.ids[1] = "c2";
	fake.users[1] = "bob";
	fake.ttys[1] = "pts/2";
	fake.services[1] = "sshd";
	fake.hosts[1] = "host";
	fake.leaders[1] = 200;
	fake.idles[1] = INT64_C(42000000);
	fake.idle_known[1] = true;
	fake.start_times[0] = INT64_C(123);
	fake.start_times[1] = INT64_C(1712345678901234);
	ASSERT_EQ_INT(sessd_live_state_init(SESSD_LIVE_STATE_SYSTEMD, fixture.db, &fixture.session,
	                                    &fake_ops, &live),
	              0);
	ASSERT_EQ_INT(sessd_live_state_list_active(live, &sessions, &count), 0);
	ASSERT_EQ_INT((int)count, 2);
	ASSERT_EQ_INT(sessions[0].source, SESSD_LIVE_SOURCE_PAM);
	ASSERT_EQ_INT(sessions[1].source, SESSD_LIVE_SOURCE_LOGIND);
	ASSERT_TRUE(sessions[0].idle_known);
	ASSERT_EQ_INT((int)sessions[0].idle_us, 9000000);
	ASSERT_TRUE(sessions[0].login_us != INT64_C(123));
	ASSERT_TRUE(sessions[1].login_us == INT64_C(1712345678901234));
	ASSERT_TRUE(strcmp(sessions[1].user, "bob") == 0);
	ASSERT_TRUE(sessions[1].session_id[0] == '\0');
	ASSERT_TRUE(sessions[1].idle_known);
	ASSERT_EQ_INT((int)sessions[1].idle_us, 42000000);
	sessd_live_sessions_free(sessions);
	ASSERT_EQ_INT(sessd_live_state_status(live, &status), 0);
	ASSERT_TRUE(strcmp(status.mode, "systemd") == 0);
	ASSERT_TRUE(status.logind_healthy);
	ASSERT_EQ_INT((int)status.active_sessions_pam, 1);
	ASSERT_EQ_INT((int)status.active_sessions_logind, 1);
	sessd_live_state_destroy(live);
	ASSERT_EQ_INT(sessd_db_close(fixture.db), 0);
	return 0;
}

static int
test_systemd_empty(void)
{
	struct fixture                 fixture;
	struct sessd_live_state       *live = NULL;
	struct sessd_live_session     *sessions = NULL;
	struct sessd_live_state_status status;
	size_t                         count = 0;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	{
		struct sessd_event_t ev = { 0 };

		ev.event_id = "pam-1";
		ev.session_id = "pam-session-1";
		ev.timestamp_us = 1700000000000000;
		ev.type = SESSD_EVENT_LOGIN;
		ev.status = SESSD_EVENT_CONFIRMED;
		ev.user = "alice";
		ev.tty = "pts/1";
		ev.service = "sshd";
		ev.pid = 100;
		ASSERT_EQ_INT(sessd_db_event_insert(fixture.db, &ev, NULL), 0);
	}
	fake_reset();
	fake.count = 0;
	ASSERT_EQ_INT(sessd_live_state_init(SESSD_LIVE_STATE_SYSTEMD, fixture.db, &fixture.session,
	                                    &fake_ops, &live),
	              0);
	ASSERT_EQ_INT(sessd_live_state_list_active(live, &sessions, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	sessd_live_sessions_free(sessions);
	ASSERT_EQ_INT(sessd_live_state_status(live, &status), 0);
	ASSERT_TRUE(status.logind_healthy);
	ASSERT_EQ_INT((int)status.active_sessions_logind, 0);
	sessd_live_state_destroy(live);
	ASSERT_EQ_INT(sessd_db_close(fixture.db), 0);
	return 0;
}

static int
test_logind_failure(void)
{
	struct fixture                 fixture;
	struct sessd_live_state       *live = NULL;
	struct sessd_live_session     *sessions = NULL;
	struct sessd_live_state_status status;
	size_t                         count = 0;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	{
		struct sessd_event_t ev = { 0 };

		ev.event_id = "pam-1";
		ev.session_id = "pam-session-1";
		ev.timestamp_us = 1700000000000000;
		ev.type = SESSD_EVENT_LOGIN;
		ev.status = SESSD_EVENT_CONFIRMED;
		ev.user = "alice";
		ev.tty = "pts/1";
		ev.service = "sshd";
		ev.pid = 100;
		ASSERT_EQ_INT(sessd_db_event_insert(fixture.db, &ev, NULL), 0);
	}
	fake_reset();
	fake.get_sessions_rc = -EIO;
	ASSERT_EQ_INT(sessd_live_state_init(SESSD_LIVE_STATE_SYSTEMD, fixture.db, &fixture.session,
	                                    &fake_ops, &live),
	              0);
	ASSERT_EQ_INT(sessd_live_state_list_active(live, &sessions, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_EQ_INT(sessions[0].source, SESSD_LIVE_SOURCE_PAM);
	sessd_live_sessions_free(sessions);
	ASSERT_EQ_INT(sessd_live_state_status(live, &status), 0);
	ASSERT_TRUE(status.logind_healthy == false);
	ASSERT_EQ_INT((int)status.active_sessions_pam, 1);
	ASSERT_EQ_INT((int)status.active_sessions_logind, 0);
	sessd_live_state_destroy(live);
	ASSERT_EQ_INT(sessd_db_close(fixture.db), 0);
	return 0;
}

static int
test_name_owner_changed(void)
{
	struct fixture                 fixture;
	struct sessd_live_state       *live = NULL;
	struct sessd_live_state_status status;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	fake_reset();
	ASSERT_EQ_INT(sessd_live_state_init(SESSD_LIVE_STATE_SYSTEMD, fixture.db, &fixture.session,
	                                    &fake_ops, &live),
	              0);
	ASSERT_EQ_INT(sessd_live_state_status(live, &status), 0);
	ASSERT_TRUE(status.logind_healthy);
	sessd_live_state_handle_name_owner_changed(live, "org.freedesktop.login1", "1", "");
	fake.get_sessions_rc = -EIO;
	ASSERT_EQ_INT(sessd_live_state_status(live, &status), 0);
	ASSERT_TRUE(status.logind_healthy == false);
	fake.get_sessions_rc = 0;
	sessd_live_state_handle_name_owner_changed(live, "org.freedesktop.login1", "", ":1.42");
	ASSERT_EQ_INT(sessd_live_state_status(live, &status), 0);
	ASSERT_TRUE(status.logind_healthy);
	sessd_live_state_handle_name_owner_changed(live, "org.example.Other", "1", "");
	ASSERT_EQ_INT(sessd_live_state_status(live, &status), 0);
	ASSERT_TRUE(status.logind_healthy);
	sessd_live_state_destroy(live);
	ASSERT_EQ_INT(sessd_db_close(fixture.db), 0);
	return 0;
}

static int
test_bus_events(void)
{
	struct fixture           fixture;
	struct sessd_live_state *live = NULL;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	fake_reset();
	ASSERT_EQ_INT(sessd_live_state_init(SESSD_LIVE_STATE_SYSTEMD, fixture.db, &fixture.session,
	                                    &fake_ops, &live),
	              0);
	ASSERT_EQ_INT(sessd_live_state_bus_events(live), POLLOUT);
	fake_bus_process_calls = 0;
	ASSERT_EQ_INT(sessd_live_state_process_events(live, 0), 0);
	ASSERT_EQ_INT(fake_bus_process_calls, 0);
	ASSERT_EQ_INT(sessd_live_state_process_events(live, POLLOUT), 0);
	ASSERT_EQ_INT(fake_bus_process_calls, 1);
	ASSERT_EQ_INT(sessd_live_state_process_events(live, POLLHUP), 0);
	ASSERT_EQ_INT(fake_bus_process_calls, 2);
	ASSERT_EQ_INT(sessd_live_state_process_events(live, POLLIN), 0);
	ASSERT_EQ_INT(fake_bus_process_calls, 3);
	ASSERT_EQ_INT(sessd_live_state_process_events(NULL, POLLIN), -EINVAL);
	sessd_live_state_destroy(live);
	ASSERT_EQ_INT(sessd_db_close(fixture.db), 0);
	return 0;
}

static int
test_mode_selection(void)
{
	struct fixture                 fixture;
	struct sessd_live_state       *live = NULL;
	struct sessd_live_state_status status;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	fake_reset();
	fake_bus_open_result = -ECONNREFUSED;
	ASSERT_EQ_INT(sessd_live_state_init(SESSD_LIVE_STATE_AUTO, fixture.db, &fixture.session,
	                                    &fake_ops, &live),
	              0);
	ASSERT_EQ_INT(sessd_live_state_status(live, &status), 0);
	ASSERT_TRUE(strcmp(status.mode, "standalone") == 0);
	sessd_live_state_destroy(live);
	ASSERT_EQ_INT(sessd_live_state_init(SESSD_LIVE_STATE_SYSTEMD, fixture.db, &fixture.session,
	                                    &fake_ops, &live),
	              -ECONNREFUSED);
	ASSERT_TRUE(live == NULL);
	ASSERT_EQ_INT(sessd_db_close(fixture.db), 0);
	return 0;
}

static int
test_guards(void)
{
	struct sessd_live_state_status status;
	struct sessd_live_session     *sessions = NULL;
	size_t                         count = 0;

	ASSERT_EQ_INT(sessd_live_state_init(SESSD_LIVE_STATE_AUTO, NULL, NULL, NULL, NULL),
	              -EINVAL);
	ASSERT_EQ_INT(sessd_live_state_list_active(NULL, &sessions, &count), -EINVAL);
	ASSERT_EQ_INT(sessd_live_state_status(NULL, &status), -EINVAL);
	ASSERT_EQ_INT(sessd_live_state_bus_fd(NULL), -1);
	ASSERT_EQ_INT(sessd_live_state_process(NULL), 0);
	sessd_live_state_destroy(NULL);
	sessd_live_sessions_free(NULL);
	sessd_live_state_handle_name_owner_changed(NULL, "org.freedesktop.login1", "", "1");
	return 0;
}

struct scenario_config {
	const char     *name;
	size_t          logind_count;
	const char     *dedup_user;
	const char     *dedup_tty;
	int64_t         dedup_start;
	int64_t         dedup_idle;
	int             get_sessions_rc;
	int             fail_index;
	enum fake_field fail_field;
	int             fail_rc;
	pid_t           dedup_pid;
	bool            dedup_idle_known;
	bool            bus_fd_down;
	bool            owner_transition;
};

static const struct scenario_config scenarios[] = {
	{ .name = "sessions_eio", .get_sessions_rc = -EIO },
	{ .name = "sessions_enotsup", .get_sessions_rc = -ENOTSUP },
	{ .name = "sessions_empty" },
	{ .name = "sessions_three", .logind_count = 3 },
	{ .name = "fetch_user_fail",
	  .logind_count = 2,
	  .fail_index = 0,
	  .fail_field = FAKE_USER,
	  .fail_rc = -ENODATA },
	{ .name = "fetch_tty_fail",
	  .logind_count = 2,
	  .fail_index = 0,
	  .fail_field = FAKE_TTY,
	  .fail_rc = -ENODATA },
	{ .name = "fetch_host_fail",
	  .logind_count = 2,
	  .fail_index = 0,
	  .fail_field = FAKE_HOST,
	  .fail_rc = -ENODATA },
	{ .name = "fetch_pid_fail",
	  .logind_count = 2,
	  .fail_index = 0,
	  .fail_field = FAKE_LEADER,
	  .fail_rc = -ENODATA },
	{ .name = "dedup_hit",
	  .logind_count = 1,
	  .dedup_user = "alice",
	  .dedup_tty = "pts/0",
	  .dedup_pid = 123,
	  .dedup_start = INT64_C(1700000001000000),
	  .dedup_idle = INT64_C(9000000),
	  .dedup_idle_known = true },
	{ .name = "dedup_pid_miss",
	  .logind_count = 1,
	  .dedup_user = "alice",
	  .dedup_tty = "pts/0",
	  .dedup_pid = 456,
	  .dedup_start = INT64_C(1700000001000000) },
	{ .name = "dedup_tty_miss",
	  .logind_count = 1,
	  .dedup_user = "alice",
	  .dedup_tty = "pts/1",
	  .dedup_pid = 123,
	  .dedup_start = INT64_C(1700000001000000) },
	{ .name = "dedup_user_miss",
	  .logind_count = 1,
	  .dedup_user = "bob",
	  .dedup_tty = "pts/0",
	  .dedup_pid = 123,
	  .dedup_start = INT64_C(1700000001000000) },
	{ .name = "bus_fd_down", .logind_count = 1, .bus_fd_down = true },
	{ .name = "owner_changed", .owner_transition = true },
};

static const char *
live_source_name(enum sessd_live_source source)
{
	switch (source) {
	case SESSD_LIVE_SOURCE_PAM:
		return "pam";
	case SESSD_LIVE_SOURCE_LOGIND:
		return "logind";
	case SESSD_LIVE_SOURCE_NONE:
		return "none";
	}
	return "unknown";
}

static void
configure_default_logind(size_t count)
{
	static const char   *ids[] = { "c1", "c2", "c3" };
	static const char   *users[] = { "alice", "bob", "carol" };
	static const char   *ttys[] = { "pts/1", "pts/2", "pts/3" };
	static const pid_t   leaders[] = { 201, 202, 203 };
	static const int64_t starts[] = { INT64_C(1700000001000000), INT64_C(1700000002000000),
	                                  INT64_C(1700000003000000) };
	static const int64_t idles[] = { INT64_C(9000000), INT64_C(42000000), 0 };
	static const bool    known[] = { true, true, false };

	if (count > SESSD_ARRAY_SIZE(ids)) {
		count = SESSD_ARRAY_SIZE(ids);
	}
	fake.count = count;
	for (size_t index = 0; index < count; ++index) {
		fake.ids[index] = ids[index];
		fake.users[index] = users[index];
		fake.ttys[index] = ttys[index];
		fake.services[index] = "sshd";
		fake.hosts[index] = "host";
		fake.leaders[index] = leaders[index];
		fake.start_times[index] = starts[index];
		fake.idles[index] = idles[index];
		fake.idle_known[index] = known[index];
	}
}

static void
configure_scenario_logind(const struct scenario_config *config)
{
	if (config->dedup_user != NULL) {
		fake.count = 1;
		fake.ids[0] = "c1";
		fake.users[0] = config->dedup_user;
		fake.ttys[0] = config->dedup_tty;
		fake.services[0] = "sshd";
		fake.hosts[0] = "host";
		fake.leaders[0] = config->dedup_pid;
		fake.start_times[0] = config->dedup_start;
		fake.idles[0] = config->dedup_idle;
		fake.idle_known[0] = config->dedup_idle_known;
		return;
	}
	configure_default_logind(config->logind_count);
}

static void
print_status(size_t index, const struct sessd_live_state_status *status)
{
	printf("status[%zu] mode=%s healthy=%d pam=%zu logind=%zu\n", index, status->mode,
	       status->logind_healthy ? 1 : 0, status->active_sessions_pam,
	       status->active_sessions_logind);
}

static void
print_sessions(const struct sessd_live_session *sessions, size_t count)
{
	printf("count=%zu\n", count);
	for (size_t index = 0; index < count; ++index) {
		const struct sessd_live_session *session = &sessions[index];

		printf("session[%zu] source=%s user=%s tty=%s host=%s service=%s pid=%d "
		       "login_us=%lld "
		       "idle_known=%d idle_us=%lld session_id=%s event_id=%s\n",
		       index, live_source_name(session->source), session->user, session->tty,
		       session->host, session->service, (int)session->pid,
		       (long long)session->login_us, session->idle_known ? 1 : 0,
		       (long long)session->idle_us, session->session_id, session->event_id);
	}
}

static int
run_owner_transition(struct fixture *fixture)
{
	struct sessd_live_state       *live = NULL;
	struct sessd_live_state_status status;

	fake_reset();
	ASSERT_EQ_INT(sessd_live_state_init(SESSD_LIVE_STATE_SYSTEMD, fixture->db,
	                                    &fixture->session, &fake_ops, &live),
	              0);
	ASSERT_EQ_INT(sessd_live_state_status(live, &status), 0);
	print_status(0, &status);

	sessd_live_state_handle_name_owner_changed(live, "org.freedesktop.login1", "1", "");
	fake.get_sessions_rc = -EIO;
	ASSERT_EQ_INT(sessd_live_state_status(live, &status), 0);
	print_status(1, &status);

	fake.get_sessions_rc = 0;
	sessd_live_state_handle_name_owner_changed(live, "org.freedesktop.login1", "", ":1.42");
	ASSERT_EQ_INT(sessd_live_state_status(live, &status), 0);
	print_status(2, &status);

	sessd_live_state_handle_name_owner_changed(live, "org.example.Other", "1", "");
	ASSERT_EQ_INT(sessd_live_state_status(live, &status), 0);
	print_status(3, &status);

	sessd_live_state_destroy(live);
	return 0;
}

static int
run_scenario(const char *name)
{
	struct fixture                 fixture;
	struct sessd_live_state       *live = NULL;
	struct sessd_live_state_status status;
	struct sessd_live_session     *sessions = NULL;
	const struct scenario_config  *config = NULL;
	size_t                         count = 0;

	for (size_t index = 0; index < SESSD_ARRAY_SIZE(scenarios); ++index) {
		if (strcmp(scenarios[index].name, name) == 0) {
			config = &scenarios[index];
			break;
		}
	}
	if (config == NULL) {
		harness_write_failure(__FILE__, __LINE__, "unknown scenario");
		return 2;
	}
	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	ASSERT_EQ_INT(add_pam_session_fixed(&fixture, "pam-event-1", "pam-session-1", "alice",
	                                    "pts/0", 123, INT64_C(1700000000000000)),
	              0);
	if (config->owner_transition) {
		int rc = run_owner_transition(&fixture);

		ASSERT_EQ_INT(sessd_db_close(fixture.db), 0);
		return rc;
	}

	fake_reset();
	fake.get_sessions_rc = config->get_sessions_rc;
	fake_bus_fd_result = config->bus_fd_down ? -ENOTCONN : 42;
	configure_scenario_logind(config);
	if (config->fail_rc != 0) {
		fake.fetch_rc[config->fail_index][config->fail_field] = config->fail_rc;
	}
	ASSERT_EQ_INT(sessd_live_state_init(SESSD_LIVE_STATE_SYSTEMD, fixture.db, &fixture.session,
	                                    &fake_ops, &live),
	              0);
	ASSERT_EQ_INT(sessd_live_state_list_active(live, &sessions, &count), 0);
	ASSERT_EQ_INT(sessd_live_state_status(live, &status), 0);

	printf("scenario=%s\n", name);
	printf("bus_fd=%d\n", sessd_live_state_bus_fd(live));
	print_status(0, &status);
	print_sessions(sessions, count);

	sessd_live_sessions_free(sessions);
	sessd_live_state_destroy(live);
	ASSERT_EQ_INT(sessd_db_close(fixture.db), 0);
	return 0;
}

static int
test_container_status(void)
{
	static const char container_a[] =
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
	static const char container_b[] =
		"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
	struct fixture                 fixture;
	struct sessd_live_state       *live = NULL;
	struct sessd_live_session     *sessions = NULL;
	struct sessd_live_state_status status;
	size_t                         count = 0;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	ASSERT_EQ_INT(add_container_session_fixed(&fixture, "pam-c1", "session-c1", "alice",
	                                          "pts/1", 100, container_a, 1000),
	              0);
	ASSERT_EQ_INT(add_container_session_fixed(&fixture, "pam-c2", "session-c2", "alice",
	                                          "pts/2", 200, container_b, 2000),
	              0);
	ASSERT_EQ_INT(add_pam_session_fixed(&fixture, "pam-host", "session-host", "alice", "pts/3",
	                                    300, 3000),
	              0);
	fake_reset();
	ASSERT_EQ_INT(sessd_live_state_init(SESSD_LIVE_STATE_STANDALONE, fixture.db,
	                                    &fixture.session, &fake_ops, &live),
	              0);
	ASSERT_EQ_INT(sessd_live_state_list_active(live, &sessions, &count), 0);
	ASSERT_EQ_INT((int)count, 3);
	ASSERT_TRUE(sessions[0].container[0] == '\0');
	ASSERT_TRUE(strcmp(sessions[1].container, container_b) == 0);
	ASSERT_TRUE(strcmp(sessions[2].container, container_a) == 0);
	sessd_live_sessions_free(sessions);
	ASSERT_EQ_INT(sessd_live_state_status(live, &status), 0);
	ASSERT_EQ_INT((int)status.active_sessions_pam, 3);
	ASSERT_EQ_INT((int)status.active_sessions_container, 2);
	sessd_live_state_destroy(live);
	ASSERT_EQ_INT(sessd_db_close(fixture.db), 0);
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_standalone),       RUN_TEST(test_systemd_dedup),
	RUN_TEST(test_container_status), RUN_TEST(test_systemd_empty),
	RUN_TEST(test_logind_failure),   RUN_TEST(test_name_owner_changed),
	RUN_TEST(test_bus_events),       RUN_TEST(test_mode_selection),
	RUN_TEST(test_guards),
};

int
main(int argc, char **argv)
{
	if (argc == 3 && strcmp(argv[1], "--scenario") == 0) {
		int rc;

		(void)sessd_log_init(true, LOG_DEBUG);
		rc = run_scenario(argv[2]);
		(void)sessd_log_shutdown();
		return rc;
	}
	if (argc != 1) {
		return 2;
	}
	return sessd_test_run(cases, SESSD_ARRAY_SIZE(cases));
}
