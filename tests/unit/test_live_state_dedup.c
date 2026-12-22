/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * Metamorphic tests for the PAM<->logind dedup key and for
 * Status() truthfulness. All logind and bus callbacks are injected: no
 * libsystemd call and no real D-Bus traffic is needed, even in a build that
 * was compiled with HAVE_SYSTEMD.
 *
 * The assertions set out the *correct* contract.
 */

#include "harness.h"

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "sessd/db.h"
#include "sessd/live_state.h"
#include "sessd/log.h"
#include "sessd/session.h"

/* ------------------------------------------------------------------ fakes */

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

	/* IdleHint protocol model (T4). */
	bool    idle_simulate;
	bool    idle_hint[3];
	int64_t idle_since[3];
	int64_t now_us;
	int     property_reads;
};

static struct fake_logind fake;
static int                fake_bus_fd_result = 42;

static void
fake_reset(void)
{
	fake = (struct fake_logind){ 0 };
	fake_bus_fd_result = 42;
}

static int
fake_get_sessions(char ***out)
{
	if (fake.get_sessions_rc != 0) {
		return fake.get_sessions_rc;
	}
	if (fake.count == 0U) {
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

/*
 * Models real_get_idle(): read IdleHint first; when false the session is
 * active (known=true, idle=0, one property read). When true, read
 * IdleSinceHintMonotonic too and clamp a future timestamp to zero. The
 * counter mirrors the two sd_bus_get_property() calls of the real adapter.
 */
static int
fake_get_idle(void *bus, const char *session, bool *known, int64_t *idle_us)
{
	(void)bus;
	for (size_t index = 0; index < fake.count; ++index) {
		if (strcmp(session, fake.ids[index]) != 0) {
			continue;
		}
		if (!fake.idle_simulate) {
			*known = fake.idle_known[index];
			*idle_us = fake.idles[index];
			return 0;
		}
		fake.property_reads += 1; /* IdleHint */
		*known = false;
		*idle_us = 0;
		if (!fake.idle_hint[index]) {
			*known = true;
			return 0;
		}
		fake.property_reads += 1; /* IdleSinceHintMonotonic */
		if (fake.idle_since[index] == 0) {
			return 0;
		}
		*known = true;
		*idle_us = fake.idle_since[index] > fake.now_us
		                   ? 0
		                   : fake.now_us - fake.idle_since[index];
		return 0;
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
	return 0;
}

static int
fake_bus_process(void *bus)
{
	(void)bus;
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

/* --------------------------------------------------------------- fixtures */

struct fixture {
	struct sessd_db             *db;
	struct sessd_session_manager session;
};

struct pam_row {
	const char *event_id;
	const char *session_id;
	const char *user;
	const char *tty;
	const char *host;
	const char *service;
	const char *container;
	pid_t       pid;
	int64_t     login_us;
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
insert_pam_row(struct fixture *fixture, const struct pam_row *row)
{
	struct sessd_event_t event = {
		.event_id = row->event_id,
		.session_id = row->session_id,
		.timestamp_us = row->login_us,
		.type = SESSD_EVENT_LOGIN,
		.status = SESSD_EVENT_CONFIRMED,
		.user = row->user,
		.tty = row->tty,
		.host = row->host,
		.service = row->service,
		.container = row->container,
		.pid = row->pid,
	};

	return sessd_db_event_insert(fixture->db, &event, NULL);
}

/* --------------------------------------------------------- dedup snapshots */

struct session_view {
	enum sessd_live_source source;
	pid_t                  pid;
	int64_t                login_us;
	int64_t                idle_us;
	bool                   idle_known;
	char                   user[SESSD_MAX_USER_LEN];
	char                   tty[SESSD_MAX_TTY_LEN];
};

struct dedup_result {
	size_t                         count;
	struct session_view            views[4];
	struct sessd_live_state_status status;
};

struct dedup_case {
	struct pam_row pam;
	const char    *log_id;
	const char    *log_user;
	const char    *log_tty;
	const char    *log_service;
	const char    *log_host;
	pid_t          log_pid;
	int64_t        log_start_us;
	int64_t        log_idle_us;
	bool           log_idle_known;
};

static void
dedup_case_default(struct dedup_case *config)
{
	config->pam = (struct pam_row){
		.event_id = "pam-event-1",
		.session_id = "pam-session-1",
		.user = "alice",
		.tty = "pts/1",
		.host = "pam-host",
		.service = "sshd",
		.container = "",
		.pid = 123,
		.login_us = INT64_C(1000),
	};
	config->log_id = "c1";
	config->log_user = "alice";
	config->log_tty = ""; /* real_get_tty() maps ENODATA to "" */
	config->log_service = "sshd";
	config->log_host = "host";
	config->log_pid = 123;
	config->log_start_us = INT64_C(999);
	config->log_idle_us = INT64_C(9000000);
	config->log_idle_known = true;
}

static int
run_dedup_case(const struct dedup_case *config, struct dedup_result *out)
{
	struct fixture             fixture;
	struct sessd_live_state   *live = NULL;
	struct sessd_live_session *sessions = NULL;
	size_t                     count = 0;

	memset(out, 0, sizeof(*out));
	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	ASSERT_EQ_INT(insert_pam_row(&fixture, &config->pam), 0);
	fake_reset();
	fake.count = 1U;
	fake.ids[0] = config->log_id;
	fake.users[0] = config->log_user;
	fake.ttys[0] = config->log_tty;
	fake.services[0] = config->log_service;
	fake.hosts[0] = config->log_host;
	fake.leaders[0] = config->log_pid;
	fake.start_times[0] = config->log_start_us;
	fake.idles[0] = config->log_idle_us;
	fake.idle_known[0] = config->log_idle_known;

	ASSERT_EQ_INT(sessd_live_state_init(SESSD_LIVE_STATE_SYSTEMD, fixture.db, &fixture.session,
	                                    &fake_ops, &live),
	              0);
	ASSERT_EQ_INT(sessd_live_state_list_active(live, &sessions, &count), 0);
	out->count = count;
	for (size_t index = 0; index < count && index < SESSD_ARRAY_SIZE(out->views); ++index) {
		const struct sessd_live_session *session = &sessions[index];
		struct session_view             *view = &out->views[index];

		view->source = session->source;
		view->pid = session->pid;
		view->login_us = session->login_us;
		view->idle_us = session->idle_us;
		view->idle_known = session->idle_known;
		(void)snprintf(view->user, sizeof(view->user), "%s", session->user);
		(void)snprintf(view->tty, sizeof(view->tty), "%s", session->tty);
	}
	sessd_live_sessions_free(sessions);
	ASSERT_EQ_INT(sessd_live_state_status(live, &out->status), 0);
	sessd_live_state_destroy(live);
	ASSERT_EQ_INT(sessd_db_close(fixture.db), 0);
	return 0;
}

/* --------------------------------------------------------------- log probe */

struct log_capture {
	FILE *file;
	int   saved_stderr;
};

static int
capture_begin(struct log_capture *capture)
{
	capture->file = tmpfile();
	if (capture->file == NULL) {
		return -1;
	}
	capture->saved_stderr = dup(STDERR_FILENO);
	if (capture->saved_stderr < 0) {
		(void)fclose(capture->file);
		capture->file = NULL;
		return -1;
	}
	if (dup2(fileno(capture->file), STDERR_FILENO) < 0) {
		(void)close(capture->saved_stderr);
		(void)fclose(capture->file);
		capture->file = NULL;
		return -1;
	}
	return 0;
}

static void
capture_end(struct log_capture *capture, char *buffer, size_t size)
{
	(void)fflush(stderr);
	(void)dup2(capture->saved_stderr, STDERR_FILENO);
	(void)close(capture->saved_stderr);
	if (capture->file != NULL) {
		size_t length;

		rewind(capture->file);
		length = fread(buffer, 1U, size - 1U, capture->file);
		buffer[length] = '\0';
		(void)fclose(capture->file);
	}
}

/* -------------------------------------------------------------------- T1  */

static int
test_t1_empty_tty_dedup(void)
{
	struct dedup_case   base_case;
	struct dedup_case   variant;
	struct dedup_result base;
	struct dedup_result result;

	dedup_case_default(&base_case);
	ASSERT_EQ_INT(run_dedup_case(&base_case, &base), 0);

	/* An empty logind tty must not invalidate a match against a
	 * PAM row with the same (user,pid). Current same_session() strcmp()s "".
	 * against "pts/1" and emits two rows; the contract wants one PAM row
	 * carrying the logind idle hint. */
	ASSERT_EQ_INT((int)base.count, 1);
	ASSERT_EQ_INT(base.views[0].source, SESSD_LIVE_SOURCE_PAM);
	ASSERT_EQ_INT((int)base.views[0].pid, 123);
	ASSERT_TRUE(base.views[0].login_us == INT64_C(1000)); /* PAM time wins */
	ASSERT_TRUE(base.views[0].idle_known);
	ASSERT_TRUE(base.views[0].idle_us == INT64_C(9000000));

	/* Metamorphic invariance: service, host, logind start time, session ids
	 * and container are not part of the dedup key and must not change the
	 * merged row. Also red on the current code via the count above. */
	variant = base_case;
	variant.pam.service = "login";
	variant.pam.host = "other-host";
	variant.pam.session_id = "another-session";
	variant.pam.container = "cont-a";
	variant.log_id = "c99";
	variant.log_service = "gdm-password";
	variant.log_host = "";
	variant.log_start_us = INT64_C(123456789);
	ASSERT_EQ_INT(run_dedup_case(&variant, &result), 0);
	ASSERT_EQ_INT((int)result.count, (int)base.count);
	ASSERT_EQ_INT(result.views[0].source, base.views[0].source);
	ASSERT_EQ_INT((int)result.views[0].pid, (int)base.views[0].pid);
	ASSERT_TRUE(result.views[0].login_us == base.views[0].login_us);
	ASSERT_TRUE(result.views[0].idle_known == base.views[0].idle_known);
	ASSERT_TRUE(result.views[0].idle_us == base.views[0].idle_us);
	ASSERT_TRUE(strcmp(result.views[0].user, base.views[0].user) == 0);
	ASSERT_TRUE(strcmp(result.views[0].tty, base.views[0].tty) == 0);

	/* Changing the tty from "" to the PAM tty keeps the single row. */
	variant = base_case;
	variant.log_tty = "pts/1";
	ASSERT_EQ_INT(run_dedup_case(&variant, &result), 0);
	ASSERT_EQ_INT((int)result.count, 1);
	ASSERT_EQ_INT(result.views[0].source, SESSD_LIVE_SOURCE_PAM);

	/* Each key component on its own must split the rows. */
	variant = base_case;
	variant.log_pid = 124;
	ASSERT_EQ_INT(run_dedup_case(&variant, &result), 0);
	ASSERT_EQ_INT((int)result.count, 2);
	ASSERT_EQ_INT(result.views[0].source, SESSD_LIVE_SOURCE_PAM);
	ASSERT_EQ_INT(result.views[1].source, SESSD_LIVE_SOURCE_LOGIND);

	variant = base_case;
	variant.log_user = "bob";
	ASSERT_EQ_INT(run_dedup_case(&variant, &result), 0);
	ASSERT_EQ_INT((int)result.count, 2);

	variant = base_case;
	variant.log_tty = "pts/2";
	ASSERT_EQ_INT(run_dedup_case(&variant, &result), 0);
	ASSERT_EQ_INT((int)result.count, 2);
	return 0;
}

/* -------------------------------------------------------------------- T2  */

static int
test_t2_name_owner_changed_logs(void)
{
	struct fixture           fixture;
	struct sessd_live_state *live = NULL;
	struct log_capture       capture;
	char                     buffer[1024];
	char                     disappeared_log[1024];
	char                     appeared_log[1024];
	char                     other_log[1024];

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	fake_reset();
	ASSERT_EQ_INT(sessd_live_state_init(SESSD_LIVE_STATE_SYSTEMD, fixture.db, &fixture.session,
	                                    &fake_ops, &live),
	              0);
	/* Foreground mirroring is needed to observe the log without linker wraps. */
	ASSERT_EQ_INT(sessd_log_init(true, LOG_DEBUG), 0);

	/* Capture every transition before asserting anything: ASSERT_* returns
	 * immediately on failure, so logger/bus/db cleanup must precede the
	 * checks that are expected to fail on the current code. */
	ASSERT_EQ_INT(capture_begin(&capture), 0);
	sessd_live_state_handle_name_owner_changed(live, "org.freedesktop.login1", "1", "");
	capture_end(&capture, disappeared_log, sizeof(disappeared_log));

	ASSERT_EQ_INT(capture_begin(&capture), 0);
	sessd_live_state_handle_name_owner_changed(live, "org.freedesktop.login1", "", "::1.42");
	capture_end(&capture, appeared_log, sizeof(appeared_log));

	/* An unrelated bus name must not produce a health log at all. */
	ASSERT_EQ_INT(capture_begin(&capture), 0);
	sessd_live_state_handle_name_owner_changed(live, "org.example.Other", "1", "");
	capture_end(&capture, other_log, sizeof(other_log));

	/* Both owners non-empty means logind restarted. Current
	 * code matches neither branch and emits no log; a truthful latch must
	 * report the new owner as "appeared". */
	ASSERT_EQ_INT(capture_begin(&capture), 0);
	sessd_live_state_handle_name_owner_changed(live, "org.freedesktop.login1", "1", ":1.43");
	capture_end(&capture, buffer, sizeof(buffer));
	int direct_owner_logged = strstr(buffer, "logind appeared") != NULL;

	ASSERT_EQ_INT(sessd_log_shutdown(), 0);
	sessd_live_state_destroy(live);
	ASSERT_EQ_INT(sessd_db_close(fixture.db), 0);

	ASSERT_TRUE(strstr(disappeared_log, "logind disappeared") != NULL);
	ASSERT_TRUE(strstr(appeared_log, "logind appeared") != NULL);
	ASSERT_TRUE(strstr(other_log, "logind disappeared") == NULL);
	ASSERT_TRUE(strstr(other_log, "logind appeared") == NULL);
	ASSERT_TRUE(direct_owner_logged);
	return 0;
}

/* -------------------------------------------------------------------- T3  */

static bool
status_equal(const struct sessd_live_state_status *left,
             const struct sessd_live_state_status *right)
{
	return strcmp(left->mode, right->mode) == 0 &&
	       left->logind_healthy == right->logind_healthy &&
	       left->active_sessions_pam == right->active_sessions_pam &&
	       left->active_sessions_logind == right->active_sessions_logind &&
	       left->active_sessions_container == right->active_sessions_container;
}

static int
test_t3_partial_logind_failure_status(void)
{
	struct pam_row pam = {
		.event_id = "pam-event-1",
		.session_id = "pam-session-1",
		.user = "alice",
		.tty = "pts/1",
		.host = "pam-host",
		.service = "sshd",
		.pid = 123,
		.login_us = INT64_C(1000),
	};
	struct fixture                 fixture;
	struct sessd_live_state       *live = NULL;
	struct sessd_live_session     *sessions = NULL;
	struct sessd_live_state_status first;
	struct sessd_live_state_status second;
	size_t                         count = 0;

	/* (a) get_sessions() failure: health is false, PAM rows still served. */
	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	ASSERT_EQ_INT(insert_pam_row(&fixture, &pam), 0);
	fake_reset();
	fake.get_sessions_rc = -EIO;
	ASSERT_EQ_INT(sessd_live_state_init(SESSD_LIVE_STATE_SYSTEMD, fixture.db, &fixture.session,
	                                    &fake_ops, &live),
	              0);
	ASSERT_EQ_INT(sessd_live_state_list_active(live, &sessions, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_EQ_INT(sessions[0].source, SESSD_LIVE_SOURCE_PAM);
	sessd_live_sessions_free(sessions);
	ASSERT_EQ_INT(sessd_live_state_status(live, &first), 0);
	ASSERT_TRUE(first.logind_healthy == false);
	ASSERT_EQ_INT((int)first.active_sessions_pam, 1);
	ASSERT_EQ_INT((int)first.active_sessions_logind, 0);
	ASSERT_EQ_INT(sessd_live_state_status(live, &second), 0);
	ASSERT_TRUE(status_equal(&first, &second));
	sessd_live_state_destroy(live);
	ASSERT_EQ_INT(sessd_db_close(fixture.db), 0);

	/* (b) A single getter failure drops that logind row but does not mark the
	 * bus unhealthy: the list call itself succeeded. */
	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	ASSERT_EQ_INT(insert_pam_row(&fixture, &pam), 0);
	fake_reset();
	fake.count = 1U;
	fake.ids[0] = "c1";
	fake.users[0] = "bob";
	fake.ttys[0] = "pts/2";
	fake.services[0] = "sshd";
	fake.hosts[0] = "host";
	fake.leaders[0] = 200;
	fake.start_times[0] = INT64_C(2000);
	fake.fetch_rc[0][FAKE_USER] = -ENODATA;
	ASSERT_EQ_INT(sessd_live_state_init(SESSD_LIVE_STATE_SYSTEMD, fixture.db, &fixture.session,
	                                    &fake_ops, &live),
	              0);
	ASSERT_EQ_INT(sessd_live_state_list_active(live, &sessions, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_EQ_INT(sessions[0].source, SESSD_LIVE_SOURCE_PAM);
	sessd_live_sessions_free(sessions);
	ASSERT_EQ_INT(sessd_live_state_status(live, &first), 0);
	ASSERT_TRUE(first.logind_healthy);
	ASSERT_EQ_INT((int)first.active_sessions_pam, 1);
	ASSERT_EQ_INT((int)first.active_sessions_logind, 0);
	ASSERT_EQ_INT(sessd_live_state_status(live, &second), 0);
	ASSERT_TRUE(status_equal(&first, &second));
	sessd_live_state_destroy(live);
	ASSERT_EQ_INT(sessd_db_close(fixture.db), 0);
	return 0;
}

/* -------------------------------------------------------------------- T4  */

static int
refresh_idle(struct sessd_live_state *live, bool *known, int64_t *idle_us)
{
	struct sessd_live_session *sessions = NULL;
	size_t                     count = 0;
	int                        rc;

	rc = sessd_live_state_list_active(live, &sessions, &count);
	if (rc != 0 || count == 0U) {
		sessd_live_sessions_free(sessions);
		return 1;
	}
	*known = sessions[0].idle_known;
	*idle_us = sessions[0].idle_us;
	sessd_live_sessions_free(sessions);
	return 0;
}

static int
test_t4_idle_hints_metamorphic(void)
{
	static const int64_t since_values[] = {
		INT64_C(1000),  INT64_C(9000),   INT64_C(90000),
		INT64_C(99000), INT64_C(100000), INT64_C(200000),
	};
	struct fixture           fixture;
	struct sessd_live_state *live = NULL;
	bool                     known;
	int64_t                  idle_us;
	int64_t                  previous;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	fake_reset();
	fake.idle_simulate = true;
	fake.now_us = INT64_C(100000000);
	fake.count = 1U;
	fake.ids[0] = "c1";
	fake.users[0] = "alice";
	fake.ttys[0] = "pts/1";
	fake.services[0] = "sshd";
	fake.hosts[0] = "host";
	fake.leaders[0] = 123;
	fake.start_times[0] = INT64_C(1000);

	ASSERT_EQ_INT(sessd_live_state_init(SESSD_LIVE_STATE_SYSTEMD, fixture.db, &fixture.session,
	                                    &fake_ops, &live),
	              0);

	/* IdleHint=false: one property read, known, zero idle. */
	fake.idle_hint[0] = false;
	fake.property_reads = 0;
	ASSERT_EQ_INT(refresh_idle(live, &known, &idle_us), 0);
	ASSERT_EQ_INT(fake.property_reads, 1);
	ASSERT_TRUE(known);
	ASSERT_TRUE(idle_us == 0);

	/* IdleHint=true: two reads and idle == now - since. */
	fake.idle_hint[0] = true;
	fake.idle_since[0] = INT64_C(90000000);
	fake.property_reads = 0;
	ASSERT_EQ_INT(refresh_idle(live, &known, &idle_us), 0);
	ASSERT_EQ_INT(fake.property_reads, 2);
	ASSERT_TRUE(known);
	ASSERT_TRUE(idle_us == fake.now_us - INT64_C(90000000));

	/* A future monotonic timestamp is clamped, never reported as huge. */
	fake.idle_since[0] = fake.now_us + INT64_C(1);
	fake.property_reads = 0;
	ASSERT_EQ_INT(refresh_idle(live, &known, &idle_us), 0);
	ASSERT_EQ_INT(fake.property_reads, 2);
	ASSERT_TRUE(known);
	ASSERT_TRUE(idle_us == 0);

	/* Linearity: with a fixed "now", increasing "since" cannot grow idle. */
	previous = INT64_MAX;
	for (size_t index = 0; index < SESSD_ARRAY_SIZE(since_values); ++index) {
		fake.idle_since[0] = since_values[index];
		ASSERT_EQ_INT(refresh_idle(live, &known, &idle_us), 0);
		ASSERT_TRUE(known);
		ASSERT_TRUE(idle_us == fake.now_us - since_values[index]);
		ASSERT_TRUE(idle_us <= previous);
		previous = idle_us;
	}

	sessd_live_state_destroy(live);
	ASSERT_EQ_INT(sessd_db_close(fixture.db), 0);
	return 0;
}

/* -------------------------------------------------------------------- T5  */

static int
container_count_for(const char *container_b, size_t *out_count)
{
	static const char        container_a[] = "cont-a";
	struct fixture           fixture;
	struct sessd_live_state *live = NULL;
	struct pam_row           first = {
		.event_id = "pam-c1",
		.session_id = "session-c1",
		.user = "alice",
		.tty = "pts/1",
		.host = "pam-host",
		.service = "sshd",
		.container = container_a,
		.pid = 100,
		.login_us = INT64_C(1000),
	};
	struct pam_row                 second = first;
	struct pam_row                 third = first;
	struct sessd_live_state_status status;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	second.event_id = "pam-c2";
	second.session_id = "session-c2";
	second.tty = "pts/2";
	second.pid = 200;
	second.container = container_b;
	third.event_id = "pam-host";
	third.session_id = "session-host";
	third.tty = "pts/3";
	third.pid = 300;
	third.container = "";
	ASSERT_EQ_INT(insert_pam_row(&fixture, &first), 0);
	ASSERT_EQ_INT(insert_pam_row(&fixture, &second), 0);
	ASSERT_EQ_INT(insert_pam_row(&fixture, &third), 0);

	/* A logind-only session must not contribute to container_count. */
	fake_reset();
	fake.count = 1U;
	fake.ids[0] = "c1";
	fake.users[0] = "carol";
	fake.ttys[0] = "pts/9";
	fake.services[0] = "sshd";
	fake.hosts[0] = "host";
	fake.leaders[0] = 999;
	fake.start_times[0] = INT64_C(3000);

	ASSERT_EQ_INT(sessd_live_state_init(SESSD_LIVE_STATE_SYSTEMD, fixture.db, &fixture.session,
	                                    &fake_ops, &live),
	              0);
	ASSERT_EQ_INT(sessd_live_state_status(live, &status), 0);
	ASSERT_EQ_INT((int)status.active_sessions_pam, 3);
	ASSERT_EQ_INT((int)status.active_sessions_logind, 1);
	*out_count = status.active_sessions_container;
	sessd_live_state_destroy(live);
	ASSERT_EQ_INT(sessd_db_close(fixture.db), 0);
	return 0;
}

static int
test_t5_container_count(void)
{
	size_t with_container = 0;
	size_t without_container = 0;

	ASSERT_EQ_INT(container_count_for("cont-b", &with_container), 0);
	ASSERT_EQ_INT((int)with_container, 2);

	/* Replacing container_b with "" removes exactly one container. */
	ASSERT_EQ_INT(container_count_for("", &without_container), 0);
	ASSERT_EQ_INT((int)without_container, 1);
	return 0;
}

/* ------------------------------------------------------------------ entry */

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_t1_empty_tty_dedup),
	RUN_TEST(test_t2_name_owner_changed_logs),
	RUN_TEST(test_t3_partial_logind_failure_status),
	RUN_TEST(test_t4_idle_hints_metamorphic),
	RUN_TEST(test_t5_container_count),
};

TEST_MAIN(cases)
