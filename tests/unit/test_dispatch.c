/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <errno.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "sessd/common.h"
#include "sessd/db.h"
#include "sessd/live_state.h"
#include "sessd/pid_monitor.h"
#include "sessd/session.h"
#include "sessd/util_string.h"
#include "sessd/util_time.h"
#include "sessd/varlink.h"

#include "varlink_dispatch.h"

/* Jansson allocation fault injection: --wrap redirects the daemon's calls
 * through these hooks, while the harness still uses the real functions. Without
 * the split, failing json_object() would also break the test's own request
 * builder and we would be testing the harness, not the dispatcher. */
enum oom_kind { OOM_NONE = 0, OOM_OBJECT, OOM_ARRAY, OOM_STRING };

static enum oom_kind oom_kind;
static int           oom_countdown;

static void
oom_begin(enum oom_kind kind)
{
	oom_kind = kind;
	oom_countdown = 0;
}

static void
oom_end(void)
{
	oom_kind = OOM_NONE;
	oom_countdown = 0;
}

static bool
oom_trip(enum oom_kind kind)
{
	if (oom_kind != kind) {
		return false;
	}
	oom_countdown += 1;
	return oom_countdown == 1;
}

// NOLINTBEGIN(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires these prefixes.
json_t *__real_json_object(void);
json_t *__real_json_array(void);
json_t *__real_json_string(const char *value);
json_t *__wrap_json_object(void);
json_t *__wrap_json_array(void);
json_t *__wrap_json_string(const char *value);

json_t *
__wrap_json_object(void)
{
	return oom_trip(OOM_OBJECT) ? NULL : __real_json_object();
}

json_t *
__wrap_json_array(void)
{
	return oom_trip(OOM_ARRAY) ? NULL : __real_json_array();
}

json_t *
__wrap_json_string(const char *value)
{
	return oom_trip(OOM_STRING) ? NULL : __real_json_string(value);
}
// NOLINTEND(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

struct dispatch_fixture {
	struct sessd_db             *db;
	struct sessd_session_manager session;
	struct sessd_live_state     *live;
	struct sessd_pid_monitor    *monitor;
	pid_t                        peer_pid;
	int                          peer_pidfd;
};

static int
fixture_init(struct dispatch_fixture *fixture)
{
	*fixture = (struct dispatch_fixture){ .peer_pidfd = -1 };
	ASSERT_EQ_INT(sessd_db_open(":memory:", &fixture->db), 0);
	ASSERT_EQ_INT(sessd_session_init(&fixture->session, fixture->db,
	                                 SESSD_SESSION_DEFAULT_TIMEOUT_US),
	              0);
	ASSERT_EQ_INT(sessd_live_state_init(SESSD_LIVE_STATE_STANDALONE, fixture->db,
	                                    &fixture->session, NULL, &fixture->live),
	              0);
	return 0;
}

static void
fixture_destroy(struct dispatch_fixture *fixture)
{
	sessd_live_state_destroy(fixture->live);
	(void)sessd_db_close(fixture->db);
}

static json_t *
call(struct dispatch_fixture *fixture, const char *method, json_t *parameters, uid_t uid)
{
	json_t *request = json_object();
	json_t *response;

	if (request == NULL) {
		return NULL;
	}
	(void)json_object_set_new(request, "method", json_string(method));
	if (parameters == NULL) {
		parameters = json_object();
	}
	(void)json_object_set_new(request, "parameters", parameters);
	response = sessd_varlink_dispatch(fixture->db, &fixture->session, fixture->live,
	                                  fixture->monitor, uid, fixture->peer_pid,
	                                  fixture->peer_pidfd, request);
	json_decref(request);
	return response;
}

static const char *
response_error(json_t *response)
{
	return json_string_value(json_object_get(response, "error"));
}

static json_t *
response_parameters(json_t *response)
{
	return response;
}

static json_t *
login_parameters(const char *event_id, const char *user, const char *tty)
{
	json_t *parameters = json_object();

	if (parameters == NULL) {
		return NULL;
	}
	(void)json_object_set_new(parameters, "event_id", json_string(event_id));
	(void)json_object_set_new(parameters, "user", json_string(user));
	if (tty != NULL) {
		(void)json_object_set_new(parameters, "tty", json_string(tty));
	}
	(void)json_object_set_new(parameters, "service", json_string("sshd"));
	return parameters;
}

static int
insert_event(struct dispatch_fixture *fixture, const char *id, const char *user, const char *tty,
             int64_t timestamp_us, enum sessd_event_status status)
{
	struct sessd_event_t event = {
		.event_id = id,
		.session_id = id,
		.timestamp_us = timestamp_us,
		.type = SESSD_EVENT_LOGIN,
		.status = status,
		.user = user,
		.tty = tty,
		.host = "host-a",
		.service = "sshd",
		.pid = 100,
		.boot_id = "boot-a",
	};

	return sessd_db_event_insert(fixture->db, &event, NULL);
}

static int
insert_failed(struct dispatch_fixture *fixture, const char *id, const char *user, const char *tty,
              int64_t timestamp_us)
{
	struct sessd_event_t event = {
		.event_id = id,
		.session_id = id,
		.timestamp_us = timestamp_us,
		.type = SESSD_EVENT_FAILED,
		.status = SESSD_EVENT_CLOSED,
		.user = user,
		.tty = tty,
		.host = "host-a",
		.service = "sshd",
		.logout_us = timestamp_us,
	};

	return sessd_db_event_insert(fixture->db, &event, NULL);
}

static int
insert_container_event(struct dispatch_fixture *fixture, const char *id, const char *user,
                       const char *tty, int64_t timestamp_us, const char *container, pid_t pid)
{
	struct sessd_event_t event = {
		.event_id = id,
		.session_id = id,
		.timestamp_us = timestamp_us,
		.type = SESSD_EVENT_LOGIN,
		.status = SESSD_EVENT_CONFIRMED,
		.user = user,
		.tty = tty,
		.host = "host-a",
		.service = "sshd",
		.container = container,
		.pid = pid,
		.boot_id = "boot-a",
	};

	return sessd_db_event_insert(fixture->db, &event, NULL);
}

static int
test_login_happy(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	response =
		call(&fixture, "io.sessd.Login", login_parameters("login-1", "alice", "pts/0"), 0);
	ASSERT_TRUE(response_error(response) == NULL);
	ASSERT_TRUE(
		strcmp(json_string_value(json_object_get(response_parameters(response), "status")),
		       "pending") == 0);
	ASSERT_TRUE(json_is_false(json_object_get(response_parameters(response), "existing")));
	json_decref(response);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_login_confirmed_happy(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	response = call(&fixture, "io.sessd.LoginConfirmed",
	                login_parameters("confirmed-1", "alice", "pts/0"), 0);
	ASSERT_TRUE(response_error(response) == NULL);
	ASSERT_TRUE(
		strcmp(json_string_value(json_object_get(response_parameters(response), "status")),
		       "confirmed") == 0);
	json_decref(response);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_login_duplicate_is_idempotent(void)
{
	struct dispatch_fixture fixture;
	json_t                 *first;
	json_t                 *second;
	const char             *first_id;
	const char             *second_id;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	first = call(&fixture, "io.sessd.LoginConfirmed",
	             login_parameters("duplicate-1", "alice", "pts/0"), 0);
	first_id = json_string_value(json_object_get(response_parameters(first), "session_id"));
	ASSERT_TRUE(first_id != NULL);
	{
		char saved[SESSD_UUID_STR_LEN];

		ASSERT_EQ_INT(sessd_strlcpy(saved, sizeof(saved), first_id), 0);
		json_decref(first);
		second = call(&fixture, "io.sessd.LoginConfirmed",
		              login_parameters("duplicate-1", "alice", "pts/0"), 0);
		ASSERT_TRUE(response_error(second) == NULL);
		second_id = json_string_value(
			json_object_get(response_parameters(second), "session_id"));
		ASSERT_TRUE(strcmp(saved, second_id) == 0);
		ASSERT_TRUE(json_is_true(json_object_get(response_parameters(second), "existing")));
	}
	json_decref(second);
	fixture_destroy(&fixture);
	return 0;
}

static int
find_active_pid(struct dispatch_fixture *fixture, const char *event_id, pid_t *out_pid,
                int64_t *out_ticks)
{
	struct sessd_session_t *rows = NULL;
	size_t                  count = 0;
	int                     rc = sessd_db_session_list_active(fixture->db, &rows, &count);

	if (rc != 0) {
		return rc;
	}
	rc = -ENOENT;
	for (size_t index = 0; index < count; ++index) {
		if (strcmp(rows[index].event_id, event_id) == 0) {
			*out_pid = rows[index].pid;
			*out_ticks = 0;
			rc = 0;
			break;
		}
	}
	sessd_db_sessions_free(rows);
	return rc;
}

static int
test_peer_identity_unavailable(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;
	pid_t                   pid = 0;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);

	/* A live login that requests the peer identity without a pidfd fails
	 * closed: neither a client-supplied pid nor pid 0 may be accepted. */
	response = call(&fixture, "io.sessd.LoginConfirmed",
	                json_pack("{s:s,s:s,s:b}", "event_id", "peer-unavailable", "user", "alice",
	                          "use_peer_identity", 1),
	                0);
	ASSERT_TRUE(response_error(response) != NULL &&
	            strcmp(response_error(response), "io.sessd.Error.PeerIdentityUnavailable") ==
	                    0);
	json_decref(response);
	ASSERT_EQ_INT(find_active_pid(&fixture, "peer-unavailable", &pid, &(int64_t){ 0 }),
	              -ENOENT);

	/* Replay explicitly disables the peer identity and stores pid 0. */
	response = call(&fixture, "io.sessd.LoginConfirmed",
	                json_pack("{s:s,s:s,s:b}", "event_id", "peer-replay", "user", "alice",
	                          "use_peer_identity", 0),
	                0);
	ASSERT_TRUE(response_error(response) == NULL);
	json_decref(response);
	ASSERT_EQ_INT(find_active_pid(&fixture, "peer-replay", &pid, &(int64_t){ 0 }), 0);
	ASSERT_EQ_INT((int)pid, 0);

	/* Absent or null use_peer_identity is fail-closed (no peer identity). */
	response = call(&fixture, "io.sessd.LoginConfirmed",
	                json_pack("{s:s,s:s}", "event_id", "peer-absent", "user", "alice"), 0);
	ASSERT_TRUE(response_error(response) == NULL);
	json_decref(response);
	ASSERT_EQ_INT(find_active_pid(&fixture, "peer-absent", &pid, &(int64_t){ 0 }), 0);
	ASSERT_EQ_INT((int)pid, 0);

	response = call(&fixture, "io.sessd.LoginFailed",
	                json_pack("{s:s,s:s,s:n}", "event_id", "peer-null", "user", "alice",
	                          "use_peer_identity"),
	                0);
	ASSERT_TRUE(response_error(response) == NULL);
	json_decref(response);

	fixture_destroy(&fixture);
	return 0;
}

static int
test_peer_pid_resolution(void)
{
	struct dispatch_fixture  fixture;
	json_t                  *response;
	json_t                  *parameters;
	struct sessd_pid_monitor monitor;
	int64_t                  ticks = 0;
	pid_t                    pid = 0;
	int                      pidfd;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	ASSERT_EQ_INT(sessd_pid_monitor_init(&monitor, fixture.db, &fixture.session, 0), 0);
	fixture.monitor = &monitor;
	pidfd = (int)syscall(SYS_pidfd_open, getpid(), 0U);
	ASSERT_TRUE(pidfd >= 0);
	ASSERT_EQ_INT(sessd_pid_monitor_register_pidfd(&monitor, pidfd, getpid()), 0);
	fixture.peer_pidfd = pidfd;
	fixture.peer_pid = getpid();

	parameters = login_parameters("peer-live", "alice", "pts/0");
	ASSERT_TRUE(parameters != NULL);
	(void)json_object_set_new(parameters, "use_peer_identity", json_true());
	response = call(&fixture, "io.sessd.LoginConfirmed", parameters, 0);
	ASSERT_TRUE(response_error(response) == NULL);
	json_decref(response);
	ASSERT_EQ_INT(find_active_pid(&fixture, "peer-live", &pid, &ticks), 0);
	ASSERT_EQ_INT((int)pid, 0);
	ASSERT_EQ_INT(sessd_pid_monitor_pidfd_count(&monitor), 1U);

	parameters = login_parameters("peer-replay", "alice", "pts/1");
	ASSERT_TRUE(parameters != NULL);
	(void)json_object_set_new(parameters, "use_peer_identity", json_false());
	response = call(&fixture, "io.sessd.LoginConfirmed", parameters, 0);
	ASSERT_TRUE(response_error(response) == NULL);
	json_decref(response);
	ASSERT_EQ_INT(find_active_pid(&fixture, "peer-replay", &pid, &ticks), 0);
	ASSERT_EQ_INT((int)pid, 0);

	parameters = login_parameters("peer-invalid", "alice", "pts/4");
	ASSERT_TRUE(parameters != NULL);
	(void)json_object_set_new(parameters, "use_peer_identity", json_string("yes"));
	response = call(&fixture, "io.sessd.LoginConfirmed", parameters, 0);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.InvalidArgument") == 0);
	json_decref(response);

	sessd_pid_monitor_destroy(&monitor);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_login_permission_denied(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	response = call(&fixture, "io.sessd.Login", login_parameters("denied-1", "alice", "pts/0"),
	                1000);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.PermissionDenied") == 0);
	json_decref(response);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_login_validation(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;
	char                    long_user[SESSD_MAX_USER_LEN + 2U];
	char                    long_tty[SESSD_MAX_TTY_LEN + 2U];

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	response =
		call(&fixture, "io.sessd.Login", login_parameters("missing-user", "", "pts/0"), 0);
	ASSERT_TRUE(response_error(response) != NULL);
	json_decref(response);

	for (size_t index = 0; index < sizeof(long_user) - 1U; ++index) {
		long_user[index] = 'a';
	}
	long_user[sizeof(long_user) - 1U] = '\0';
	response = call(&fixture, "io.sessd.Login",
	                login_parameters("long-user", long_user, "pts/0"), 0);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.InvalidArgument") == 0);
	json_decref(response);

	for (size_t index = 0; index < sizeof(long_tty) - 1U; ++index) {
		long_tty[index] = 'a';
	}
	long_tty[sizeof(long_tty) - 1U] = '\0';
	response = call(&fixture, "io.sessd.Login", login_parameters("long-tty", "alice", long_tty),
	                0);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.InvalidArgument") == 0);
	json_decref(response);

	/* tty is optional: PAM may not have one (cron, sshd with no TTY), so a
	 * login without it is accepted and stored with an empty tty field. */
	response = call(&fixture, "io.sessd.Login", login_parameters("no-tty", "alice", NULL), 0);
	ASSERT_TRUE(response_error(response) == NULL);
	json_decref(response);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_login_degraded(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	fixture.session.db_ok = false;
	fixture.session.db_degraded = true;
	fixture.session.db_degraded_reason = SESSD_DB_DEGRADED_CORRUPTION;
	response = call(&fixture, "io.sessd.LoginConfirmed",
	                login_parameters("degraded-1", "alice", "pts/0"), 0);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.DatabaseUnavailable") == 0);
	json_decref(response);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_confirm_lifecycle(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;
	char                    session_id[SESSD_UUID_STR_LEN];

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	response = call(&fixture, "io.sessd.Login", login_parameters("confirm-1", "alice", "pts/0"),
	                0);
	ASSERT_EQ_INT(sessd_strlcpy(session_id, sizeof(session_id),
	                            json_string_value(json_object_get(response_parameters(response),
	                                                              "session_id"))),
	              0);
	json_decref(response);

	{
		json_t *parameters = json_object();

		ASSERT_EQ_INT(
			json_object_set_new(parameters, "session_id", json_string(session_id)), 0);
		response = call(&fixture, "io.sessd.Confirm", parameters, 0);
		ASSERT_TRUE(response_error(response) == NULL);
		json_decref(response);

		parameters = json_object();
		ASSERT_EQ_INT(
			json_object_set_new(parameters, "session_id", json_string(session_id)), 0);
		response = call(&fixture, "io.sessd.Confirm", parameters, 0);
		/* Confirming an already CONFIRMED session is idempotent. */
		ASSERT_TRUE(response_error(response) == NULL);
		json_decref(response);
	}

	response = call(&fixture, "io.sessd.Confirm", json_object(), 0);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.InvalidArgument") == 0);
	json_decref(response);

	{
		json_t *parameters = json_object();

		ASSERT_EQ_INT(json_object_set_new(parameters, "session_id", json_string("missing")),
		              0);
		response = call(&fixture, "io.sessd.Confirm", parameters, 1000);
		ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.PermissionDenied") ==
		            0);
		json_decref(response);

		parameters = json_object();
		ASSERT_EQ_INT(json_object_set_new(parameters, "session_id", json_string("missing")),
		              0);
		response = call(&fixture, "io.sessd.Confirm", parameters, 0);
		ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.NotFound") == 0);
		json_decref(response);
	}
	fixture_destroy(&fixture);
	return 0;
}

static int
test_confirm_degraded(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;
	json_t                 *parameters = json_object();

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	fixture.session.db_ok = false;
	fixture.session.db_degraded = true;
	fixture.session.db_degraded_reason = SESSD_DB_DEGRADED_IO_ERROR;
	ASSERT_EQ_INT(json_object_set_new(parameters, "session_id", json_string("x")), 0);
	response = call(&fixture, "io.sessd.Confirm", parameters, 0);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.DatabaseUnavailable") == 0);
	json_decref(response);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_logout_by_session_id(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;
	char                    session_id[SESSD_UUID_STR_LEN];

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	response = call(&fixture, "io.sessd.LoginConfirmed",
	                login_parameters("logout-1", "alice", "pts/0"), 0);
	ASSERT_EQ_INT(sessd_strlcpy(session_id, sizeof(session_id),
	                            json_string_value(json_object_get(response_parameters(response),
	                                                              "session_id"))),
	              0);
	json_decref(response);
	{
		json_t *parameters = json_object();

		ASSERT_EQ_INT(
			json_object_set_new(parameters, "session_id", json_string(session_id)), 0);
		response = call(&fixture, "io.sessd.Logout", parameters, 0);
		ASSERT_TRUE(response_error(response) == NULL);
		json_decref(response);
	}
	{
		json_t *parameters = json_object();

		ASSERT_EQ_INT(
			json_object_set_new(parameters, "session_id", json_string(session_id)), 0);
		response = call(&fixture, "io.sessd.Logout", parameters, 0);
		/* Closing an already CLOSED session is idempotent. */
		ASSERT_TRUE(response_error(response) == NULL);
		json_decref(response);
	}
	fixture_destroy(&fixture);
	return 0;
}

static int
test_logout_without_session_id_rejected(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;
	struct sessd_session_t *active = NULL;
	size_t                  count = 0;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	ASSERT_EQ_INT(insert_event(&fixture, "old", "alice", "pts/0", 1000, SESSD_EVENT_CONFIRMED),
	              0);
	ASSERT_EQ_INT(insert_event(&fixture, "new", "alice", "pts/0", 2000, SESSD_EVENT_CONFIRMED),
	              0);
	{
		json_t *parameters = json_pack("{s:s,s:s,s:s}", "user", "alice", "tty", "pts/0",
		                               "service", "sshd");

		ASSERT_TRUE(parameters != NULL);
		response = call(&fixture, "io.sessd.Logout", parameters, 0);
		/* Attribute-only logout is ambiguous; the caller must supply the
		 * session or login event identity. */
		ASSERT_TRUE(response_error(response) != NULL);
		ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.InvalidArgument") ==
		            0);
		json_decref(response);
	}
	ASSERT_EQ_INT(sessd_db_session_list_active(fixture.db, &active, &count), 0);
	ASSERT_EQ_INT((int)count, 2);
	sessd_db_sessions_free(active);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_logout_by_login_event_id(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;
	struct sessd_session_t *active = NULL;
	size_t                  count = 0;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	ASSERT_EQ_INT(insert_event(&fixture, "old", "alice", "pts/0", 1000, SESSD_EVENT_CONFIRMED),
	              0);
	ASSERT_EQ_INT(insert_event(&fixture, "new", "alice", "pts/0", 2000, SESSD_EVENT_CONFIRMED),
	              0);
	{
		json_t *parameters = json_pack("{s:s}", "event_id", "old");

		ASSERT_TRUE(parameters != NULL);
		response = call(&fixture, "io.sessd.Logout", parameters, 0);
		ASSERT_TRUE(response_error(response) == NULL);
		json_decref(response);
	}
	ASSERT_EQ_INT(sessd_db_session_list_active(fixture.db, &active, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_TRUE(strcmp(active[0].session_id, "new") == 0);
	sessd_db_sessions_free(active);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_logout_validation(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;
	int64_t                 now_us = 0;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	ASSERT_EQ_INT(
		insert_event(&fixture, "timed", "alice", "pts/0", 1000, SESSD_EVENT_CONFIRMED), 0);
	{
		json_t *parameters =
			json_pack("{s:s,s:I}", "session_id", "timed", "logout_us", (json_int_t)1);

		ASSERT_TRUE(parameters != NULL);
		response = call(&fixture, "io.sessd.Logout", parameters, 0);
		ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.InvalidArgument") ==
		            0);
		json_decref(response);
	}
	ASSERT_EQ_INT(sessd_time_now_us(&now_us), 0);
	{
		json_int_t future = (json_int_t)now_us +
		                    (json_int_t)INT64_C(120) * (json_int_t)INT64_C(1000000);
		json_t    *parameters =
			json_pack("{s:s,s:I}", "session_id", "timed", "logout_us", future);

		ASSERT_TRUE(parameters != NULL);
		response = call(&fixture, "io.sessd.Logout", parameters, 0);
		ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.InvalidArgument") ==
		            0);
		json_decref(response);
	}
	{
		json_t *parameters = json_pack("{s:s}", "session_id", "missing");

		ASSERT_TRUE(parameters != NULL);
		response = call(&fixture, "io.sessd.Logout", parameters, 0);
		ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.NotFound") == 0);
		json_decref(response);
	}
	{
		json_t *parameters = json_pack("{s:s}", "user", "nobody");

		ASSERT_TRUE(parameters != NULL);
		response = call(&fixture, "io.sessd.Logout", parameters, 0);
		ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.InvalidArgument") ==
		            0);
		json_decref(response);
	}
	{
		json_t *parameters =
			json_pack("{s:s,s:s}", "session_id", "timed", "event_id", "timed");

		ASSERT_TRUE(parameters != NULL);
		response = call(&fixture, "io.sessd.Logout", parameters, 0);
		ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.InvalidArgument") ==
		            0);
		json_decref(response);
	}
	response = call(&fixture, "io.sessd.Logout", json_object(), 1000);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.PermissionDenied") == 0);
	json_decref(response);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_who(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	response = call(&fixture, "io.sessd.Who", json_object(), 1000);
	ASSERT_TRUE(response_error(response) == NULL);
	ASSERT_EQ_INT(
		(int)json_array_size(json_object_get(response_parameters(response), "sessions")),
		0);
	json_decref(response);

	ASSERT_EQ_INT(
		insert_event(&fixture, "who-1", "alice", "pts/0", 1000, SESSD_EVENT_CONFIRMED), 0);
	response = call(&fixture, "io.sessd.Who", json_object(), 0);
	ASSERT_TRUE(response_error(response) == NULL);
	ASSERT_EQ_INT(
		(int)json_array_size(json_object_get(response_parameters(response), "sessions")),
		1);
	json_decref(response);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_last_filters_and_limits(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	ASSERT_EQ_INT(
		insert_event(&fixture, "last-1", "alice", "pts/0", 1000, SESSD_EVENT_CONFIRMED), 0);
	ASSERT_EQ_INT(insert_event(&fixture, "last-2", "bob", "pts/1", 2000, SESSD_EVENT_CONFIRMED),
	              0);

	response = call(&fixture, "io.sessd.Last", json_pack("{s:s}", "user", "alice"), 1000);
	ASSERT_TRUE(response_error(response) == NULL);
	ASSERT_EQ_INT(
		(int)json_array_size(json_object_get(response_parameters(response), "sessions")),
		1);
	json_decref(response);

	response = call(&fixture, "io.sessd.Last", json_object(), 0);
	ASSERT_TRUE(response_error(response) == NULL);
	ASSERT_EQ_INT(
		(int)json_array_size(json_object_get(response_parameters(response), "sessions")),
		2);
	json_decref(response);

	response = call(&fixture, "io.sessd.Last", json_pack("{s:i}", "limit", 0), 0);
	ASSERT_TRUE(response_error(response) == NULL);
	ASSERT_EQ_INT(
		(int)json_array_size(json_object_get(response_parameters(response), "sessions")),
		2);
	json_decref(response);

	response = call(
		&fixture, "io.sessd.Last",
		json_pack("{s:I,s:I}", "since_us", (json_int_t)1500, "until_us", (json_int_t)2500),
		0);
	ASSERT_TRUE(response_error(response) == NULL);
	ASSERT_EQ_INT(
		(int)json_array_size(json_object_get(response_parameters(response), "sessions")),
		1);
	json_decref(response);

	response =
		call(&fixture, "io.sessd.Last", json_pack("{s:I}", "until_us", (json_int_t)0), 0);
	ASSERT_TRUE(response_error(response) == NULL);
	ASSERT_EQ_INT(
		(int)json_array_size(json_object_get(response_parameters(response), "sessions")),
		0);
	json_decref(response);

	response = call(&fixture, "io.sessd.Last", json_pack("{s:I}", "until_us", (json_int_t)1999),
	                0);
	ASSERT_TRUE(response_error(response) == NULL);
	ASSERT_EQ_INT(
		(int)json_array_size(json_object_get(response_parameters(response), "sessions")),
		1);
	json_decref(response);

	for (int index = 0; index < 1005; ++index) {
		char id[32];

		(void)snprintf(id, sizeof(id), "bulk-%d", index);
		ASSERT_EQ_INT(insert_event(&fixture, id, "bulk", "pts/9", 10000 + index,
		                           SESSD_EVENT_CONFIRMED),
		              0);
	}
	response = call(&fixture, "io.sessd.Last", json_pack("{s:i}", "limit", 5000), 0);
	ASSERT_TRUE(response_error(response) == NULL);
	ASSERT_EQ_INT(
		(int)json_array_size(json_object_get(response_parameters(response), "sessions")),
		1000);
	json_decref(response);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_lastlog(void)
{
	struct dispatch_fixture     fixture;
	json_t                     *response;
	struct sessd_lastlog_info_t entry = {
		.user = "alice",
		.last_login_us = 1000,
		.tty = "pts/0",
		.host = "host-a",
		.service = "sshd",
	};

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	ASSERT_EQ_INT(sessd_db_lastlog_upsert(fixture.db, &entry), 0);

	response = call(&fixture, "io.sessd.Lastlog", json_pack("{s:s}", "user", "alice"), 1000);
	ASSERT_TRUE(response_error(response) == NULL);
	ASSERT_EQ_INT(
		(int)json_array_size(json_object_get(response_parameters(response), "entries")), 1);
	json_decref(response);

	response = call(&fixture, "io.sessd.Lastlog", json_pack("{s:s}", "user", "missing"), 0);
	ASSERT_TRUE(response_error(response) == NULL);
	ASSERT_EQ_INT(
		(int)json_array_size(json_object_get(response_parameters(response), "entries")), 0);
	json_decref(response);

	response = call(&fixture, "io.sessd.Lastlog", json_object(), 0);
	ASSERT_TRUE(response_error(response) == NULL);
	ASSERT_EQ_INT(
		(int)json_array_size(json_object_get(response_parameters(response), "entries")), 1);
	json_decref(response);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_status_healthy_and_degraded(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	response = call(&fixture, "io.sessd.Status", json_object(), 1000);
	ASSERT_TRUE(response_error(response) == NULL);
	ASSERT_TRUE(json_is_true(json_object_get(response, "healthy")));
	ASSERT_TRUE(json_is_false(json_object_get(response, "db_degraded")));
	ASSERT_TRUE(strcmp(json_string_value(json_object_get(response, "db_degraded_reason")),
	                   "none") == 0);
	json_decref(response);

	fixture.session.db_ok = false;
	fixture.session.db_degraded = true;
	fixture.session.db_degraded_reason = SESSD_DB_DEGRADED_CORRUPTION;
	response = call(&fixture, "io.sessd.Status", json_object(), 0);
	ASSERT_TRUE(json_is_false(json_object_get(response, "healthy")));
	ASSERT_TRUE(json_is_true(json_object_get(response, "db_degraded")));
	ASSERT_TRUE(strcmp(json_string_value(json_object_get(response, "db_degraded_reason")),
	                   "corruption") == 0);
	json_decref(response);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_prune(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	ASSERT_EQ_INT(insert_event(&fixture, "p1", "alice", "pts/0", 100, SESSD_EVENT_ABORTED), 0);
	ASSERT_EQ_INT(insert_event(&fixture, "p2", "bob", "pts/1", 200, SESSD_EVENT_ABORTED), 0);

	response = call(&fixture, "io.sessd.Prune",
	                json_pack("{s:I}", "before_timestamp_us", (json_int_t)0), 0);
	ASSERT_EQ_INT((int)json_integer_value(
			      json_object_get(response_parameters(response), "deleted_count")),
	              0);
	json_decref(response);

	response = call(&fixture, "io.sessd.Prune",
	                json_pack("{s:I}", "before_timestamp_us", (json_int_t)1000), 0);
	ASSERT_EQ_INT((int)json_integer_value(
			      json_object_get(response_parameters(response), "deleted_count")),
	              2);
	json_decref(response);

	response = call(&fixture, "io.sessd.Prune", json_object(), 0);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.InvalidArgument") == 0);
	json_decref(response);

	response = call(&fixture, "io.sessd.Prune", json_object(), 1000);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.PermissionDenied") == 0);
	json_decref(response);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_prune_degraded(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	fixture.session.db_ok = false;
	fixture.session.db_degraded = true;
	fixture.session.db_degraded_reason = SESSD_DB_DEGRADED_DISK_FULL;
	response = call(&fixture, "io.sessd.Prune",
	                json_pack("{s:I}", "before_timestamp_us", (json_int_t)100), 0);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.DatabaseUnavailable") == 0);
	json_decref(response);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_lastb(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;
	json_t                 *entries;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	response = call(&fixture, "io.sessd.Lastb", json_object(), 0);
	ASSERT_TRUE(response_error(response) == NULL);
	entries = json_object_get(response_parameters(response), "entries");
	ASSERT_TRUE(json_is_array(entries));
	ASSERT_EQ_INT((int)json_array_size(entries), 0);
	json_decref(response);

	ASSERT_EQ_INT(insert_failed(&fixture, "f100", "alice", "ssh", 100), 0);
	ASSERT_EQ_INT(insert_failed(&fixture, "f200", "bob", "ssh", 200), 0);
	ASSERT_EQ_INT(insert_failed(&fixture, "f300", "alice", "tty1", 300), 0);
	ASSERT_EQ_INT(insert_event(&fixture, "login", "carol", "pts/0", 400, SESSD_EVENT_CONFIRMED),
	              0);

	response = call(&fixture, "io.sessd.Lastb", json_object(), 0);
	ASSERT_TRUE(response_error(response) == NULL);
	entries = json_object_get(response_parameters(response), "entries");
	ASSERT_EQ_INT((int)json_array_size(entries), 3);
	ASSERT_TRUE(strcmp(json_string_value(json_object_get(json_array_get(entries, 0), "user")),
	                   "alice") == 0);
	ASSERT_TRUE(json_integer_value(
			    json_object_get(json_array_get(entries, 0), "timestamp_us")) == 300);
	json_decref(response);

	response = call(&fixture, "io.sessd.Lastb", json_pack("{s:s}", "user", "bob"), 0);
	entries = json_object_get(response_parameters(response), "entries");
	ASSERT_EQ_INT((int)json_array_size(entries), 1);
	ASSERT_TRUE(strcmp(json_string_value(json_object_get(json_array_get(entries, 0), "user")),
	                   "bob") == 0);
	json_decref(response);

	response = call(&fixture, "io.sessd.Lastb", json_pack("{s:i}", "limit", 2), 0);
	entries = json_object_get(response_parameters(response), "entries");
	ASSERT_EQ_INT((int)json_array_size(entries), 2);
	json_decref(response);

	response = call(&fixture, "io.sessd.Lastb", json_object(), 1000);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.PermissionDenied") == 0);
	json_decref(response);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_login_failed(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;
	json_t                 *parameters;
	int64_t                 now_us = 0;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	ASSERT_EQ_INT(sessd_time_now_us(&now_us), 0);

	parameters = json_pack("{s:s,s:s,s:s,s:I}", "event_id", "failed-1", "user", "alice", "tty",
	                       "ssh", "timestamp_us", (json_int_t)now_us);
	response = call(&fixture, "io.sessd.LoginFailed", parameters, 0);
	ASSERT_TRUE(response_error(response) == NULL);
	ASSERT_TRUE(json_is_false(json_object_get(response_parameters(response), "existing")));
	ASSERT_TRUE(json_is_string(json_object_get(response_parameters(response), "session_id")));
	json_decref(response);

	parameters = json_pack("{s:s,s:s,s:s,s:I}", "event_id", "failed-1", "user", "alice", "tty",
	                       "ssh", "timestamp_us", (json_int_t)now_us);
	response = call(&fixture, "io.sessd.LoginFailed", parameters, 0);
	ASSERT_TRUE(response_error(response) == NULL);
	ASSERT_TRUE(json_is_true(json_object_get(response_parameters(response), "existing")));
	json_decref(response);

	response = call(&fixture, "io.sessd.Lastb", json_object(), 0);
	ASSERT_EQ_INT(
		(int)json_array_size(json_object_get(response_parameters(response), "entries")), 1);
	json_decref(response);

	parameters = json_pack("{s:s,s:s}", "event_id", "failed-2", "user", "bob");
	response = call(&fixture, "io.sessd.LoginFailed", parameters, 1000);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.PermissionDenied") == 0);
	json_decref(response);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_dispatch_infrastructure(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;
	json_t                 *request;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);

	request = json_array();
	ASSERT_TRUE(request != NULL);
	response = sessd_varlink_dispatch(fixture.db, &fixture.session, fixture.live, NULL, 0, 0,
	                                  -1, request);
	json_decref(request);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.InvalidArgument") == 0);
	json_decref(response);

	request = json_object();
	ASSERT_TRUE(request != NULL);
	response = sessd_varlink_dispatch(fixture.db, &fixture.session, fixture.live, NULL, 0, 0,
	                                  -1, request);
	json_decref(request);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.InvalidArgument") == 0);
	json_decref(response);

	request = json_pack("{s:s}", "method", "io.sessd.Unknown");
	ASSERT_TRUE(request != NULL);
	response = sessd_varlink_dispatch(fixture.db, &fixture.session, fixture.live, NULL, 0, 0,
	                                  -1, request);
	json_decref(request);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.UnknownMethod") == 0);
	json_decref(response);

	fixture_destroy(&fixture);
	return 0;
}

static const char *
session_text(const json_t *session, const char *key)
{
	json_t *value = json_object_get(session, key);

	return json_is_string(value) ? json_string_value(value) : "";
}

static const json_t *
find_session_by_event(json_t *sessions, const char *event_id)
{
	for (size_t index = 0; index < json_array_size(sessions); ++index) {
		json_t *session = json_array_get(sessions, index);

		if (strcmp(session_text(session, "event_id"), event_id) == 0) {
			return session;
		}
	}
	return NULL;
}

static int
test_dispatch_sanitizes_request_text(void)
{
	struct dispatch_fixture fixture;
	json_t                 *parameters;
	json_t                 *response;
	json_t                 *sessions;
	const json_t           *session;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	parameters = json_pack("{s:s,s:s,s:s,s:s,s:s,s:s,s:s}", "event_id", "sanitize-1", "user",
	                       "ali\x1b"
	                       "ce",
	                       "tty", "pt\rs", "host",
	                       "ho\x1b"
	                       "st",
	                       "service",
	                       "ss\x07"
	                       "hd",
	                       "source_ip", "1.2.3.4\n", "container",
	                       "con\x1b"
	                       "t");
	response = call(&fixture, "io.sessd.LoginConfirmed", parameters, 0);
	ASSERT_TRUE(response_error(response) == NULL);
	json_decref(response);

	response = call(&fixture, "io.sessd.Last", json_object(), 0);
	ASSERT_TRUE(response_error(response) == NULL);
	sessions = json_object_get(response_parameters(response), "sessions");
	session = find_session_by_event(sessions, "sanitize-1");
	ASSERT_TRUE(session != NULL);
	ASSERT_TRUE(strcmp(session_text(session, "user"), "ali?ce") == 0);
	ASSERT_TRUE(strcmp(session_text(session, "tty"), "pt?s") == 0);
	ASSERT_TRUE(strcmp(session_text(session, "host"), "ho?st") == 0);
	ASSERT_TRUE(strcmp(session_text(session, "service"), "ss?hd") == 0);
	ASSERT_TRUE(strcmp(session_text(session, "container"), "con?t") == 0);
	json_decref(response);

	fixture_destroy(&fixture);
	return 0;
}

static int
test_container_views_and_status(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;
	json_t                 *sessions;
	const json_t           *session;
	static const char       container_a[] =
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
	static const char container_b[] =
		"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
	static const char container_c[] =
		"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	ASSERT_EQ_INT(
		insert_container_event(&fixture, "c1", "alice", "pts/0", 100, container_a, 700), 0);
	ASSERT_EQ_INT(
		insert_container_event(&fixture, "c2", "alice", "pts/1", 200, container_b, 701), 0);
	ASSERT_EQ_INT(
		insert_container_event(&fixture, "c3", "alice", "pts/2", 300, container_c, 702), 0);
	ASSERT_EQ_INT(insert_container_event(&fixture, "host", "alice", "pts/3", 400, NULL, 703),
	              0);

	response = call(&fixture, "io.sessd.Who", json_object(), 0);
	ASSERT_TRUE(response_error(response) == NULL);
	sessions = json_object_get(response, "sessions");
	ASSERT_EQ_INT((int)json_array_size(sessions), 4);
	session = find_session_by_event(sessions, "c1");
	ASSERT_TRUE(session != NULL);
	ASSERT_TRUE(strcmp(session_text(session, "container"), container_a) == 0);
	session = find_session_by_event(sessions, "host");
	ASSERT_TRUE(session != NULL);
	ASSERT_TRUE(strcmp(session_text(session, "container"), "") == 0);
	json_decref(response);

	response = call(&fixture, "io.sessd.Last", json_object(), 0);
	ASSERT_TRUE(response_error(response) == NULL);
	sessions = json_object_get(response, "sessions");
	session = find_session_by_event(sessions, "c2");
	ASSERT_TRUE(session != NULL);
	ASSERT_TRUE(strcmp(session_text(session, "container"), container_b) == 0);
	json_decref(response);

	response = call(&fixture, "io.sessd.Status", json_object(), 0);
	ASSERT_TRUE(response_error(response) == NULL);
	ASSERT_EQ_INT((int)json_integer_value(json_object_get(response, "active_sessions_pam")), 4);
	ASSERT_EQ_INT(
		(int)json_integer_value(json_object_get(response, "active_sessions_container")), 3);
	json_decref(response);

	fixture_destroy(&fixture);
	return 0;
}

static int
test_dispatch_jansson_oom(void)
{
	struct dispatch_fixture fixture;
	json_t                 *request;
	json_t                 *response;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	request = json_pack("{s:s,s:{}}", "method", "org.varlink.service.GetInfo", "parameters");
	ASSERT_TRUE(request != NULL);

	oom_begin(OOM_OBJECT);
	response = sessd_varlink_dispatch(fixture.db, &fixture.session, fixture.live, NULL, 0, 0,
	                                  -1, request);
	oom_end();
	ASSERT_TRUE(response != NULL);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.Internal") == 0);
	json_decref(response);

	oom_begin(OOM_ARRAY);
	response = sessd_varlink_dispatch(fixture.db, &fixture.session, fixture.live, NULL, 0, 0,
	                                  -1, request);
	oom_end();
	ASSERT_TRUE(response != NULL);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.Internal") == 0);
	json_decref(response);

	oom_begin(OOM_STRING);
	response = sessd_varlink_dispatch(fixture.db, &fixture.session, fixture.live, NULL, 0, 0,
	                                  -1, request);
	oom_end();
	ASSERT_TRUE(response != NULL);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.Internal") == 0);
	json_decref(response);

	/* If even the error envelope cannot be allocated the dispatcher return
	 * NULL; the server turns that into a best-effort Internal error with no
	 * json_t to hand back, so a caller must check before dereferencing. */
	oom_begin(OOM_OBJECT);
	response = sessd_varlink_error("io.sessd.Error.Internal", "out of memory");
	oom_end();
	ASSERT_TRUE(response == NULL);

	json_decref(request);
	fixture_destroy(&fixture);
	return 0;
}

static void
fill_wide(char *buffer, size_t size, char value)
{
	memset(buffer, value, size - 1U);
	buffer[size - 1U] = '\0';
}

static int
insert_failed_wide(struct dispatch_fixture *fixture, size_t index)
{
	char                 event_id[SESSD_UUID_STR_LEN];
	char                 user[SESSD_MAX_USER_LEN];
	char                 tty[SESSD_MAX_TTY_LEN];
	char                 host[SESSD_MAX_HOST_LEN];
	char                 service[SESSD_MAX_SERVICE_LEN];
	struct sessd_event_t event = {
		.event_id = event_id,
		.session_id = event_id,
		.timestamp_us = (int64_t)index + 1,
		.type = SESSD_EVENT_FAILED,
		.status = SESSD_EVENT_CLOSED,
		.user = user,
		.tty = tty,
		.host = host,
		.service = service,
		.logout_us = (int64_t)index + 1,
	};

	(void)snprintf(event_id, sizeof(event_id), "f%06zu", index);
	fill_wide(user, sizeof(user), 'u');
	fill_wide(tty, sizeof(tty), 't');
	fill_wide(host, sizeof(host), 'h');
	fill_wide(service, sizeof(service), 's');
	return sessd_db_event_insert(fixture->db, &event, NULL);
}

static int
insert_lastlog_rows(struct dispatch_fixture *fixture, size_t start, size_t count)
{
	for (size_t index = start; index < start + count; ++index) {
		struct sessd_lastlog_info_t entry = { 0 };
		int                         rc;

		(void)snprintf(entry.user, sizeof(entry.user), "user%05zu", index);
		(void)snprintf(entry.tty, sizeof(entry.tty), "pts/%zu", index % 100U);
		(void)snprintf(entry.host, sizeof(entry.host), "host%05zu", index);
		(void)snprintf(entry.service, sizeof(entry.service), "svc");
		entry.last_login_us = (int64_t)index + 1;
		rc = sessd_db_lastlog_upsert(fixture->db, &entry);
		if (rc != 0) {
			return rc;
		}
	}
	return 0;
}

static int
test_response_row_limit(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	ASSERT_EQ_INT(insert_lastlog_rows(&fixture, 0, SESSD_MAX_RESPONSE_ROWS), 0);

	response = call(&fixture, "io.sessd.Lastlog", json_object(), 0);
	ASSERT_TRUE(response_error(response) == NULL);
	ASSERT_EQ_INT(
		(int)json_array_size(json_object_get(response_parameters(response), "entries")),
		(int)SESSD_MAX_RESPONSE_ROWS);
	json_decref(response);

	ASSERT_EQ_INT(insert_lastlog_rows(&fixture, SESSD_MAX_RESPONSE_ROWS, 1), 0);
	response = call(&fixture, "io.sessd.Lastlog", json_object(), 0);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.MessageTooLarge") == 0);
	json_decref(response);

	fixture_destroy(&fixture);
	return 0;
}

static int
test_response_size_limit(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	for (size_t index = 0; index < SESSD_DB_MAX_LIMIT; ++index) {
		ASSERT_EQ_INT(insert_failed_wide(&fixture, index), 0);
	}

	response = call(&fixture, "io.sessd.Lastb",
	                json_pack("{s:i}", "limit", (int)SESSD_DB_MAX_LIMIT), 0);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.MessageTooLarge") == 0);
	json_decref(response);

	fixture_destroy(&fixture);
	return 0;
}

static int
test_optional_parameter_types(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);

	/* ?int/ ?string wrong types must be rejected, not silently defaulted. */
	response = call(&fixture, "io.sessd.LoginConfirmed",
	                json_pack("{s:s,s:s,s:s}", "event_id", "opt-1", "user", "alice",
	                          "timestamp_us", "bad"),
	                0);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.InvalidArgument") == 0);
	json_decref(response);

	response = call(&fixture, "io.sessd.Login",
	                json_pack("{s:s,s:s,s:s}", "event_id", "opt-1a", "user", "alice",
	                          "use_peer_identity", "bad"),
	                0);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.InvalidArgument") == 0);
	json_decref(response);

	response = call(&fixture, "io.sessd.LoginConfirmed",
	                json_pack("{s:s,s:s,s:s}", "event_id", "opt-2", "user", "alice",
	                          "timestamp_us", "now"),
	                0);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.InvalidArgument") == 0);
	json_decref(response);

	/* Explicit null is the same as absent for optional fields; callers that
	 * build parameters from JSON with all keys present must not get a type
	 * error only because a value was null. */
	response = call(
		&fixture, "io.sessd.LoginConfirmed",
		json_pack("{s:s,s:s,s:n}", "event_id", "opt-3", "user", "alice", "timestamp_us"),
		0);
	ASSERT_TRUE(response_error(response) == NULL);
	json_decref(response);

	/* Last/Lastb/LoginFailed/Logout use the same helper, so rejecting a wrong
	 * type once here covers all of them without repeating the test. */
	response = call(&fixture, "io.sessd.Last", json_pack("{s:s}", "since_us", "bad"), 0);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.InvalidArgument") == 0);
	json_decref(response);

	response = call(&fixture, "io.sessd.Lastb", json_pack("{s:b}", "user", 1), 0);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.InvalidArgument") == 0);
	json_decref(response);

	response = call(&fixture, "io.sessd.Logout",
	                json_pack("{s:s,s:s}", "session_id", "x", "logout_us", "bad"), 0);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.InvalidArgument") == 0);
	json_decref(response);

	response = call(&fixture, "io.sessd.LoginFailed",
	                json_pack("{s:s,s:s}", "event_id", "opt-4", "user", "alice"), 0);
	ASSERT_TRUE(response_error(response) == NULL);
	json_decref(response);

	fixture_destroy(&fixture);
	return 0;
}

static int
test_timestamp_range_validation(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;
	int64_t                 now_us = 0;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);
	ASSERT_EQ_INT(sessd_time_now_us(&now_us), 0);

	/* Too far in the past is rejected. */
	response = call(&fixture, "io.sessd.LoginConfirmed",
	                json_pack("{s:s,s:s,s:I}", "event_id", "range-1", "user", "alice",
	                          "timestamp_us",
	                          (json_int_t)(now_us - INT64_C(2) * SESSD_USEC_PER_DAY)),
	                0);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.InvalidArgument") == 0);
	json_decref(response);

	/* Too far in the future is rejected. */
	response = call(&fixture, "io.sessd.LoginConfirmed",
	                json_pack("{s:s,s:s,s:I}", "event_id", "range-2", "user", "alice",
	                          "timestamp_us",
	                          (json_int_t)now_us + INT64_C(120) * SESSD_USEC_PER_SECOND),
	                0);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.InvalidArgument") == 0);
	json_decref(response);

	/* A small future skew is accepted. */
	response = call(&fixture, "io.sessd.LoginConfirmed",
	                json_pack("{s:s,s:s,s:I}", "event_id", "range-3", "user", "alice",
	                          "timestamp_us",
	                          (json_int_t)now_us + INT64_C(10) * SESSD_USEC_PER_SECOND),
	                0);
	ASSERT_TRUE(response_error(response) == NULL);
	json_decref(response);

	/* Logout uses the same window. */
	ASSERT_EQ_INT(insert_event(&fixture, "range-logout", "alice", "pts/0", now_us,
	                           SESSD_EVENT_CONFIRMED),
	              0);
	response = call(&fixture, "io.sessd.Logout",
	                json_pack("{s:s,s:I}", "session_id", "range-logout", "logout_us",
	                          (json_int_t)now_us + INT64_C(120) * SESSD_USEC_PER_SECOND),
	                0);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.InvalidArgument") == 0);
	json_decref(response);

	fixture_destroy(&fixture);
	return 0;
}

static int
test_interface_description_validation(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);

	response = call(&fixture, "org.varlink.service.GetInterfaceDescription", json_object(), 0);
	ASSERT_TRUE(strcmp(response_error(response), "org.varlink.service.InvalidParameter") == 0);
	json_decref(response);

	response = call(&fixture, "org.varlink.service.GetInterfaceDescription",
	                json_pack("{s:s}", "interface", ""), 0);
	ASSERT_TRUE(strcmp(response_error(response), "org.varlink.service.InvalidParameter") == 0);
	json_decref(response);

	response = call(&fixture, "org.varlink.service.GetInterfaceDescription",
	                json_pack("{s:i}", "interface", 42), 0);
	ASSERT_TRUE(strcmp(response_error(response), "org.varlink.service.InvalidParameter") == 0);
	json_decref(response);

	response = call(&fixture, "org.varlink.service.GetInterfaceDescription",
	                json_pack("{s:s}", "interface", "io.sessd"), 0);
	ASSERT_TRUE(response_error(response) == NULL);
	json_decref(response);

	fixture_destroy(&fixture);
	return 0;
}

static int
test_peer_pid_all_write_methods(void)
{
	struct dispatch_fixture fixture;
	json_t                 *response;
	pid_t                   pid = 0;
	int64_t                 ticks = 0;

	ASSERT_EQ_INT(fixture_init(&fixture), 0);

	/* LoginFailed honours use_peer_identity just like LoginConfirmed. */
	response = call(&fixture, "io.sessd.LoginFailed",
	                json_pack("{s:s,s:s,s:b}", "event_id", "peer-failed", "user", "alice",
	                          "use_peer_identity", 1),
	                0);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.PeerIdentityUnavailable") ==
	            0);
	json_decref(response);

	response = call(&fixture, "io.sessd.LoginFailed",
	                json_pack("{s:s,s:s,s:b}", "event_id", "peer-failed-replay", "user",
	                          "alice", "use_peer_identity", 0),
	                0);
	ASSERT_TRUE(response_error(response) == NULL);
	json_decref(response);

	/* use_peer_identity=false stores pid 0 even on replay. */
	response = call(&fixture, "io.sessd.LoginConfirmed",
	                json_pack("{s:s,s:s,s:b}", "event_id", "peer-pending", "user", "alice",
	                          "use_peer_identity", 0),
	                0);
	ASSERT_TRUE(response_error(response) == NULL);
	json_decref(response);
	ASSERT_EQ_INT(find_active_pid(&fixture, "peer-pending", &pid, &ticks), 0);
	ASSERT_EQ_INT((int)pid, 0);

	/* A non-boolean flag is rejected on every write method. */
	response = call(&fixture, "io.sessd.Login",
	                json_pack("{s:s,s:s,s:s}", "event_id", "peer-invalid-login", "user",
	                          "alice", "use_peer_identity", "yes"),
	                0);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.InvalidArgument") == 0);
	json_decref(response);

	fixture_destroy(&fixture);
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_login_happy),
	RUN_TEST(test_login_confirmed_happy),
	RUN_TEST(test_peer_identity_unavailable),
	RUN_TEST(test_peer_pid_resolution),
	RUN_TEST(test_container_views_and_status),
	RUN_TEST(test_login_duplicate_is_idempotent),
	RUN_TEST(test_login_permission_denied),
	RUN_TEST(test_login_validation),
	RUN_TEST(test_login_degraded),
	RUN_TEST(test_confirm_lifecycle),
	RUN_TEST(test_confirm_degraded),
	RUN_TEST(test_logout_by_session_id),
	RUN_TEST(test_logout_without_session_id_rejected),
	RUN_TEST(test_logout_by_login_event_id),
	RUN_TEST(test_logout_validation),
	RUN_TEST(test_who),
	RUN_TEST(test_last_filters_and_limits),
	RUN_TEST(test_lastlog),
	RUN_TEST(test_status_healthy_and_degraded),
	RUN_TEST(test_prune),
	RUN_TEST(test_prune_degraded),
	RUN_TEST(test_lastb),
	RUN_TEST(test_login_failed),
	RUN_TEST(test_dispatch_infrastructure),
	RUN_TEST(test_dispatch_sanitizes_request_text),
	RUN_TEST(test_dispatch_jansson_oom),
	RUN_TEST(test_response_row_limit),
	RUN_TEST(test_response_size_limit),
	RUN_TEST(test_optional_parameter_types),
	RUN_TEST(test_timestamp_range_validation),
	RUN_TEST(test_interface_description_validation),
	RUN_TEST(test_peer_pid_all_write_methods),
};

TEST_MAIN(cases)
