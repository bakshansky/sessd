/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "varlink_dispatch.h"

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <jansson.h>

#include "sessd-version.h"
#include "sessd/common.h"
#include "sessd/db.h"
#include "sessd/live_state.h"
#include "sessd/log.h"
#include "sessd/pid_monitor.h"
#include "sessd/session.h"
#include "sessd/shadow.h"
#include "sessd/util_string.h"
#include "sessd/util_time.h"
#include "sessd/varlink.h"

#include "varlink_idl.h"

const char *
sessd_varlink_interface_description(void)
{
	return (const char *)sessd_io_varlink_idl;
}

const char *
sessd_varlink_service_description(void)
{
	return (const char *)sessd_service_varlink_idl;
}

/**
 * enum optional_state - tell "not given" apart from "given but wrong".
 *
 * Varlink's `?int`/`?string` parameters may be absent, null, or carry a real
 * value, and the two "no value" forms are both legal. wrong_type is kept as a
 * separate state so the handler can answer InvalidArgument instead of quietly
 * treating a incompatible JSON type as an absent parameter.
 */
enum optional_state {
	OPTIONAL_ABSENT = 0,
	OPTIONAL_NULL,
	OPTIONAL_WRONG_TYPE,
	OPTIONAL_VALUE,
};

static enum optional_state
get_optional_int(const json_t *parameters, const char *key, int64_t *out_value)
{
	const json_t *value = json_object_get(parameters, key);

	*out_value = 0;
	if (value == NULL) {
		return OPTIONAL_ABSENT;
	}
	if (json_is_null(value)) {
		return OPTIONAL_NULL;
	}
	if (!json_is_integer(value)) {
		return OPTIONAL_WRONG_TYPE;
	}
	*out_value = (int64_t)json_integer_value(value);
	return OPTIONAL_VALUE;
}

static enum optional_state
get_optional_string(const json_t *parameters, const char *key, const char **out_value)
{
	const json_t *value = json_object_get(parameters, key);

	*out_value = NULL;
	if (value == NULL) {
		return OPTIONAL_ABSENT;
	}
	if (json_is_null(value)) {
		return OPTIONAL_NULL;
	}
	if (!json_is_string(value)) {
		return OPTIONAL_WRONG_TYPE;
	}
	*out_value = json_string_value(value);
	return OPTIONAL_VALUE;
}

/**
 * timestamp_in_range() - reject replay timestamps that are clearly bogus.
 *
 * Bound an explicit timestamp to one day in the past or 60 seconds in the
 * future: a wider window would let a replayed event poison the history, while
 * the small future slack absorbs modest clock skew between PAM and the daemon.
 * Zero is special - it means "use the current clock" and stays accepted for the
 * two-phase paths, which have no trustworthy timestamp of their own.
 */
static bool
timestamp_in_range(int64_t timestamp_us, int64_t now_us)
{
	if (timestamp_us == 0) {
		return true;
	}
	return timestamp_us >= now_us - SESSD_VARLINK_MAX_REPLAY_AGE_US &&
	       timestamp_us <= now_us + SESSD_VARLINK_MAX_CLOCK_SKEW_US;
}

static int
add_string(json_t *object, const char *key, const char *value)
{
	if (object == NULL) {
		return -1;
	}
	return json_object_set_new(object, key, json_string(value == NULL ? "" : value)) == 0 ? 0
	                                                                                      : -1;
}

static int
add_int(json_t *object, const char *key, int64_t value)
{
	if (object == NULL) {
		return -1;
	}
	return json_object_set_new(object, key, json_integer((json_int_t)value)) == 0 ? 0 : -1;
}

static int
add_bool(json_t *object, const char *key, bool value)
{
	if (object == NULL) {
		return -1;
	}
	return json_object_set_new(object, key, json_boolean(value)) == 0 ? 0 : -1;
}

static int
add_array_string(json_t *array, const char *value)
{
	if (array == NULL) {
		return -1;
	}
	return json_array_append_new(array, json_string(value == NULL ? "" : value)) == 0 ? 0 : -1;
}

/**
 * sanitize_json_string() - scrub one inbound string before it reaches a handler.
 *
 * We do this here, at the dispatch boundary, rather than in each handler or in
 * the text clients. The same fields are stored in the database and rendered
 * later by CLI tools, so cleaning them only on output would leave the escapes
 * in the rows and any other reader would still be exposed. C0/DEL bytes are
 * replaced up front, hence a direct Varlink client cannot smuggle terminal
 * escapes through user/tty/host.
 */
/* Sanitize at the front door: if we let a raw escape byte through, someone's
 * terminal will redraw itself into a modern art piece. Still not on my bucket list. */
static int
sanitize_json_string(json_t *parameters, const char *key)
{
	json_t *value = json_object_get(parameters, key);
	char   *copy;
	int     rc;

	if (!json_is_string(value)) {
		return 0;
	}
	copy = sessd_strdup_or_null(json_string_value(value));
	if (copy == NULL) {
		return -ENOMEM;
	}
	sessd_sanitize_text(copy);
	rc = json_string_set(value, copy) == 0 ? 0 : -ENOMEM;
	free(copy);
	return rc;
}

static int
sanitize_parameters(json_t *parameters)
{
	static const char *const keys[] = {
		"user", "tty", "host", "service", "source_ip", "container",
	};

	for (size_t index = 0; index < SESSD_ARRAY_SIZE(keys); ++index) {
		if (sanitize_json_string(parameters, keys[index]) != 0) {
			return -ENOMEM;
		}
	}
	return 0;
}

static const char *
status_name(enum sessd_event_status status)
{
	switch (status) {
	case SESSD_EVENT_PENDING:
		return "pending";
	case SESSD_EVENT_CONFIRMED:
		return "confirmed";
	case SESSD_EVENT_CLOSED:
		return "closed";
	case SESSD_EVENT_ABORTED:
		return "aborted";
	default:
		return "unknown";
	}
}

static const char *
type_name(enum sessd_event_type type)
{
	switch (type) {
	case SESSD_EVENT_LOGIN:
		return "login";
	case SESSD_EVENT_LOGOUT:
		return "logout";
	case SESSD_EVENT_REBOOT:
		return "reboot";
	case SESSD_EVENT_FAILED:
		return "failed";
	default:
		return "unknown";
	}
}

json_t *
sessd_varlink_error(const char *code, const char *detail)
{
	json_t *parameters = json_object();
	json_t *response = json_object();

	if (parameters == NULL || response == NULL) {
		json_decref(parameters);
		json_decref(response);
		return NULL;
	}
	if (add_string(parameters, "detail", detail) != 0 ||
	    add_string(response, "error", code) != 0 ||
	    json_object_set(response, "parameters", parameters) != 0) {
		json_decref(parameters);
		json_decref(response);
		return NULL;
	}
	json_decref(parameters);
	return response;
}

static json_t *
service_error(const char *code, const char *key, const char *value)
{
	json_t *parameters = json_object();
	json_t *response = json_object();

	if (parameters == NULL || response == NULL) {
		json_decref(parameters);
		json_decref(response);
		return NULL;
	}
	if (add_string(parameters, key, value) != 0 || add_string(response, "error", code) != 0 ||
	    json_object_set(response, "parameters", parameters) != 0) {
		json_decref(parameters);
		json_decref(response);
		return NULL;
	}
	json_decref(parameters);
	return response;
}

/**
 * struct session_json_fields - common shape for persisted and live sessions.
 *
 * The two backends disagree on detail - a stored row has a real logout_us and
 * a status/type pair, while a live session is always open and idle-aware - so
 * they are normalized into this struct before serialization. logout_us is
 * always emitted as an integer; logout_known tells whether that value is a
 * real logout timestamp (false for open sessions, where logout_us is 0).
 * Strings are borrowed from the backend and only live for the duration of the
 * call.
 */
struct session_json_fields {
	const char *session_id;
	const char *event_id;
	const char *user;
	const char *tty;
	const char *host;
	const char *service;
	const char *container;
	const char *source;
	int64_t     login_us;
	int64_t     idle_us;
	bool        idle_known;
	int64_t     logout_us;
	bool        logout_known;
	bool        still_logged_in;
	const char *status;
	const char *type;
};

static json_t *
session_to_json(const struct session_json_fields *fields)
{
	json_t *object = json_object();
	bool    ok = object != NULL;

	if (ok) {
		ok = add_string(object, "session_id", fields->session_id) == 0;
	}
	if (ok) {
		ok = add_string(object, "event_id", fields->event_id) == 0;
	}
	if (ok) {
		ok = add_string(object, "user", fields->user) == 0;
	}
	if (ok) {
		ok = add_string(object, "tty", fields->tty) == 0;
	}
	if (ok) {
		ok = add_string(object, "host", fields->host) == 0;
	}
	if (ok) {
		ok = add_string(object, "service", fields->service) == 0;
	}
	if (ok) {
		ok = add_string(object, "container", fields->container) == 0;
	}
	if (ok) {
		ok = add_string(object, "source", fields->source) == 0;
	}
	if (ok) {
		ok = add_int(object, "login_us", fields->login_us) == 0;
	}
	if (ok) {
		ok = add_int(object, "idle_us", fields->idle_us) == 0;
	}
	if (ok) {
		ok = add_bool(object, "idle_known", fields->idle_known) == 0;
	}
	if (ok) {
		ok = add_int(object, "logout_us", fields->logout_us) == 0;
	}
	if (ok) {
		ok = add_bool(object, "logout_known", fields->logout_known) == 0;
	}
	if (ok) {
		ok = add_bool(object, "still_logged_in", fields->still_logged_in) == 0;
	}
	if (ok) {
		ok = add_string(object, "status", fields->status) == 0;
	}
	if (ok) {
		ok = add_string(object, "type", fields->type) == 0;
	}
	if (!ok) {
		json_decref(object);
		return NULL;
	}
	return object;
}

static json_t *
session_json(const struct sessd_session_t *session)
{
	const struct session_json_fields fields = {
		.session_id = session->session_id,
		.event_id = session->event_id,
		.user = session->user,
		.tty = session->tty,
		.host = session->host,
		.service = session->service,
		.container = session->container,
		.source = session->source,
		.login_us = session->login_us,
		.idle_us = 0,
		.idle_known = false,
		.logout_us = session->still_logged_in ? 0 : session->logout_us,
		.logout_known = !session->still_logged_in,
		.still_logged_in = session->still_logged_in,
		.status = status_name(session->status),
		.type = type_name(session->type),
	};

	return session_to_json(&fields);
}

static json_t *
live_session_json(const struct sessd_live_session *session)
{
	bool                             logind = session->source == SESSD_LIVE_SOURCE_LOGIND;
	const struct session_json_fields fields = {
		.session_id = session->session_id,
		.event_id = session->event_id,
		.user = session->user,
		.tty = session->tty,
		.host = session->host,
		.service = session->service,
		.container = session->container,
		.source = logind ? "logind" : "pam",
		.login_us = session->login_us,
		.idle_us = session->idle_us,
		.idle_known = session->idle_known,
		.logout_us = 0,
		.logout_known = false,
		.still_logged_in = true,
		.status = logind ? "active" : "confirmed",
		.type = "login",
	};

	return session_to_json(&fields);
}

static json_t *map_error(int rc);

static json_t *
response_too_large(void)
{
	return sessd_varlink_error("io.sessd.Error.MessageTooLarge",
	                           "response exceeds the row or size limit");
}

/**
 * response_add_row() - append one row while enforcing the response budget.
 *
 * A row-count cap alone is not enough: Jansson builds the whole tree first, so
 * one oversized row can still allocate without bound before json_dumps() ever
 * runs. Measuring with json_dumpb(row, NULL, 0, ...) costs no serialization
 * buffer and lets us stop before the tree reaches SESSD_MAX_RESPONSE_SIZE. Two
 * bytes per row cover the comma and the brackets; envelope overhead is already
 * reserved in SESSD_MAX_RESPONSE_JSON_SIZE. A row is released on every failure
 * path because the caller hands over ownership even when we refuse it.
 *
 * @return 0 on success, -EMSGSIZE when the byte budget is exhausted, -ENOMEM
 *         when Jansson cannot allocate the row or append it.
 */
static int
response_add_row(json_t *array, json_t *row, size_t *used)
{
	const size_t limit = SESSD_MAX_RESPONSE_JSON_SIZE;
	size_t       row_size;

	if (array == NULL || row == NULL) {
		json_decref(row);
		return -ENOMEM;
	}
	row_size = json_dumpb(row, NULL, 0, JSON_COMPACT);
	if (row_size == 0U) {
		json_decref(row);
		return -ENOMEM;
	}
	if (*used > limit - 2U || row_size > limit - 2U - *used) {
		json_decref(row);
		return -EMSGSIZE;
	}
	if (json_array_append(array, row) != 0) {
		json_decref(row);
		return -ENOMEM;
	}
	json_decref(row);
	*used += row_size + 2U;
	return 0;
}

static json_t *
live_sessions_response(struct sessd_live_session *sessions, size_t count)
{
	json_t *parameters = json_object();
	json_t *array = json_array();
	size_t  used = 0;
	int     rc = 0;

	if (parameters == NULL || array == NULL) {
		rc = -ENOMEM;
		goto fail;
	}
	if (count > SESSD_MAX_RESPONSE_ROWS) {
		rc = -EMSGSIZE;
		goto fail;
	}
	for (size_t index = 0; index < count; ++index) {
		rc = response_add_row(array, live_session_json(&sessions[index]), &used);
		if (rc != 0) {
			goto fail;
		}
	}
	if (json_object_set(parameters, "sessions", array) != 0) {
		rc = -ENOMEM;
		goto fail;
	}
	json_decref(array);
	sessd_live_sessions_free(sessions);
	return parameters;

fail:
	sessd_live_sessions_free(sessions);
	json_decref(array);
	json_decref(parameters);
	return rc == -EMSGSIZE ? response_too_large() : map_error(rc);
}

static json_t *
lastlog_json(const struct sessd_lastlog_info_t *entry)
{
	json_t *object = json_object();
	bool    ok = object != NULL;

	if (ok) {
		ok = add_string(object, "user", entry->user) == 0;
	}
	if (ok) {
		ok = add_int(object, "last_login_us", entry->last_login_us) == 0;
	}
	if (ok) {
		ok = add_string(object, "tty", entry->tty) == 0;
	}
	if (ok) {
		ok = add_string(object, "host", entry->host) == 0;
	}
	if (ok) {
		ok = add_string(object, "service", entry->service) == 0;
	}
	if (!ok) {
		json_decref(object);
		return NULL;
	}
	return object;
}

static json_t *
sessions_response(struct sessd_session_t *sessions, size_t count)
{
	json_t *parameters = json_object();
	json_t *array = json_array();
	size_t  used = 0;
	int     rc = 0;

	if (parameters == NULL || array == NULL) {
		rc = -ENOMEM;
		goto fail;
	}
	if (count > SESSD_MAX_RESPONSE_ROWS) {
		rc = -EMSGSIZE;
		goto fail;
	}
	for (size_t index = 0; index < count; ++index) {
		rc = response_add_row(array, session_json(&sessions[index]), &used);
		if (rc != 0) {
			goto fail;
		}
	}
	if (json_object_set(parameters, "sessions", array) != 0) {
		rc = -ENOMEM;
		goto fail;
	}
	json_decref(array);
	sessd_db_sessions_free(sessions);
	return parameters;

fail:
	sessd_db_sessions_free(sessions);
	json_decref(array);
	json_decref(parameters);
	return rc == -EMSGSIZE ? response_too_large() : map_error(rc);
}

static json_t *
lastlogs_response(struct sessd_lastlog_info_t *rows, size_t count)
{
	json_t *parameters = json_object();
	json_t *array = json_array();
	size_t  used = 0;
	int     rc = 0;

	if (parameters == NULL || array == NULL) {
		rc = -ENOMEM;
		goto fail;
	}
	if (count > SESSD_MAX_RESPONSE_ROWS) {
		rc = -EMSGSIZE;
		goto fail;
	}
	for (size_t index = 0; index < count; ++index) {
		rc = response_add_row(array, lastlog_json(&rows[index]), &used);
		if (rc != 0) {
			goto fail;
		}
	}
	if (json_object_set(parameters, "entries", array) != 0) {
		rc = -ENOMEM;
		goto fail;
	}
	json_decref(array);
	sessd_db_lastlogs_free(rows);
	return parameters;

fail:
	sessd_db_lastlogs_free(rows);
	json_decref(array);
	json_decref(parameters);
	return rc == -EMSGSIZE ? response_too_large() : map_error(rc);
}

static json_t *
map_error(int rc)
{
	switch (rc) {
	case -ENOENT:
		return sessd_varlink_error("io.sessd.Error.NotFound", "not found");
	case -EINVAL:
		return sessd_varlink_error("io.sessd.Error.InvalidArgument", "invalid argument");
	case -EIO:
		return sessd_varlink_error("io.sessd.Error.DatabaseUnavailable",
		                           "database unavailable");
	case -ENOMEM:
		return sessd_varlink_error("io.sessd.Error.Internal", "out of memory");
	default:
		return sessd_varlink_error("io.sessd.Error.Internal", "internal error");
	}
}

static json_t *
dispatch_get_info(void)
{
	json_t *parameters = json_object();
	json_t *interfaces = json_array();

	if (parameters == NULL || interfaces == NULL) {
		json_decref(parameters);
		json_decref(interfaces);
		return NULL;
	}
	if (add_array_string(interfaces, "io.sessd") != 0 ||
	    add_array_string(interfaces, "org.varlink.service") != 0 ||
	    add_string(parameters, "vendor", "sessd") != 0 ||
	    add_string(parameters, "product", "sessd") != 0 ||
	    add_string(parameters, "version", SESSD_VERSION_STRING) != 0 ||
	    add_int(parameters, "api_version", SESSD_VARLINK_API_VERSION) != 0 ||
	    add_string(parameters, "url", "https://github.com/bakshansky/sessd") != 0 ||
	    json_object_set(parameters, "interfaces", interfaces) != 0) {
		json_decref(interfaces);
		json_decref(parameters);
		return NULL;
	}
	json_decref(interfaces);
	return parameters;
}

#ifdef HAVE_SHADOW
static void
shadow_record_login_from_db(struct sessd_db *db, struct sessd_shadow *shadow,
                            const char *session_id, const struct sessd_login_request *request)
{
	struct sessd_session_t *rows = NULL;
	size_t                  count = 0;

	if (shadow == NULL || session_id == NULL) {
		return;
	}
	if (sessd_db_session_list_active(db, &rows, &count) == 0) {
		for (size_t index = 0; index < count; ++index) {
			if (strcmp(rows[index].session_id, session_id) == 0) {
				struct sessd_shadow_entry entry = {
					.user = rows[index].user,
					.tty = rows[index].tty,
					.host = rows[index].host,
					.pid = rows[index].pid,
					.timestamp_us = rows[index].login_us,
				};

				(void)sessd_shadow_record_login(shadow, &entry);
				sessd_db_sessions_free(rows);
				return;
			}
		}
		sessd_db_sessions_free(rows);
	}
	if (request != NULL) {
		struct sessd_shadow_entry entry = {
			.user = request->user,
			.tty = request->tty,
			.host = request->host,
			.pid = request->pid,
			.timestamp_us = 0,
		};

		(void)sessd_shadow_record_login(shadow, &entry);
	}
}
#endif

static bool
find_active_session(struct sessd_db *db, const char *session_id, struct sessd_session_t **rows_out,
                    size_t *count_out, size_t *index_out)
{
	struct sessd_session_t *rows = NULL;
	size_t                  count = 0;

	*rows_out = NULL;
	*count_out = 0;
	*index_out = 0;
	if (session_id == NULL || session_id[0] == '\0') {
		return false;
	}
	if (sessd_db_session_list_active(db, &rows, &count) != 0) {
		return false;
	}
	for (size_t index = 0; index < count; ++index) {
		if (strcmp(rows[index].session_id, session_id) == 0) {
			*rows_out = rows;
			*count_out = count;
			*index_out = index;
			return true;
		}
	}
	sessd_db_sessions_free(rows);
	return false;
}

struct dispatch_ctx {
	struct sessd_db              *db;
	struct sessd_session_manager *session;
	struct sessd_live_state      *live_state;
	struct sessd_shadow          *shadow;
	uid_t                         uid;
	pid_t                         peer_pid;
	json_t                       *parameters;
};

static json_t *
dispatch_get_info_handler(struct dispatch_ctx *ctx)
{
	(void)ctx;
	return dispatch_get_info();
}

static json_t *
dispatch_interface_handler(struct dispatch_ctx *ctx)
{
	const char         *name = NULL;
	enum optional_state state = get_optional_string(ctx->parameters, "interface", &name);
	json_t             *result;

	if (state != OPTIONAL_VALUE || name == NULL || name[0] == '\0') {
		return service_error("org.varlink.service.InvalidParameter", "parameter",
		                     "interface");
	}
	result = json_object();
	if (result == NULL) {
		return map_error(-ENOMEM);
	}
	if (strcmp(name, "io.sessd") == 0) {
		if (add_string(result, "description", sessd_varlink_interface_description()) != 0) {
			json_decref(result);
			return map_error(-ENOMEM);
		}
		return result;
	}
	if (strcmp(name, "org.varlink.service") == 0) {
		if (add_string(result, "description", sessd_varlink_service_description()) != 0) {
			json_decref(result);
			return map_error(-ENOMEM);
		}
		return result;
	}
	json_decref(result);
	return service_error("org.varlink.service.InterfaceNotFound", "interface", name);
}

/**
 * apply_peer_pid() - decide whether the request PID comes from SO_PEERCRED.
 *
 * Trusting a client-supplied pid would let any local caller forge the field
 * used for netlink session close, so a live PAM call sets use_peer_pid=true and
 * omits pid: the kernel fills SO_PEERCRED translated into the daemon's PID
 * namespace, which is the host PID when the daemon runs on the host. The replay
 * path sets use_peer_pid=false because the original host PID is gone by then;
 * storing it as 0 is honest even though netlink then cannot close that event.
 * An absent field keeps the client's pid for legacy direct clients and the
 * two-phase Login path, which pass it explicitly.
 *
 * @return 0 on success, -EINVAL when use_peer_pid is present but not a boolean.
 */
static int
apply_peer_pid(struct dispatch_ctx *ctx, struct sessd_login_request *request, const char *method)
{
	json_t *flag = json_object_get(ctx->parameters, "use_peer_pid");

	if (flag == NULL) {
		return 0;
	}
	if (!json_is_boolean(flag)) {
		return -EINVAL;
	}
	if (json_is_false(flag)) {
		request->pid = 0;
		request->pid_start_ticks = 0;
		return 0;
	}
	if (ctx->peer_pid <= 0) {
		request->pid = 0;
		request->pid_start_ticks = 0;
		sessd_log_warn("varlink: %s requested the peer pid, but SO_PEERCRED has none\n",
		               method);
		return 0;
	}
	request->pid = ctx->peer_pid;
	request->pid_start_ticks = 0;
	{
		int rc = sessd_pid_monitor_read_start_ticks(ctx->peer_pid,
		                                            &request->pid_start_ticks);

		if (rc != 0) {
			request->pid_start_ticks = 0;
			sessd_log_warn(
				"varlink: cannot read /proc/%ld/stat for %s peer pid %ld: %s\n",
				(long)ctx->peer_pid, method, (long)ctx->peer_pid, strerror(-rc));
		}
	}
	return 0;
}

static json_t *
login_handler(struct dispatch_ctx *ctx, bool confirmed)
{
	struct sessd_login_request  request = { 0 };
	struct sessd_login_response response;
	json_t                     *result = json_object();
	enum optional_state         state;
	int64_t                     timestamp_us = 0;
	int64_t                     pid_value = 0;
	bool                        has_timestamp = false;
	int64_t                     now_us = 0;
	int                         rc;

	if (result == NULL) {
		return map_error(-ENOMEM);
	}
#ifndef HAVE_SHADOW
	(void)ctx->shadow;
#endif
	request.event_id = json_string_value(json_object_get(ctx->parameters, "event_id"));
	request.user = json_string_value(json_object_get(ctx->parameters, "user"));
	request.tty = json_string_value(json_object_get(ctx->parameters, "tty"));
	request.host = json_string_value(json_object_get(ctx->parameters, "host"));
	request.service = json_string_value(json_object_get(ctx->parameters, "service"));
	request.source_ip = json_string_value(json_object_get(ctx->parameters, "source_ip"));
	request.container = json_string_value(json_object_get(ctx->parameters, "container"));
	request.boot_id = json_string_value(json_object_get(ctx->parameters, "boot_id"));
	if (request.event_id == NULL || request.event_id[0] == '\0' || request.user == NULL ||
	    request.user[0] == '\0') {
		json_decref(result);
		return sessd_varlink_error("io.sessd.Error.InvalidArgument",
		                           "event_id and non-empty user are required");
	}
	state = get_optional_int(ctx->parameters, "pid", &pid_value);
	if (state == OPTIONAL_WRONG_TYPE) {
		json_decref(result);
		return sessd_varlink_error("io.sessd.Error.InvalidArgument",
		                           "pid must be an integer");
	}
	request.pid = state == OPTIONAL_VALUE ? (pid_t)pid_value : 0;
	state = get_optional_int(ctx->parameters, "pid_start_ticks", &request.pid_start_ticks);
	if (state == OPTIONAL_WRONG_TYPE) {
		json_decref(result);
		return sessd_varlink_error("io.sessd.Error.InvalidArgument",
		                           "pid_start_ticks must be an integer");
	}
	if (apply_peer_pid(ctx, &request, confirmed ? "LoginConfirmed" : "Login") != 0) {
		json_decref(result);
		return sessd_varlink_error("io.sessd.Error.InvalidArgument",
		                           "use_peer_pid must be a boolean");
	}
	if (confirmed) {
		state = get_optional_int(ctx->parameters, "timestamp_us", &timestamp_us);
		if (state == OPTIONAL_WRONG_TYPE) {
			json_decref(result);
			return sessd_varlink_error("io.sessd.Error.InvalidArgument",
			                           "timestamp_us must be an integer");
		}
		has_timestamp = state == OPTIONAL_VALUE && timestamp_us != 0;
		if (has_timestamp && sessd_time_now_us(&now_us) != 0) {
			json_decref(result);
			return map_error(-EIO);
		}
		if (has_timestamp && !timestamp_in_range(timestamp_us, now_us)) {
			json_decref(result);
			return sessd_varlink_error("io.sessd.Error.InvalidArgument",
			                           "timestamp_us outside the allowed range");
		}
	}

	if (confirmed && has_timestamp) {
		rc = sessd_session_login_confirmed_at(ctx->session, &request, timestamp_us,
		                                      &response);
	} else if (confirmed) {
		rc = sessd_session_login_confirmed(ctx->session, &request, &response);
	} else {
		rc = sessd_session_login(ctx->session, &request, &response);
	}
	if (rc != 0) {
		json_decref(result);
		return map_error(rc);
	}
#ifdef HAVE_SHADOW
	if (confirmed && !response.existing) {
		shadow_record_login_from_db(ctx->session->db, ctx->shadow, response.session_id,
		                            &request);
	}
#endif
	if (add_string(result, "session_id", response.session_id) != 0 ||
	    add_string(result, "status", status_name(response.status)) != 0 ||
	    add_bool(result, "existing", response.existing) != 0) {
		json_decref(result);
		return map_error(-ENOMEM);
	}
	return result;
}

static json_t *
dispatch_login_handler(struct dispatch_ctx *ctx)
{
	return login_handler(ctx, false);
}

static json_t *
dispatch_login_confirmed_handler(struct dispatch_ctx *ctx)
{
	return login_handler(ctx, true);
}

static json_t *
dispatch_login_failed_handler(struct dispatch_ctx *ctx)
{
	struct sessd_login_request  request = { 0 };
	struct sessd_login_response response;
	json_t                     *result = json_object();
	enum optional_state         state;
	int64_t                     timestamp_us = 0;
	int64_t                     pid_value = 0;
	int64_t                     now_us = 0;
	int                         rc;

	if (result == NULL) {
		return map_error(-ENOMEM);
	}
	request.event_id = json_string_value(json_object_get(ctx->parameters, "event_id"));
	request.user = json_string_value(json_object_get(ctx->parameters, "user"));
	request.tty = json_string_value(json_object_get(ctx->parameters, "tty"));
	request.host = json_string_value(json_object_get(ctx->parameters, "host"));
	request.service = json_string_value(json_object_get(ctx->parameters, "service"));
	request.source_ip = json_string_value(json_object_get(ctx->parameters, "source_ip"));
	request.container = json_string_value(json_object_get(ctx->parameters, "container"));
	request.boot_id = json_string_value(json_object_get(ctx->parameters, "boot_id"));
	state = get_optional_int(ctx->parameters, "pid", &pid_value);
	if (state == OPTIONAL_WRONG_TYPE) {
		json_decref(result);
		return sessd_varlink_error("io.sessd.Error.InvalidArgument",
		                           "pid must be an integer");
	}
	request.pid = state == OPTIONAL_VALUE ? (pid_t)pid_value : 0;
	state = get_optional_int(ctx->parameters, "pid_start_ticks", &request.pid_start_ticks);
	if (state == OPTIONAL_WRONG_TYPE) {
		json_decref(result);
		return sessd_varlink_error("io.sessd.Error.InvalidArgument",
		                           "pid_start_ticks must be an integer");
	}
	if (apply_peer_pid(ctx, &request, "LoginFailed") != 0) {
		json_decref(result);
		return sessd_varlink_error("io.sessd.Error.InvalidArgument",
		                           "use_peer_pid must be a boolean");
	}
	if (request.event_id == NULL || request.event_id[0] == '\0' || request.user == NULL ||
	    request.user[0] == '\0') {
		json_decref(result);
		return sessd_varlink_error("io.sessd.Error.InvalidArgument",
		                           "event_id and non-empty user are required");
	}
	state = get_optional_int(ctx->parameters, "timestamp_us", &timestamp_us);
	if (state == OPTIONAL_WRONG_TYPE) {
		json_decref(result);
		return sessd_varlink_error("io.sessd.Error.InvalidArgument",
		                           "timestamp_us must be an integer");
	}
	if (state == OPTIONAL_VALUE && timestamp_us != 0) {
		if (sessd_time_now_us(&now_us) != 0) {
			json_decref(result);
			return map_error(-EIO);
		}
		if (!timestamp_in_range(timestamp_us, now_us)) {
			json_decref(result);
			return sessd_varlink_error("io.sessd.Error.InvalidArgument",
			                           "timestamp_us outside the allowed range");
		}
	}
	if (timestamp_us == 0 && sessd_time_now_us(&timestamp_us) != 0) {
		json_decref(result);
		return map_error(-EIO);
	}
	rc = sessd_session_login_failed(ctx->session, &request, timestamp_us, &response);
	if (rc != 0) {
		json_decref(result);
		return map_error(rc);
	}
#ifdef HAVE_SHADOW
	if (!response.existing && ctx->shadow != NULL) {
		struct sessd_shadow_entry entry = {
			.user = request.user,
			.tty = request.tty,
			.host = request.host,
			.pid = request.pid,
			.timestamp_us = timestamp_us,
		};

		(void)sessd_shadow_record_failed(ctx->shadow, &entry);
	}
#else
	(void)ctx->shadow;
#endif
	if (add_string(result, "session_id", response.session_id) != 0 ||
	    add_bool(result, "existing", response.existing) != 0) {
		json_decref(result);
		return map_error(-ENOMEM);
	}
	return result;
}

static json_t *
dispatch_confirm_handler(struct dispatch_ctx *ctx)
{
	const char *session_id = json_string_value(json_object_get(ctx->parameters, "session_id"));
	struct sessd_event_lookup_t lookup;
	bool                        already_confirmed;
	int                         rc;

	if (session_id == NULL) {
		return sessd_varlink_error("io.sessd.Error.InvalidArgument",
		                           "session_id is required");
	}
	already_confirmed =
		sessd_db_event_find_by_session_id(ctx->session->db, session_id, &lookup) == 0 &&
		lookup.status == SESSD_EVENT_CONFIRMED;
	rc = sessd_session_confirm(ctx->session, session_id);
#ifdef HAVE_SHADOW
	if (rc == 0 && !already_confirmed) {
		shadow_record_login_from_db(ctx->session->db, ctx->shadow, session_id, NULL);
	}
#else
	(void)already_confirmed;
#endif
	if (rc != 0) {
		return map_error(rc);
	}
	{
		json_t *result = json_object();

		return result == NULL ? map_error(-ENOMEM) : result;
	}
}

static json_t *
dispatch_logout_handler(struct dispatch_ctx *ctx)
{
	const char             *session_id = NULL;
	const char             *event_id = NULL;
	enum optional_state     state;
	int64_t                 logout_us = 0;
	int64_t                 now_us = 0;
	char                    resolved_id[SESSD_UUID_STR_LEN];
	struct sessd_session_t *rows = NULL;
	size_t                  count = 0;
	size_t                  index = 0;
	bool                    found = false;
	int                     rc;

	state = get_optional_string(ctx->parameters, "session_id", &session_id);
	if (state == OPTIONAL_WRONG_TYPE) {
		return sessd_varlink_error("io.sessd.Error.InvalidArgument",
		                           "session_id must be a string");
	}
	state = get_optional_string(ctx->parameters, "event_id", &event_id);
	if (state == OPTIONAL_WRONG_TYPE) {
		return sessd_varlink_error("io.sessd.Error.InvalidArgument",
		                           "event_id must be a string");
	}
	state = get_optional_int(ctx->parameters, "logout_us", &logout_us);
	if (state == OPTIONAL_WRONG_TYPE) {
		return sessd_varlink_error("io.sessd.Error.InvalidArgument",
		                           "logout_us must be an integer");
	}
	if (state == OPTIONAL_VALUE && logout_us != 0) {
		if (sessd_time_now_us(&now_us) != 0) {
			return map_error(-EIO);
		}
		if (!timestamp_in_range(logout_us, now_us)) {
			return sessd_varlink_error("io.sessd.Error.InvalidArgument",
			                           "logout_us outside the allowed range");
		}
	}
	{
		bool has_session = session_id != NULL && session_id[0] != '\0';
		bool has_event = event_id != NULL && event_id[0] != '\0';

		if (has_session == has_event) {
			return sessd_varlink_error(
				"io.sessd.Error.InvalidArgument",
				"exactly one of session_id or event_id is required");
		}
		if (!has_session) {
			struct sessd_event_lookup_t lookup;

			rc = sessd_db_event_find_by_event_id(ctx->session->db, event_id, &lookup);
			if (rc != 0) {
				return map_error(rc);
			}
			if (sessd_strlcpy(resolved_id, sizeof(resolved_id), lookup.session_id) !=
			    0) {
				return map_error(-EINVAL);
			}
			session_id = resolved_id;
		}
	}
	if (ctx->shadow != NULL) {
		found = find_active_session(ctx->session->db, session_id, &rows, &count, &index);
	}
	rc = sessd_session_logout(ctx->session, session_id, logout_us);
	if (rc == 0 && ctx->shadow != NULL && found) {
		struct sessd_shadow_entry entry = {
			.user = rows[index].user,
			.tty = rows[index].tty,
			.host = rows[index].host,
			.pid = rows[index].pid,
			.timestamp_us = logout_us,
		};

		(void)sessd_shadow_record_logout(ctx->shadow, &entry);
	}
	sessd_db_sessions_free(rows);
	if (rc != 0) {
		return map_error(rc);
	}
	{
		json_t *result = json_object();

		return result == NULL ? map_error(-ENOMEM) : result;
	}
}

static json_t *
dispatch_who_handler(struct dispatch_ctx *ctx)
{
	struct sessd_live_session *rows = NULL;
	size_t                     count = 0;
	int rc = sessd_live_state_list_active(ctx->live_state, &rows, &count);

	if (rc != 0) {
		return map_error(rc);
	}
	return live_sessions_response(rows, count);
}

static json_t *
dispatch_last_handler(struct dispatch_ctx *ctx)
{
	const char                 *user = NULL;
	enum optional_state         state;
	int64_t                     limit = 0;
	struct sessd_session_filter filter = { 0 };
	struct sessd_session_t     *rows = NULL;
	size_t                      count = 0;
	int                         rc;

	state = get_optional_string(ctx->parameters, "user", &user);
	if (state == OPTIONAL_WRONG_TYPE) {
		return sessd_varlink_error("io.sessd.Error.InvalidArgument",
		                           "user must be a string");
	}
	filter.user = state == OPTIONAL_VALUE ? user : NULL;
	state = get_optional_int(ctx->parameters, "since_us", &filter.since_us);
	if (state == OPTIONAL_WRONG_TYPE) {
		return sessd_varlink_error("io.sessd.Error.InvalidArgument",
		                           "since_us must be an integer");
	}
	filter.has_since = state == OPTIONAL_VALUE;
	state = get_optional_int(ctx->parameters, "until_us", &filter.until_us);
	if (state == OPTIONAL_WRONG_TYPE) {
		return sessd_varlink_error("io.sessd.Error.InvalidArgument",
		                           "until_us must be an integer");
	}
	filter.has_until = state == OPTIONAL_VALUE;
	state = get_optional_int(ctx->parameters, "limit", &limit);
	if (state == OPTIONAL_WRONG_TYPE) {
		return sessd_varlink_error("io.sessd.Error.InvalidArgument",
		                           "limit must be an integer");
	}
	if (state == OPTIONAL_VALUE && limit > 0 && (uint64_t)limit <= (uint64_t)SIZE_MAX) {
		filter.limit = (size_t)limit;
	}
	rc = sessd_db_session_list(ctx->db, &filter, &rows, &count);
	if (rc != 0) {
		return map_error(rc);
	}
	return sessions_response(rows, count);
}

static json_t *
dispatch_lastlog_handler(struct dispatch_ctx *ctx)
{
	const char                  *user = NULL;
	enum optional_state          state = get_optional_string(ctx->parameters, "user", &user);
	struct sessd_lastlog_info_t *rows = NULL;
	size_t                       count = 0;
	int                          rc;

	if (state == OPTIONAL_WRONG_TYPE) {
		return sessd_varlink_error("io.sessd.Error.InvalidArgument",
		                           "user must be a string");
	}
	rc = sessd_db_lastlog_list(ctx->db, state == OPTIONAL_VALUE ? user : NULL, &rows, &count);

	if (rc != 0) {
		return map_error(rc);
	}
	return lastlogs_response(rows, count);
}

static json_t *
dispatch_status_handler(struct dispatch_ctx *ctx)
{
	json_t                        *result = json_object();
	struct sessd_live_state_status live_status;
	int                            schema_version = sessd_db_schema_version(ctx->db);
	int                            rc;
	int64_t                        now_ms = 0;

	if (result == NULL) {
		return map_error(-ENOMEM);
	}
	if (sessd_time_now_ms(&now_ms) != 0) {
		now_ms = 0;
	}
	if (ctx->session->db_health_checked_ms == 0 ||
	    (now_ms != 0 && now_ms - ctx->session->db_health_checked_ms >= INT64_C(5000))) {
		char message[256];
		int  check = sessd_db_quick_check_limited(ctx->db, 1, 50, message, sizeof(message));

		sessd_session_note_quick_check_result(ctx->session, check, "Status");
		if (now_ms != 0) {
			ctx->session->db_health_checked_ms = now_ms;
		}
	}
	rc = sessd_live_state_status(ctx->live_state, &live_status);
	if (rc != 0) {
		if (!ctx->session->db_degraded) {
			json_decref(result);
			return map_error(rc);
		}
		live_status = (struct sessd_live_state_status){ 0 };
		live_status.mode = sessd_live_state_mode(ctx->live_state);
		live_status.logind_healthy = false;
	}
	if (add_bool(result, "healthy", ctx->session->db_ok && !ctx->session->db_degraded) != 0 ||
	    add_bool(result, "db_ok", ctx->session->db_ok) != 0 ||
	    add_bool(result, "db_degraded", ctx->session->db_degraded) != 0 ||
	    add_string(result, "db_degraded_reason",
	               sessd_db_degraded_reason_name(ctx->session->db_degraded_reason)) != 0 ||
	    add_string(result, "version", SESSD_VERSION_STRING) != 0 ||
	    add_int(result, "schema_version", schema_version) != 0 ||
	    add_string(result, "live_state_mode", live_status.mode) != 0 ||
	    add_bool(result, "logind_healthy", live_status.logind_healthy) != 0 ||
	    add_int(result, "active_sessions_pam", (int64_t)live_status.active_sessions_pam) != 0 ||
	    add_int(result, "active_sessions_logind",
	            (int64_t)live_status.active_sessions_logind) != 0 ||
	    add_int(result, "active_sessions_container",
	            (int64_t)live_status.active_sessions_container) != 0) {
		json_decref(result);
		return map_error(-ENOMEM);
	}
	return result;
}

static json_t *
dispatch_prune_handler(struct dispatch_ctx *ctx)
{
	int64_t             before_us = 0;
	enum optional_state state;
	int64_t             deleted = 0;
	int                 rc;
	json_t             *result;

	if (ctx->session->db_degraded) {
		return map_error(-EIO);
	}
	state = get_optional_int(ctx->parameters, "before_timestamp_us", &before_us);
	if (state != OPTIONAL_VALUE) {
		return sessd_varlink_error("io.sessd.Error.InvalidArgument",
		                           "before_timestamp_us is required");
	}
	rc = sessd_db_prune_before(ctx->db, before_us, &deleted);
	if (rc != 0) {
		return map_error(rc);
	}
	result = json_object();
	if (result == NULL || add_int(result, "deleted_count", deleted) != 0) {
		json_decref(result);
		return map_error(-ENOMEM);
	}
	return result;
}

static json_t *
failed_json(const struct sessd_failed_t *entry)
{
	json_t *object = json_object();
	bool    ok = object != NULL;

	if (ok) {
		ok = add_string(object, "event_id", entry->event_id) == 0;
	}
	if (ok) {
		ok = add_string(object, "user", entry->user) == 0;
	}
	if (ok) {
		ok = add_string(object, "tty", entry->tty) == 0;
	}
	if (ok) {
		ok = add_string(object, "host", entry->host) == 0;
	}
	if (ok) {
		ok = add_string(object, "service", entry->service) == 0;
	}
	if (ok) {
		ok = add_int(object, "timestamp_us", entry->timestamp_us) == 0;
	}
	if (!ok) {
		json_decref(object);
		return NULL;
	}
	return object;
}

static json_t *
dispatch_lastb_handler(struct dispatch_ctx *ctx)
{
	const char                 *user = NULL;
	enum optional_state         state;
	int64_t                     limit = 0;
	struct sessd_session_filter filter = { 0 };
	struct sessd_failed_t      *rows = NULL;
	size_t                      count = 0;
	json_t                     *array;
	json_t                     *parameters;
	size_t                      used = 0;
	int                         rc;

	state = get_optional_string(ctx->parameters, "user", &user);
	if (state == OPTIONAL_WRONG_TYPE) {
		return sessd_varlink_error("io.sessd.Error.InvalidArgument",
		                           "user must be a string");
	}
	filter.user = state == OPTIONAL_VALUE ? user : NULL;
	state = get_optional_int(ctx->parameters, "since_us", &filter.since_us);
	if (state == OPTIONAL_WRONG_TYPE) {
		return sessd_varlink_error("io.sessd.Error.InvalidArgument",
		                           "since_us must be an integer");
	}
	filter.has_since = state == OPTIONAL_VALUE;
	state = get_optional_int(ctx->parameters, "until_us", &filter.until_us);
	if (state == OPTIONAL_WRONG_TYPE) {
		return sessd_varlink_error("io.sessd.Error.InvalidArgument",
		                           "until_us must be an integer");
	}
	filter.has_until = state == OPTIONAL_VALUE;
	state = get_optional_int(ctx->parameters, "limit", &limit);
	if (state == OPTIONAL_WRONG_TYPE) {
		return sessd_varlink_error("io.sessd.Error.InvalidArgument",
		                           "limit must be an integer");
	}
	if (state == OPTIONAL_VALUE && limit > 0 && (uint64_t)limit <= (uint64_t)SIZE_MAX) {
		filter.limit = (size_t)limit;
	}
	rc = sessd_db_failed_list(ctx->db, &filter, &rows, &count);
	if (rc != 0) {
		return map_error(rc);
	}
	array = json_array();
	parameters = json_object();
	if (array == NULL || parameters == NULL) {
		rc = -ENOMEM;
		goto fail;
	}
	if (count > SESSD_MAX_RESPONSE_ROWS) {
		rc = -EMSGSIZE;
		goto fail;
	}
	for (size_t index = 0; index < count; ++index) {
		rc = response_add_row(array, failed_json(&rows[index]), &used);
		if (rc != 0) {
			goto fail;
		}
	}
	if (json_object_set(parameters, "entries", array) != 0) {
		rc = -ENOMEM;
		goto fail;
	}
	json_decref(array);
	sessd_db_faileds_free(rows);
	return parameters;

fail:
	sessd_db_faileds_free(rows);
	json_decref(array);
	json_decref(parameters);
	return rc == -EMSGSIZE ? response_too_large() : map_error(rc);
}

struct method_entry {
	const char *name;
	json_t *(*handler)(struct dispatch_ctx *ctx);
	bool root_only;
};

static const char *
structured_event_name(const char *method)
{
	if (strcmp(method, "io.sessd.Login") == 0) {
		return "login";
	}
	if (strcmp(method, "io.sessd.LoginConfirmed") == 0) {
		return "login_confirmed";
	}
	if (strcmp(method, "io.sessd.LoginFailed") == 0) {
		return "login_failed";
	}
	if (strcmp(method, "io.sessd.Logout") == 0) {
		return "logout";
	}
	if (strcmp(method, "io.sessd.Prune") == 0) {
		return "prune";
	}
	return NULL;
}

static void
log_dispatch_event(const char *method, json_t *parameters, json_t *response, pid_t peer_pid)
{
	const char *event = structured_event_name(method);
	const char *user;
	const char *result = "ok";
	json_t     *error;
	json_t     *request_pid;
	pid_t       pid;
	int         priority = LOG_INFO;

	if (event == NULL) {
		return;
	}
	user = json_string_value(json_object_get(parameters, "user"));
	request_pid = json_object_get(parameters, "pid");
	pid = json_is_integer(request_pid) ? (pid_t)json_integer_value(request_pid) : peer_pid;
	error = response == NULL ? NULL : json_object_get(response, "error");
	if (response == NULL) {
		result = "internal_error";
		priority = LOG_ERR;
	} else if (json_is_string(error)) {
		result = json_string_value(error);
		priority = LOG_ERR;
	} else {
		json_t *existing =
			json_object_get(json_object_get(response, "parameters"), "existing");

		if (json_is_true(existing)) {
			result = "existing";
		}
	}
	sessd_log_structured_json(priority, event, user, pid, result);
	if (response == NULL || json_is_string(error) || strcmp(event, "login_failed") == 0) {
		sessd_log_audit(SESSD_AUDIT_ERROR, event, user, pid);
	} else if (strcmp(event, "login_confirmed") == 0) {
		sessd_log_audit(SESSD_AUDIT_LOGIN, event, user, pid);
	} else if (strcmp(event, "logout") == 0) {
		sessd_log_audit(SESSD_AUDIT_ACCOUNT, event, user, pid);
	}
}

static const struct method_entry methods[] = {
	{ "org.varlink.service.GetInfo", dispatch_get_info_handler, false },
	{ "org.varlink.service.GetInterfaceDescription", dispatch_interface_handler, false },
	{ "io.sessd.Login", dispatch_login_handler, true },
	{ "io.sessd.LoginConfirmed", dispatch_login_confirmed_handler, true },
	{ "io.sessd.LoginFailed", dispatch_login_failed_handler, true },
	{ "io.sessd.Confirm", dispatch_confirm_handler, true },
	{ "io.sessd.Logout", dispatch_logout_handler, true },
	{ "io.sessd.Who", dispatch_who_handler, false },
	{ "io.sessd.Last", dispatch_last_handler, false },
	{ "io.sessd.Lastlog", dispatch_lastlog_handler, false },
	{ "io.sessd.Status", dispatch_status_handler, false },
	{ "io.sessd.Prune", dispatch_prune_handler, true },
	{ "io.sessd.Lastb", dispatch_lastb_handler, true },
};

json_t *
sessd_varlink_dispatch(struct sessd_db *db, struct sessd_session_manager *session,
                       struct sessd_live_state *live_state, struct sessd_shadow *shadow, uid_t uid,
                       pid_t peer_pid, json_t *request)
{
	struct dispatch_ctx ctx = {
		.db = db,
		.session = session,
		.live_state = live_state,
		.shadow = shadow,
		.uid = uid,
		.peer_pid = peer_pid,
		.parameters = NULL,
	};
	const char *method;

	if (!json_is_object(request)) {
		return sessd_varlink_error("io.sessd.Error.InvalidArgument",
		                           "request must be an object");
	}
	method = json_string_value(json_object_get(request, "method"));
	if (method == NULL) {
		return sessd_varlink_error("io.sessd.Error.InvalidArgument", "method is required");
	}
	ctx.parameters = json_object_get(request, "parameters");
	if (ctx.parameters == NULL || !json_is_object(ctx.parameters)) {
		json_t *parameters = json_object();

		if (parameters == NULL) {
			return map_error(-ENOMEM);
		}
		if (json_object_set(request, "parameters", parameters) != 0) {
			json_decref(parameters);
			return map_error(-ENOMEM);
		}
		json_decref(parameters);
		ctx.parameters = json_object_get(request, "parameters");
	}
	if (sanitize_parameters(ctx.parameters) != 0) {
		return map_error(-ENOMEM);
	}
	for (size_t index = 0; index < SESSD_ARRAY_SIZE(methods); ++index) {
		json_t *response;

		if (strcmp(method, methods[index].name) != 0) {
			continue;
		}
		if (methods[index].root_only && uid != 0) {
			sessd_log_security(LOG_WARNING, "permission denied: uid=%u method=%s\n",
			                   (unsigned int)uid, method);
			return sessd_varlink_error("io.sessd.Error.PermissionDenied",
			                           "method requires root");
		}
		response = methods[index].handler(&ctx);
		log_dispatch_event(method, ctx.parameters, response, ctx.peer_pid);
		return response == NULL ? map_error(-ENOMEM) : response;
	}
	return sessd_varlink_error("io.sessd.Error.UnknownMethod", "unknown method");
}
