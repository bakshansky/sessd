/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "client_common.h"

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sessd-version.h"
#include "sessd/common.h"
#include "sessd/util_string.h"
#include "sessd/util_uuid.h"
#include "sessd/util_wtmp.h"

#define SESSD_LAST2_DEFAULT_LIMIT 10U
#define SESSD_LAST2_MAX_LIMIT 1000U

static const char *program_name = "last2";

struct last2_options {
	struct sessd_client_command_line cli;
	int64_t                          since_us;
	int64_t                          until_us;
	bool                             has_since;
	bool                             has_until;
};

static void
usage(FILE *stream)
{
	sessd_client_printf(
		stream,
		"Usage: last2 [options]\n"
		"\n"
		"Show session history from the sessd daemon or a legacy wtmp file.\n"
		"\n"
		"  -u, --user USER       only sessions for USER\n"
		"  -n, --limit N         show at most N sessions (0 prints nothing)\n"
		"      --since WHEN      lower bound (YYYY-MM-DD[THH:MM:SS] or @epoch)\n"
		"      --until WHEN      upper bound (YYYY-MM-DD[THH:MM:SS] or @epoch)\n"
		"  -f, --file FILE       read a legacy 384-byte wtmp file (offline)\n"
		"      --socket PATH     daemon socket (default " SESSD_CLIENT_DEFAULT_SOCKET ")\n"
		"      --json            machine-readable output\n"
		"      --help            show this help\n"
		"      --version         show the version\n");
}

static const struct sessd_client_parse_spec parser_spec = {
	.program_name = "last2",
	.print_usage = usage,
	.allow_user = true,
	.allow_limit = true,
	.allow_bounds = true,
	.allow_file = true,
};

static int
runtime_error(const char *socket_path, int rc, const char *detail)
{
	if (rc == -EIO) {
		sessd_client_printf(stderr, "%s: daemon error: %s\n", program_name,
		                    detail == NULL ? "unknown error" : detail);
	} else {
		sessd_client_printf(stderr, "%s: cannot query %s: %s\n", program_name, socket_path,
		                    strerror(rc < 0 ? -rc : rc));
	}
	return 1;
}

static int
invalid_bound_error(const char *flag, const char *value)
{
	char message[512];

	(void)snprintf(message, sizeof(message),
	               "invalid %s value '%s' (use YYYY-MM-DD[THH:MM:SS] or @epoch; try --help)",
	               flag, value);
	return sessd_client_usage_error(&parser_spec, message);
}

static bool
resolve_bounds(struct last2_options *options, int *exit_code)
{
	if (options->cli.since_text != NULL) {
		if (sessd_client_parse_timestamp(options->cli.since_text, &options->since_us) !=
		    0) {
			*exit_code = invalid_bound_error("--since", options->cli.since_text);
			return false;
		}
		options->has_since = true;
	}
	if (options->cli.until_text != NULL) {
		if (sessd_client_parse_timestamp(options->cli.until_text, &options->until_us) !=
		    0) {
			*exit_code = invalid_bound_error("--until", options->cli.until_text);
			return false;
		}
		if (sessd_client_until_is_date_only(options->cli.until_text)) {
			options->until_us += INT64_C(86400000000) - 1;
		}
		options->has_until = true;
	}
	return true;
}

static bool
parse_args(int argc, char **argv, struct last2_options *options, int *exit_code)
{
	if (sessd_client_parse_args(argc, argv, &parser_spec, &options->cli, exit_code) ==
	    SESSD_CLIENT_PARSE_EXIT) {
		return false;
	}
	return resolve_bounds(options, exit_code);
}

static json_t *
build_parameters(const struct last2_options *options)
{
	json_t *parameters = json_object();

	if (parameters == NULL) {
		return NULL;
	}
	if (options->cli.user != NULL) {
		(void)json_object_set_new(parameters, "user", json_string(options->cli.user));
	}
	if (options->cli.limit > 0U) {
		(void)json_object_set_new(parameters, "limit",
		                          json_integer((json_int_t)options->cli.limit));
	}
	if (options->has_since) {
		(void)json_object_set_new(parameters, "since_us", json_integer(options->since_us));
	}
	if (options->has_until) {
		(void)json_object_set_new(parameters, "until_us", json_integer(options->until_us));
	}
	return parameters;
}

static int
load_sessions(const struct last2_options *options, json_t **out_response, char **out_error)
{
	json_t *parameters = build_parameters(options);
	json_t *response = NULL;
	json_t *sessions;
	int     rc;

	if (parameters == NULL) {
		return -ENOMEM;
	}
	rc = sessd_client_request(options->cli.socket_path, "io.sessd.Last", parameters, &response,
	                          out_error);
	json_decref(parameters);
	if (rc != 0) {
		return rc;
	}
	sessions = json_object_get(json_object_get(response, "parameters"), "sessions");
	if (!json_is_array(sessions)) {
		json_decref(response);
		return -EPROTO;
	}
	*out_response = response;
	return 0;
}

static void
print_one_session(json_t *session)
{
	const char *user = sessd_client_json_string(session, "user");
	const char *tty = sessd_client_json_string(session, "tty");
	const char *host = sessd_client_json_string(session, "host");
	const char *container = sessd_client_json_string(session, "container");
	int64_t     login_us = sessd_client_json_int(session, "login_us");
	int64_t     logout_us = sessd_client_json_int(session, "logout_us");
	bool        logout_known = sessd_client_json_bool(session, "logout_known");
	bool        still_logged_in = sessd_client_json_bool(session, "still_logged_in");
	char        display[SESSD_MAX_USER_LEN + SESSD_MAX_CONTAINER_LEN + 32U];
	char        safe_tty[SESSD_MAX_TTY_LEN + 1U];
	char        safe_host[SESSD_MAX_HOST_LEN + 1U];
	char        login[32];
	char        duration[32];

	/* wtmp records are not trusted input: a user field can carry terminal
	 * escape sequences. Scrub them before printing, or a crafted record can
	 * rewrite the terminal of whoever runs last2. */
	sessd_copy_truncate(safe_tty, sizeof(safe_tty), tty);
	sessd_copy_truncate(safe_host, sizeof(safe_host), host);
	sessd_sanitize_text(safe_tty);
	sessd_sanitize_text(safe_host);
	sessd_client_format_user(user, container, display, sizeof(display));
	sessd_sanitize_text(display);
	sessd_client_format_time(login_us, false, login, sizeof(login));
	if (logout_known) {
		sessd_client_format_duration(logout_us - login_us, duration, sizeof(duration));
	} else if (still_logged_in) {
		sessd_copy_truncate(duration, sizeof(duration), "still logged in");
	} else {
		sessd_copy_truncate(duration, sizeof(duration), "?");
	}
	sessd_client_printf(stdout, "%-8s %-12s %-20s %-16s %s\n", display,
	                    safe_tty[0] == '\0' ? "-" : safe_tty,
	                    safe_host[0] == '\0' ? "-" : safe_host, login, duration);
}

static int
print_sessions(const struct last2_options *options, json_t *response)
{
	json_t *parameters = json_object_get(response, "parameters");
	json_t *sessions = json_object_get(parameters, "sessions");

	if (options->cli.json) {
		return sessd_client_print_json(parameters);
	}
	sessd_client_printf(stdout, "%-8s %-12s %-20s %-16s %s\n", "USER", "TTY", "FROM", "LOGIN@",
	                    "DURATION");
	for (size_t index = 0; index < json_array_size(sessions); ++index) {
		print_one_session(json_array_get(sessions, index));
	}
	return ferror(stdout) != 0 ? -EIO : 0;
}

static void
offline_warning(void *userdata, const struct sessd_wtmp_warning *warning)
{
	char text[SESSD_MAX_PATH_LEN + 256U];

	(void)userdata;
	sessd_wtmp_warning_format(warning, text, sizeof(text));
	sessd_client_printf(stderr, "%s: %s\n", program_name, text);
}

static int
session_newest_first(const void *left_pointer, const void *right_pointer)
{
	const struct sessd_wtmp_session *left = left_pointer;
	const struct sessd_wtmp_session *right = right_pointer;

	if (left->login_us != right->login_us) {
		return left->login_us > right->login_us ? -1 : 1;
	}
	if (left->sequence != right->sequence) {
		return left->sequence > right->sequence ? -1 : 1;
	}
	return 0;
}

static bool
offline_matches(const struct last2_options *options, const struct sessd_wtmp_session *session)
{
	if (options->cli.user != NULL && strcmp(options->cli.user, session->user) != 0) {
		return false;
	}
	if (options->has_since && session->login_us < options->since_us) {
		return false;
	}
	if (options->has_until && session->login_us > options->until_us) {
		return false;
	}
	return true;
}

static int
add_json_field(json_t *object, const char *key, json_t *value)
{
	if (value == NULL) {
		return -ENOMEM;
	}
	/* jansson steals 'value' even if the insert fails, so the caller must
	 * not decref it afterwards (that would double-free). */
	return json_object_set_new(object, key, value) == 0 ? 0 : -ENOMEM;
}

static int
offline_add_session(json_t *array, const struct sessd_wtmp_session *session)
{
	char    event_name[512];
	char    session_name[512];
	char    event_id[SESSD_UUID_STR_LEN];
	char    session_id[SESSD_UUID_STR_LEN];
	json_t *object = json_object();
	int     rc;

	if (object == NULL) {
		return -ENOMEM;
	}
	rc = sessd_wtmp_make_name("wtmp:", session->user, session->login_us, session->tty,
	                          session->pid, event_name, sizeof(event_name));
	if (rc == 0) {
		rc = sessd_uuid_v5(event_name, event_id);
	}
	if (rc == 0) {
		rc = sessd_wtmp_make_name("session:", event_id, 0, "", 0, session_name,
		                          sizeof(session_name));
	}
	if (rc == 0) {
		rc = sessd_uuid_v5(session_name, session_id);
	}
	if (rc != 0) {
		json_decref(object);
		return rc;
	}
	if (add_json_field(object, "session_id", json_string(session_id)) != 0 ||
	    add_json_field(object, "event_id", json_string(event_id)) != 0 ||
	    add_json_field(object, "user", json_string(session->user)) != 0 ||
	    add_json_field(object, "tty", json_string(session->tty)) != 0 ||
	    add_json_field(object, "host", json_string(session->host)) != 0 ||
	    add_json_field(object, "service", json_string("imported")) != 0 ||
	    add_json_field(object, "container", json_string("")) != 0 ||
	    add_json_field(object, "source", json_string("pam")) != 0 ||
	    add_json_field(object, "login_us", json_integer(session->login_us)) != 0 ||
	    add_json_field(object, "idle_us", json_integer(0)) != 0 ||
	    add_json_field(object, "idle_known", json_false()) != 0 ||
	    add_json_field(object, "logout_us",
	                   json_integer(session->still_logged_in ? 0 : session->logout_us)) != 0 ||
	    add_json_field(object, "logout_known", json_boolean(!session->still_logged_in)) != 0) {
		json_decref(object);
		return -ENOMEM;
	}
	if (add_json_field(object, "still_logged_in", json_boolean(session->still_logged_in)) !=
	            0 ||
	    add_json_field(object, "status",
	                   json_string(session->still_logged_in ? "confirmed" : "closed")) != 0 ||
	    add_json_field(object, "type", json_string("login")) != 0) {
		json_decref(object);
		return -ENOMEM;
	}
	/* Same ownership trap as set_new: on failure 'object' is already gone,
	 * so the caller's cleanup path must not touch it again. */
	return json_array_append_new(array, object) == 0 ? 0 : -ENOMEM;
}

static int
build_offline_response(const struct last2_options      *options,
                       const struct sessd_wtmp_session *sessions, size_t count,
                       json_t **out_response)
{
	size_t  limit = options->cli.has_limit ? options->cli.limit : SESSD_LAST2_DEFAULT_LIMIT;
	size_t  emitted = 0;
	json_t *parameters = json_object();
	json_t *array = json_array();
	json_t *response = json_object();

	if (parameters == NULL || array == NULL || response == NULL) {
		json_decref(parameters);
		json_decref(array);
		json_decref(response);
		return -ENOMEM;
	}
	if (limit > SESSD_LAST2_MAX_LIMIT) {
		limit = SESSD_LAST2_MAX_LIMIT;
	}
	for (size_t index = 0; index < count && emitted < limit; ++index) {
		int rc;

		if (!offline_matches(options, &sessions[index])) {
			continue;
		}
		rc = offline_add_session(array, &sessions[index]);
		if (rc != 0) {
			json_decref(parameters);
			json_decref(array);
			json_decref(response);
			return rc;
		}
		emitted += 1U;
	}
	if (json_object_set_new(parameters, "sessions", array) != 0) {
		json_decref(parameters);
		json_decref(response);
		return -ENOMEM;
	}
	if (json_object_set_new(response, "parameters", parameters) != 0) {
		json_decref(response);
		return -ENOMEM;
	}
	*out_response = response;
	return 0;
}

static int
run_offline(const struct last2_options *options)
{
	struct sessd_wtmp_session *sessions = NULL;
	struct sessd_wtmp_stats    stats;
	json_t                    *response = NULL;
	size_t                     count = 0;
	int rc = sessd_wtmp_read_file(options->cli.file_path, offline_warning, NULL, &sessions,
	                              &count, &stats);

	if (rc != 0) {
		int error = rc < 0 ? -rc : rc;

		sessd_client_printf(stderr, "%s: cannot %s %s: %s\n", program_name,
		                    error == EIO ? "read" : "open", options->cli.file_path,
		                    strerror(error));
		return 1;
	}
	(void)stats;
	if (options->cli.has_limit && options->cli.limit == 0U) {
		sessd_wtmp_sessions_free(sessions);
		return 0;
	}
	if (count > 1U) {
		qsort(sessions, count, sizeof(*sessions), session_newest_first);
	}
	rc = build_offline_response(options, sessions, count, &response);
	sessd_wtmp_sessions_free(sessions);
	if (rc != 0) {
		sessd_client_printf(stderr, "%s: cannot build output: %s\n", program_name,
		                    strerror(-rc));
		return 1;
	}
	rc = print_sessions(options, response);
	json_decref(response);
	if (rc != 0) {
		sessd_client_printf(stderr, "%s: output failed: %s\n", program_name, strerror(-rc));
		return 1;
	}
	return 0;
}

static int
run_daemon(const struct last2_options *options)
{
	json_t *response = NULL;
	char   *error_text = NULL;
	int     rc;

	if (options->cli.has_limit && options->cli.limit == 0U) {
		return 0;
	}
	rc = load_sessions(options, &response, &error_text);
	if (rc != 0) {
		int exit_code = runtime_error(options->cli.socket_path, rc, error_text);

		free(error_text);
		return exit_code;
	}
	rc = print_sessions(options, response);
	free(error_text);
	json_decref(response);
	if (rc != 0) {
		return runtime_error(options->cli.socket_path, rc, NULL);
	}
	return 0;
}

int
main(int argc, char **argv)
{
	struct last2_options options = { 0 };
	int                  exit_code = 0;

	if (!parse_args(argc, argv, &options, &exit_code)) {
		return exit_code;
	}
	if (options.cli.file_path != NULL) {
		return run_offline(&options);
	}
	return run_daemon(&options);
}
