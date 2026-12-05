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

static const char *program_name = "who2";

static void
usage(FILE *stream)
{
	sessd_client_printf(
		stream,
		"Usage: who2 [options]\n"
		"\n"
		"Show currently active sessions from the sessd daemon.\n"
		"\n"
		"  -u, --user USER       only sessions for USER\n"
		"      --socket PATH     daemon socket (default " SESSD_CLIENT_DEFAULT_SOCKET ")\n"
		"      --json            machine-readable output\n"
		"      --help            show this help\n"
		"      --version         show the version\n");
}

static const struct sessd_client_parse_spec parser_spec = {
	.program_name = "who2",
	.print_usage = usage,
	.allow_user = true,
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

static json_t *
filter_sessions(json_t *sessions, const char *user)
{
	json_t *parameters = json_object();
	json_t *filtered = json_array();

	if (parameters == NULL || filtered == NULL) {
		json_decref(parameters);
		json_decref(filtered);
		return NULL;
	}
	/* Filter here because io.sessd.Who have no user argument: the daemon
	 * sends every active session. Use json_array_append (borrowed ref), not
	 * append_new, since 'session' still belongs to the daemon response and
	 * decref'ing it through the filtered array would corrupt that response. */
	for (size_t index = 0; index < json_array_size(sessions); ++index) {
		json_t *session = json_array_get(sessions, index);

		if (user == NULL || strcmp(sessd_client_json_string(session, "user"), user) == 0) {
			if (json_array_append(filtered, session) != 0) {
				json_decref(parameters);
				json_decref(filtered);
				return NULL;
			}
		}
	}
	(void)json_object_set_new(parameters, "sessions", filtered);
	return parameters;
}

static int
load_who(const struct sessd_client_command_line *cli, json_t **out_response, char **out_error)
{
	json_t *parameters = json_object();
	json_t *response = NULL;
	json_t *sessions;
	int     rc;

	if (parameters == NULL) {
		return -ENOMEM;
	}
	rc = sessd_client_request(cli->socket_path, "io.sessd.Who", parameters, &response,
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
print_one_who(json_t *session)
{
	const char *user = sessd_client_json_string(session, "user");
	const char *tty = sessd_client_json_string(session, "tty");
	const char *host = sessd_client_json_string(session, "host");
	const char *container = sessd_client_json_string(session, "container");
	int64_t     login_us = sessd_client_json_int(session, "login_us");
	int64_t     idle_us = sessd_client_json_int(session, "idle_us");
	bool        idle_known = sessd_client_json_bool(session, "idle_known");
	char        display[SESSD_MAX_USER_LEN + SESSD_MAX_CONTAINER_LEN + 32U];
	char        clock[16];
	char        idle[16];

	sessd_client_format_user(user, container, display, sizeof(display));
	sessd_client_format_clock(login_us, clock, sizeof(clock));
	sessd_client_format_idle(idle_us, idle_known, idle, sizeof(idle));
	sessd_client_printf(stdout, "%-8s %-12s %-7s %-6s %s\n", display,
	                    tty[0] == '\0' ? "-" : tty, clock, idle, host[0] == '\0' ? "-" : host);
}

static int
print_who(const struct sessd_client_command_line *cli, json_t *response)
{
	json_t *sessions = json_object_get(json_object_get(response, "parameters"), "sessions");
	json_t *filtered = filter_sessions(sessions, cli->user);
	int     rc;

	if (filtered == NULL) {
		return -ENOMEM;
	}
	if (cli->json) {
		rc = sessd_client_print_json(filtered);
	} else {
		json_t *visible = json_object_get(filtered, "sessions");

		if (json_array_size(visible) > 0U) {
			sessd_client_printf(stdout, "%-8s %-12s %-7s %-6s %s\n", "USER", "TTY",
			                    "LOGIN@", "IDLE", "FROM");
			for (size_t index = 0; index < json_array_size(visible); ++index) {
				print_one_who(json_array_get(visible, index));
			}
		}
		rc = ferror(stdout) != 0 ? -EIO : 0;
	}
	json_decref(filtered);
	return rc;
}

int
main(int argc, char **argv)
{
	struct sessd_client_command_line cli = { 0 };
	json_t                          *response = NULL;
	char                            *error_text = NULL;
	int                              exit_code = 0;
	int                              rc;

	if (sessd_client_parse_args(argc, argv, &parser_spec, &cli, &exit_code) ==
	    SESSD_CLIENT_PARSE_EXIT) {
		return exit_code;
	}
	rc = load_who(&cli, &response, &error_text);
	if (rc != 0) {
		exit_code = runtime_error(cli.socket_path, rc, error_text);
		free(error_text);
		return exit_code;
	}
	rc = print_who(&cli, response);
	free(error_text);
	json_decref(response);
	if (rc != 0) {
		return runtime_error(cli.socket_path, rc, NULL);
	}
	return 0;
}
