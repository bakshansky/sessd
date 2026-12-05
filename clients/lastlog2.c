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

static const char *program_name = "lastlog2";

static void
usage(FILE *stream)
{
	sessd_client_printf(
		stream,
		"Usage: lastlog2 [options]\n"
		"\n"
		"Show the most recent login for users from the sessd daemon.\n"
		"\n"
		"  -u, --user USER       show only USER\n"
		"      --socket PATH     daemon socket (default " SESSD_CLIENT_DEFAULT_SOCKET ")\n"
		"      --json            machine-readable output\n"
		"      --help            show this help\n"
		"      --version         show the version\n");
}

static const struct sessd_client_parse_spec parser_spec = {
	.program_name = "lastlog2",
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

static int
load_lastlog(const struct sessd_client_command_line *cli, json_t **out_response, char **out_error)
{
	json_t *parameters = json_object();
	json_t *response = NULL;
	json_t *entries;
	int     rc;

	if (parameters == NULL) {
		return -ENOMEM;
	}
	if (cli->user != NULL) {
		(void)json_object_set_new(parameters, "user", json_string(cli->user));
	}
	rc = sessd_client_request(cli->socket_path, "io.sessd.Lastlog", parameters, &response,
	                          out_error);
	json_decref(parameters);
	if (rc != 0) {
		return rc;
	}
	entries = json_object_get(json_object_get(response, "parameters"), "entries");
	if (!json_is_array(entries)) {
		json_decref(response);
		return -EPROTO;
	}
	*out_response = response;
	return 0;
}

static void
print_one_entry(json_t *entry)
{
	const char *user = sessd_client_json_string(entry, "user");
	const char *tty = sessd_client_json_string(entry, "tty");
	const char *host = sessd_client_json_string(entry, "host");
	int64_t     login_us = sessd_client_json_int(entry, "last_login_us");
	char        latest[40];

	sessd_client_format_time(login_us, true, latest, sizeof(latest));
	sessd_client_printf(stdout, "%-16s %-8s %-20s %s\n", user, tty[0] == '\0' ? "-" : tty,
	                    host[0] == '\0' ? "-" : host, latest);
}

static int
print_lastlog(const struct sessd_client_command_line *cli, json_t *response)
{
	json_t *parameters = json_object_get(response, "parameters");
	json_t *entries = json_object_get(parameters, "entries");

	if (cli->json) {
		return sessd_client_print_json(parameters);
	}
	if (cli->user != NULL && json_array_size(entries) == 0) {
		/* An empty array for a named user means "never", not "daemon gave
		 * us nothing". Keep the legacy lastlog wording here; printing the
		 * column header with no rows would just look like a broken query. */
		sessd_client_printf(stdout, "%s: Never logged in\n", cli->user);
	} else {
		sessd_client_printf(stdout, "%-16s %-8s %-20s %s\n", "Username", "Port", "From",
		                    "Latest");
		for (size_t index = 0; index < json_array_size(entries); ++index) {
			print_one_entry(json_array_get(entries, index));
		}
	}
	return ferror(stdout) != 0 ? -EIO : 0;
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
	rc = load_lastlog(&cli, &response, &error_text);
	if (rc != 0) {
		exit_code = runtime_error(cli.socket_path, rc, error_text);
		free(error_text);
		return exit_code;
	}
	rc = print_lastlog(&cli, response);
	free(error_text);
	json_decref(response);
	if (rc != 0) {
		return runtime_error(cli.socket_path, rc, NULL);
	}
	return 0;
}
