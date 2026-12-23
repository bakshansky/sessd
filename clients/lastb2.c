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

#define SESSD_LASTB2_DEFAULT_LIMIT 10U
#define SESSD_LASTB2_MAX_LIMIT 1000U

static const char *program_name = "lastb2";

struct lastb2_options {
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
		"Usage: lastb2 [options]\n"
		"\n"
		"Show failed-login history from the sessd daemon or a legacy btmp file.\n"
		"\n"
		"  -u, --user USER       only failures for USER\n"
		"  -n, --limit N         show at most N failures (0 prints nothing)\n"
		"      --since WHEN      lower bound (YYYY-MM-DD[THH:MM:SS] or @epoch)\n"
		"      --until WHEN      upper bound (YYYY-MM-DD[THH:MM:SS] or @epoch)\n"
		"  -f, --file FILE       read a legacy 384-byte btmp file (offline)\n"
		"      --socket PATH     daemon socket (default " SESSD_CLIENT_DEFAULT_SOCKET ")\n"
		"      --json            machine-readable output\n"
		"      --help            show this help\n"
		"      --version         show the version\n");
}

static const struct sessd_client_parse_spec parser_spec = {
	.program_name = "lastb2",
	.print_usage = usage,
	.allow_user = true,
	.allow_limit = true,
	.allow_bounds = true,
	.allow_file = true,
};

static int
runtime_error(const struct lastb2_options *options, int rc, const char *detail)
{
	if (rc == -EIO && detail != NULL &&
	    strstr(detail, "io.sessd.Error.NotImplemented") != NULL) {
		const char *message = "the daemon does not implement Lastb; upgrade sessd";

		/* In --json mode the error must be a JSON object on stdout, not a
		 * plain line on stderr, or scripts piping lastb2 into jq get nothing
		 * to parse and no exit status to trust. */
		if (options->cli.json) {
			json_t *error = json_object();
			json_t *body = json_object();

			if (error != NULL && body != NULL) {
				(void)json_object_set_new(body, "code",
				                          json_string("NotImplemented"));
				(void)json_object_set_new(body, "message", json_string(message));
				(void)json_object_set_new(error, "error", body);
				(void)sessd_client_print_json(error);
			}
			json_decref(error);
		} else {
			sessd_client_printf(stderr, "%s: %s\n", program_name, message);
		}
		return 1;
	}
	if (rc == -EIO) {
		sessd_client_printf(stderr, "%s: daemon error: %s\n", program_name,
		                    detail == NULL ? "unknown error" : detail);
	} else {
		sessd_client_printf(stderr, "%s: cannot query %s: %s\n", program_name,
		                    options->cli.socket_path, strerror(rc < 0 ? -rc : rc));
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
resolve_bounds(struct lastb2_options *options, int *exit_code)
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
		/* A bare date means "the whole day", so push the bound to the last
		 * microsecond of it. Without this --until 2026-03-17 would resolve to
		 * 00:00 and drop almost every failure from that day. */
		if (sessd_client_until_is_date_only(options->cli.until_text)) {
			options->until_us += INT64_C(86400000000) - 1;
		}
		options->has_until = true;
	}
	return true;
}

static bool
parse_args(int argc, char **argv, struct lastb2_options *options, int *exit_code)
{
	if (sessd_client_parse_args(argc, argv, &parser_spec, &options->cli, exit_code) ==
	    SESSD_CLIENT_PARSE_EXIT) {
		return false;
	}
	return resolve_bounds(options, exit_code);
}

static json_t *
build_parameters(const struct lastb2_options *options)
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
load_daemon(const struct lastb2_options *options, json_t **out_response, char **out_error)
{
	json_t *parameters = build_parameters(options);
	json_t *response = NULL;
	json_t *entries;
	int     rc;

	if (parameters == NULL) {
		return -ENOMEM;
	}
	rc = sessd_client_request(options->cli.socket_path, "io.sessd.Lastb", parameters, &response,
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

static int
print_entries(const struct lastb2_options *options, json_t *response)
{
	json_t *parameters = json_object_get(response, "parameters");
	json_t *entries = json_object_get(parameters, "entries");

	/* JSON mode prints the parameters object, not the whole Varlink reply.
	 * The envelope adds no information for --json users and would break the
	 * shape scripts already parse. */
	if (options->cli.json) {
		return sessd_client_print_json(parameters);
	}
	sessd_client_printf(stdout, "%s\n",
	                    "USER     TTY          FROM                 FAILED@          END");
	for (size_t index = 0; index < json_array_size(entries); ++index) {
		json_t     *entry = json_array_get(entries, index);
		const char *user = sessd_client_json_string(entry, "user");
		const char *tty = sessd_client_json_string(entry, "tty");
		const char *host = sessd_client_json_string(entry, "host");
		int64_t     timestamp_us = sessd_client_json_int(entry, "timestamp_us");
		char        safe_user[SESSD_MAX_USER_LEN + 1U];
		char        safe_tty[SESSD_MAX_TTY_LEN + 1U];
		char        safe_host[SESSD_MAX_HOST_LEN + 1U];
		char        login[32];
		char        clock[16];

		/* Sanitize wtmp/btmp-derived fields before human output so a crafted
		 * record cannot inject terminal escape sequences into somebody's
		 * terminal. The daemon already bounds the text, but the offline path
		 * reads a file anyone can hand us, so this is the last line of
		 * defence where it actually matters. */
		sessd_copy_truncate(safe_user, sizeof(safe_user), user);
		sessd_copy_truncate(safe_tty, sizeof(safe_tty), tty);
		sessd_copy_truncate(safe_host, sizeof(safe_host), host);
		sessd_sanitize_text(safe_user);
		sessd_sanitize_text(safe_tty);
		sessd_sanitize_text(safe_host);
		sessd_client_format_time(timestamp_us, false, login, sizeof(login));
		sessd_client_format_clock(timestamp_us, clock, sizeof(clock));
		sessd_client_printf(stdout, "%-8s %-12s %-20s %-16s - %-5s (00:00)\n", safe_user,
		                    safe_tty[0] == '\0' ? "-" : safe_tty,
		                    safe_host[0] == '\0' ? "-" : safe_host, login, clock);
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
failure_newest_first(const void *left_pointer, const void *right_pointer)
{
	const struct sessd_wtmp_failure *left = left_pointer;
	const struct sessd_wtmp_failure *right = right_pointer;

	if (left->timestamp_us != right->timestamp_us) {
		return left->timestamp_us > right->timestamp_us ? -1 : 1;
	}
	/* Multiple failures can share the same microsecond, so sequence
	 * (record order in btmp) is the tie-break. "Whatever qsort feels like
	 * today" is not a sort order, and golden tests hold a grudge. */
	if (left->sequence != right->sequence) {
		return left->sequence > right->sequence ? -1 : 1;
	}
	return 0;
}

static bool
failure_matches(const struct lastb2_options *options, const struct sessd_wtmp_failure *failure)
{
	if (options->cli.user != NULL && strcmp(options->cli.user, failure->user) != 0) {
		return false;
	}
	if (options->has_since && failure->timestamp_us < options->since_us) {
		return false;
	}
	if (options->has_until && failure->timestamp_us > options->until_us) {
		return false;
	}
	return true;
}

static int
add_offline_entry(json_t *array, const struct sessd_wtmp_failure *failure)
{
	char    name[512];
	char    event_id[SESSD_UUID_STR_LEN];
	json_t *object;
	int     rc;

	/* Offline entries have no event_id stored on disk. Deriving a UUIDv5 from
	 * the record fields gives a stable id, so re-reading the same btmp file
	 * produces the same ids instead of a brand-new set every time. */
	rc = sessd_wtmp_make_name("btmp:", failure->user, failure->timestamp_us, failure->tty,
	                          failure->pid, name, sizeof(name));
	if (rc == 0) {
		rc = sessd_uuid_v5(name, event_id);
	}
	if (rc != 0) {
		return rc;
	}
	object = json_object();
	if (object == NULL) {
		return -ENOMEM;
	}
	if (json_object_set_new(object, "event_id", json_string(event_id)) != 0 ||
	    json_object_set_new(object, "user", json_string(failure->user)) != 0 ||
	    json_object_set_new(object, "tty", json_string(failure->tty)) != 0 ||
	    json_object_set_new(object, "host", json_string(failure->host)) != 0 ||
	    json_object_set_new(object, "service", json_string("")) != 0 ||
	    json_object_set_new(object, "timestamp_us", json_integer(failure->timestamp_us)) != 0) {
		json_decref(object);
		return -ENOMEM;
	}
	return json_array_append_new(array, object) == 0 ? 0 : -ENOMEM;
}

static int
build_offline_response(const struct lastb2_options     *options,
                       const struct sessd_wtmp_failure *failures, size_t count,
                       json_t **out_response)
{
	size_t  limit = options->cli.has_limit ? options->cli.limit : SESSD_LASTB2_DEFAULT_LIMIT;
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
	/* Maybe over-defensive, but a huge -n must not turn a small btmp file
	 * into an unbounded pile of json_t objects. The daemon clamps its own
	 * query, so the offline path should not be the one that runs away. */
	if (limit > SESSD_LASTB2_MAX_LIMIT) {
		limit = SESSD_LASTB2_MAX_LIMIT;
	}
	for (size_t index = 0; index < count && emitted < limit; ++index) {
		int rc;

		if (!failure_matches(options, &failures[index])) {
			continue;
		}
		rc = add_offline_entry(array, &failures[index]);
		if (rc != 0) {
			json_decref(parameters);
			json_decref(array);
			json_decref(response);
			return rc;
		}
		emitted += 1U;
	}
	if (json_object_set_new(parameters, "entries", array) != 0) {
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
run_offline(const struct lastb2_options *options)
{
	struct sessd_wtmp_failure      *failures = NULL;
	struct sessd_wtmp_failure_stats stats;
	json_t                         *response = NULL;
	size_t                          count = 0;
	int rc = sessd_wtmp_read_btmp_file(options->cli.file_path, offline_warning, NULL, &failures,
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
		sessd_wtmp_failures_free(failures);
		return 0;
	}
	/* qsort with 0 or 1 element is harmless, but skipping the call keeps
	 * the common empty-file case from touching the array at all. */
	if (count > 1U) {
		qsort(failures, count, sizeof(*failures), failure_newest_first);
	}
	rc = build_offline_response(options, failures, count, &response);
	sessd_wtmp_failures_free(failures);
	if (rc != 0) {
		sessd_client_printf(stderr, "%s: cannot build output: %s\n", program_name,
		                    strerror(-rc));
		return 1;
	}
	rc = print_entries(options, response);
	json_decref(response);
	if (rc != 0) {
		sessd_client_printf(stderr, "%s: output failed: %s\n", program_name, strerror(-rc));
		return 1;
	}
	return 0;
}

static int
run_daemon(const struct lastb2_options *options)
{
	json_t *response = NULL;
	char   *error_text = NULL;
	int     rc;

	if (options->cli.has_limit && options->cli.limit == 0U) {
		return 0;
	}
	rc = load_daemon(options, &response, &error_text);
	if (rc != 0) {
		int exit_code = runtime_error(options, rc, error_text);

		free(error_text);
		return exit_code;
	}
	rc = print_entries(options, response);
	free(error_text);
	json_decref(response);
	if (rc != 0) {
		sessd_client_printf(stderr, "%s: output failed: %s\n", program_name, strerror(-rc));
		return 1;
	}
	return 0;
}

int
main(int argc, char **argv)
{
	struct lastb2_options options = { 0 };
	int                   exit_code = 0;

	if (!parse_args(argc, argv, &options, &exit_code)) {
		return exit_code;
	}
	if (options.cli.file_path != NULL) {
		return run_offline(&options);
	}
	return run_daemon(&options);
}
