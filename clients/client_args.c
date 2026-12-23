/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "client_common.h"

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "sessd-version.h"

enum option_field {
	OPTION_FIELD_SOCKET,
	OPTION_FIELD_USER,
	OPTION_FIELD_LIMIT,
	OPTION_FIELD_SINCE,
	OPTION_FIELD_UNTIL,
	OPTION_FIELD_FILE,
};

struct option_rule {
	const char       *short_name;
	const char       *long_name;
	enum option_field field;
	bool              takes_value;
	const char       *missing_value;
};

static const struct option_rule option_rules[] = {
	{ "", "--socket", OPTION_FIELD_SOCKET, true, "--socket requires a path" },
	{ "-u", "--user", OPTION_FIELD_USER, true, "--user requires a value" },
	{ "-n", "--limit", OPTION_FIELD_LIMIT, true, "--limit requires a non-negative number" },
	{ "", "--since", OPTION_FIELD_SINCE, true, "--since requires a timestamp" },
	{ "", "--until", OPTION_FIELD_UNTIL, true, "--until requires a timestamp" },
	{ "-f", "--file", OPTION_FIELD_FILE, true, "-f requires a file" },
};

int
sessd_client_usage_error(const struct sessd_client_parse_spec *spec, const char *message)
{
	sessd_client_printf(stderr, "%s: %s\n", spec->program_name, message);
	spec->print_usage(stderr);
	return 2;
}

static int
usage_error_with_value(const struct sessd_client_parse_spec *spec, const char *message,
                       const char *value)
{
	char text[512];

	if (value == NULL || value[0] == '\0') {
		return sessd_client_usage_error(spec, message);
	}
	(void)snprintf(text, sizeof(text), "%s: '%s' (try --help)", message, value);
	return sessd_client_usage_error(spec, text);
}

static bool
is_known_option_name(const char *argument)
{
	for (size_t index = 0; index < sizeof(option_rules) / sizeof(option_rules[0]); ++index) {
		if (strcmp(argument, option_rules[index].long_name) == 0) {
			return true;
		}
	}
	return strcmp(argument, "--json") == 0 || strcmp(argument, "--help") == 0 ||
	       strcmp(argument, "--version") == 0;
}

static bool
option_allowed(const struct sessd_client_parse_spec *spec, enum option_field field)
{
	switch (field) {
	case OPTION_FIELD_USER:
		return spec->allow_user;
	case OPTION_FIELD_LIMIT:
		return spec->allow_limit;
	case OPTION_FIELD_SINCE:
	case OPTION_FIELD_UNTIL:
		return spec->allow_bounds;
	case OPTION_FIELD_FILE:
		return spec->allow_file;
	case OPTION_FIELD_SOCKET:
		return true;
	}
	return false;
}

static const struct option_rule *
find_rule(const struct sessd_client_parse_spec *spec, const char *argument)
{
	for (size_t index = 0; index < sizeof(option_rules) / sizeof(option_rules[0]); ++index) {
		const struct option_rule *rule = &option_rules[index];

		if (!option_allowed(spec, rule->field)) {
			continue;
		}
		/* An empty short_name is a placeholder for long-only rules, so it
		 * must never match an empty argv item. strcmp(argument, "") would
		 * succeed for `last2 ""` and pick --socket instead of complaining
		 * about an unknown option, which is a confusing error to debug. */
		if ((rule->short_name[0] != '\0' && strcmp(argument, rule->short_name) == 0) ||
		    strcmp(argument, rule->long_name) == 0) {
			return rule;
		}
	}
	return NULL;
}

static int
parse_limit(const char *text, size_t *out)
{
	char              *end = NULL;
	unsigned long long value;

	if (text == NULL || text[0] == '\0') {
		return -EINVAL;
	}
	for (const char *cursor = text; *cursor != '\0'; ++cursor) {
		if (*cursor < '0' || *cursor > '9') {
			return -EINVAL;
		}
	}
	errno = 0;
	value = strtoull(text, &end, 10);
	if (errno != 0 || end == text || *end != '\0' || value > (unsigned long long)INT64_MAX) {
		return -EINVAL;
	}
	/* Reject values above INT64_MAX because they do not fit json_int_t, and
	 * the same check guards 32-bit hosts where size_t is narrower. Without
	 * it strtoull() wraps ULONG_MAX to -1 and the value is lost downstream. */
	*out = (size_t)value;
	return 0;
}

static int
apply_rule(const struct option_rule *rule, const char *value, struct sessd_client_command_line *out)
{
	switch (rule->field) {
	case OPTION_FIELD_SOCKET:
		out->socket_path = value;
		return 0;
	case OPTION_FIELD_USER:
		out->user = value;
		return 0;
	case OPTION_FIELD_LIMIT:
		out->has_limit = true;
		return parse_limit(value, &out->limit);
	case OPTION_FIELD_SINCE:
		out->since_text = value;
		return 0;
	case OPTION_FIELD_UNTIL:
		out->until_text = value;
		return 0;
	case OPTION_FIELD_FILE:
		out->file_path = value;
		return 0;
	}
	return -EINVAL;
}

enum sessd_client_parse_status
sessd_client_parse_args(int argc, char **argv, const struct sessd_client_parse_spec *spec,
                        struct sessd_client_command_line *out, int *exit_code)
{
	out->socket_path = SESSD_CLIENT_DEFAULT_SOCKET;

	for (int index = 1; index < argc; ++index) {
		const char               *argument = argv[index];
		const struct option_rule *rule;
		const char               *value = NULL;

		if (strcmp(argument, "--help") == 0) {
			spec->print_usage(stdout);
			*exit_code = 0;
			return SESSD_CLIENT_PARSE_EXIT;
		}
		if (strcmp(argument, "--version") == 0) {
			sessd_client_printf(stdout, "%s (sessd) %s\n", spec->program_name,
			                    SESSD_VERSION_STRING);
			*exit_code = 0;
			return SESSD_CLIENT_PARSE_EXIT;
		}
		if (strcmp(argument, "--json") == 0) {
			out->json = true;
			continue;
		}
		if (strncmp(argument, "--socket=", 9U) == 0) {
			out->socket_path = argument + 9;
			continue;
		}
		rule = find_rule(spec, argument);
		if (rule == NULL) {
			if (strcmp(argument, "--") == 0) {
				*exit_code = sessd_client_usage_error(
					spec,
					"positional arguments are not accepted: '--' (use --help)");
			} else if (argument[0] == '\0') {
				*exit_code = sessd_client_usage_error(
					spec,
					"positional arguments are not accepted: empty argument "
					"(use --help)");
			} else if (strchr(argument, '=') != NULL) {
				*exit_code = usage_error_with_value(
					spec,
					"unknown option (--option=VALUE syntax is not supported; "
					"use --help)",
					argument);
			} else if (argument[0] == '-' && argument[1] == '-' &&
			           is_known_option_name(argument)) {
				*exit_code = usage_error_with_value(
					spec, "unknown option (not supported by this command)",
					argument);
			} else if (argument[0] == '-') {
				*exit_code = usage_error_with_value(
					spec,
					"unknown option (short options are not supported here)",
					argument);
			} else {
				*exit_code = usage_error_with_value(
					spec, "positional arguments are not accepted", argument);
			}
			return SESSD_CLIENT_PARSE_EXIT;
		}
		if (rule->takes_value) {
			if (index + 1 >= argc) {
				*exit_code = sessd_client_usage_error(spec, rule->missing_value);
				return SESSD_CLIENT_PARSE_EXIT;
			}
			index += 1;
			value = argv[index];
		}
		if (apply_rule(rule, value, out) != 0) {
			*exit_code = usage_error_with_value(spec, rule->missing_value, value);
			return SESSD_CLIENT_PARSE_EXIT;
		}
	}
	*exit_code = 0;
	return SESSD_CLIENT_PARSE_CONTINUE;
}
