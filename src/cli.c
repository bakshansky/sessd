/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "sessd/cli.h"

#include <errno.h>
#include <stddef.h>
#include <string.h>

#include "sessd/common.h"

#define CLI_CONFIG_OPTION "--config"
#define CLI_CONFIG_EQUALS_PREFIX "--config="
#define CLI_HELP_OPTION "--help"
#define CLI_VERSION_OPTION "--version"
#define CLI_FOREGROUND_OPTION "--foreground"
#define CLI_END_OF_OPTIONS "--"

static const char usage_text[] =
	"Usage: sessd [OPTIONS]\n"
	"\n"
	"Options:\n"
	"  --config PATH   configuration file path (last occurrence wins)\n"
	"  --foreground    stay in the foreground and mirror logs to stderr\n"
	"  --help          show this help and exit\n"
	"  --version       show version and exit\n"
	"\n"
	"Values are space-separated only; --config=PATH is not supported.\n"
	"Short options are not supported.\n"
	"Positional arguments are not accepted.\n";

static const char usage_short_text[] = "Usage: sessd [OPTIONS]\n"
				       "Try 'sessd --help' for more information.\n";

const char *
cli_usage(void)
{
	return usage_text;
}

const char *
cli_usage_short(void)
{
	return usage_short_text;
}

/**
 * fail() - record a parse error and return the parser error code.
 *
 * error_arg borrows from argv and is never copied or freed here. cli_parse()
 * exits right after an error, so the lifetime of argv is enough for reporting.
 */
static int
fail(struct cli_options *out, enum cli_error_code code, const char *argument)
{
	out->error_code = code;
	out->error_arg = argument;
	return -EINVAL;
}

/**
 * consume_config_value() - consume the token after --config.
 *
 * The next token is always treated as the path, even when it starts with '-',
 * matching the documented space-separated syntax. The function advances
 * *index past the consumed value. cli_parse() is the only caller and always
 * passes an index inside the argument vector.
 */
static int
consume_config_value(int argc, char **argv, int *index, struct cli_options *out)
{
	const char *value;

	if (*index >= argc - 1) {
		return fail(out, CLI_ERR_MISSING_VALUE, argv[*index]);
	}

	value = argv[*index + 1];
	if (value[0] == '\0') {
		return fail(out, CLI_ERR_MISSING_VALUE, value);
	}
	if (strlen(value) >= SESSD_MAX_PATH_LEN) {
		return fail(out, CLI_ERR_PATH_TOO_LONG, value);
	}

	out->config_path = value;
	*index += 1;
	return 0;
}

int
cli_parse(int argc, char **argv, struct cli_options *out)
{
	int index;

	if (out == NULL) {
		return -EINVAL;
	}

	*out = (struct cli_options){ 0 };
	if (argc < 1 || argv == NULL) {
		return -EINVAL;
	}

	for (index = 1; index < argc; ++index) {
		const char *argument = argv[index];
		int         rc;

		if (argument == NULL) {
			/* A NULL slot inside argv means the caller gave us a broken
			 * vector. We still report it like any unexpected token so no
			 * malformed input turns into a crash here. */
			return fail(out, CLI_ERR_UNEXPECTED_POSITIONAL, NULL);
		}
		if (strcmp(argument, CLI_HELP_OPTION) == 0) {
			out->show_help = true;
			continue;
		}
		if (strcmp(argument, CLI_VERSION_OPTION) == 0) {
			out->show_version = true;
			continue;
		}
		if (strcmp(argument, CLI_FOREGROUND_OPTION) == 0) {
			out->foreground = true;
			continue;
		}
		if (strcmp(argument, CLI_CONFIG_OPTION) == 0) {
			rc = consume_config_value(argc, argv, &index, out);
			if (rc != 0) {
				return rc;
			}
			continue;
		}
		if (strncmp(argument, CLI_CONFIG_EQUALS_PREFIX,
		            sizeof(CLI_CONFIG_EQUALS_PREFIX) - 1U) == 0 ||
		    strncmp(argument, CLI_CONFIG_OPTION, sizeof(CLI_CONFIG_OPTION) - 1U) == 0) {
			return fail(out, CLI_ERR_UNSUPPORTED_SYNTAX, argument);
		}
		if (strcmp(argument, CLI_END_OF_OPTIONS) == 0) {
			/* We accept no positional arguments at all, so the usual
			 * "options end here" marker only marks that nothing can follow. */
			return fail(out, CLI_ERR_UNEXPECTED_POSITIONAL, argument);
		}
		if (argument[0] == '-') {
			return fail(out, CLI_ERR_UNKNOWN_OPTION, argument);
		}
		return fail(out, CLI_ERR_UNEXPECTED_POSITIONAL, argument);
	}

	return 0;
}
