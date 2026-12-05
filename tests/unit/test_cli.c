/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <stdio.h>
#include <string.h>

#include "sessd/cli.h"
#include "sessd/common.h"

#define TEST_MAX_ARGS 8

struct test_argv {
	char  storage[TEST_MAX_ARGS][SESSD_MAX_PATH_LEN + 1U];
	char *argv[TEST_MAX_ARGS + 1U];
	int   count;
};

/**
 * test_argv_init() - initialize a mutable argv builder.
 */
static int
test_argv_init(struct test_argv *args)
{
	args->count = 0;
	args->argv[0] = NULL;
	return 0;
}

/**
 * test_argv_add() - copy a token into stable storage and append it to argv.
 */
static int
test_argv_add(struct test_argv *args, const char *value)
{
	size_t length;
	size_t index;

	if (value == NULL || args->count >= TEST_MAX_ARGS) {
		return -1;
	}

	length = strlen(value);
	if (length >= sizeof(args->storage[0])) {
		return -1;
	}

	for (index = 0; index <= length; ++index) {
		args->storage[args->count][index] = value[index];
	}
	args->argv[args->count] = args->storage[args->count];
	args->count += 1;
	args->argv[args->count] = NULL;
	return 0;
}

static void
fill_path(char *path, size_t length)
{
	size_t index;

	for (index = 0; index < length; ++index) {
		path[index] = 'a';
	}
	path[length] = '\0';
}

static int
test_empty_argv(void)
{
	struct test_argv   args;
	struct cli_options options;

	ASSERT_EQ_INT(test_argv_init(&args), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "sessd"), 0);

	ASSERT_EQ_INT(cli_parse(args.count, args.argv, &options), 0);
	ASSERT_TRUE(options.foreground == false);
	ASSERT_TRUE(options.show_help == false);
	ASSERT_TRUE(options.show_version == false);
	ASSERT_TRUE(options.config_path == NULL);
	ASSERT_EQ_INT(options.error_code, CLI_OK);
	ASSERT_TRUE(options.error_arg == NULL);
	return 0;
}

static int
test_help(void)
{
	struct test_argv   args;
	struct cli_options options;

	ASSERT_EQ_INT(test_argv_init(&args), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "sessd"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "--help"), 0);

	ASSERT_EQ_INT(cli_parse(args.count, args.argv, &options), 0);
	ASSERT_TRUE(options.show_help);
	ASSERT_EQ_INT(options.error_code, CLI_OK);
	return 0;
}

static int
test_version(void)
{
	struct test_argv   args;
	struct cli_options options;

	ASSERT_EQ_INT(test_argv_init(&args), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "sessd"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "--version"), 0);

	ASSERT_EQ_INT(cli_parse(args.count, args.argv, &options), 0);
	ASSERT_TRUE(options.show_version);
	return 0;
}

static int
test_foreground(void)
{
	struct test_argv   args;
	struct cli_options options;

	ASSERT_EQ_INT(test_argv_init(&args), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "sessd"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "--foreground"), 0);

	ASSERT_EQ_INT(cli_parse(args.count, args.argv, &options), 0);
	ASSERT_TRUE(options.foreground);
	return 0;
}

static int
test_config_path_pointer(void)
{
	struct test_argv   args;
	struct cli_options options;

	ASSERT_EQ_INT(test_argv_init(&args), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "sessd"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "--config"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "/etc/sessd/sessd.conf"), 0);

	ASSERT_EQ_INT(cli_parse(args.count, args.argv, &options), 0);
	ASSERT_TRUE(options.config_path == args.argv[2]);
	return 0;
}

static int
test_config_missing_value(void)
{
	struct test_argv   args;
	struct cli_options options;

	ASSERT_EQ_INT(test_argv_init(&args), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "sessd"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "--config"), 0);

	ASSERT_EQ_INT(cli_parse(args.count, args.argv, &options), -EINVAL);
	ASSERT_EQ_INT(options.error_code, CLI_ERR_MISSING_VALUE);
	ASSERT_TRUE(options.error_arg == args.argv[1]);
	return 0;
}

static int
test_config_empty_value(void)
{
	struct test_argv   args;
	struct cli_options options;

	ASSERT_EQ_INT(test_argv_init(&args), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "sessd"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "--config"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, ""), 0);

	ASSERT_EQ_INT(cli_parse(args.count, args.argv, &options), -EINVAL);
	ASSERT_EQ_INT(options.error_code, CLI_ERR_MISSING_VALUE);
	ASSERT_TRUE(options.error_arg == args.argv[2]);
	return 0;
}

static int
test_config_max_length_minus_one(void)
{
	struct test_argv   args;
	struct cli_options options;
	char               path[SESSD_MAX_PATH_LEN + 1U];

	fill_path(path, SESSD_MAX_PATH_LEN - 1U);
	ASSERT_EQ_INT(test_argv_init(&args), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "sessd"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "--config"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, path), 0);

	ASSERT_EQ_INT(cli_parse(args.count, args.argv, &options), 0);
	ASSERT_TRUE(options.config_path == args.argv[2]);
	ASSERT_TRUE(strlen(options.config_path) == (size_t)(SESSD_MAX_PATH_LEN - 1U));
	return 0;
}

static int
test_config_too_long(void)
{
	struct test_argv   args;
	struct cli_options options;
	char               path[SESSD_MAX_PATH_LEN + 1U];

	fill_path(path, SESSD_MAX_PATH_LEN);
	ASSERT_EQ_INT(test_argv_init(&args), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "sessd"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "--config"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, path), 0);

	ASSERT_EQ_INT(cli_parse(args.count, args.argv, &options), -EINVAL);
	ASSERT_EQ_INT(options.error_code, CLI_ERR_PATH_TOO_LONG);
	ASSERT_TRUE(options.error_arg == args.argv[2]);
	return 0;
}

static int
test_config_last_wins(void)
{
	struct test_argv   args;
	struct cli_options options;

	ASSERT_EQ_INT(test_argv_init(&args), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "sessd"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "--config"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "/a"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "--config"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "/b"), 0);

	ASSERT_EQ_INT(cli_parse(args.count, args.argv, &options), 0);
	ASSERT_TRUE(options.config_path == args.argv[4]);
	return 0;
}

static int
test_unknown_option(void)
{
	struct test_argv   args;
	struct cli_options options;

	ASSERT_EQ_INT(test_argv_init(&args), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "sessd"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "--unknown"), 0);

	ASSERT_EQ_INT(cli_parse(args.count, args.argv, &options), -EINVAL);
	ASSERT_EQ_INT(options.error_code, CLI_ERR_UNKNOWN_OPTION);
	ASSERT_TRUE(options.error_arg == args.argv[1]);
	return 0;
}

static int
test_config_equals_syntax(void)
{
	struct test_argv   args;
	struct cli_options options;

	ASSERT_EQ_INT(test_argv_init(&args), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "sessd"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "--config=/path"), 0);

	ASSERT_EQ_INT(cli_parse(args.count, args.argv, &options), -EINVAL);
	ASSERT_EQ_INT(options.error_code, CLI_ERR_UNSUPPORTED_SYNTAX);
	ASSERT_TRUE(options.error_arg == args.argv[1]);
	return 0;
}

static int
test_short_option(void)
{
	struct test_argv   args;
	struct cli_options options;

	ASSERT_EQ_INT(test_argv_init(&args), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "sessd"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "-h"), 0);

	ASSERT_EQ_INT(cli_parse(args.count, args.argv, &options), -EINVAL);
	ASSERT_EQ_INT(options.error_code, CLI_ERR_UNKNOWN_OPTION);
	ASSERT_TRUE(options.error_arg == args.argv[1]);
	return 0;
}

static int
test_positional_argument(void)
{
	struct test_argv   args;
	struct cli_options options;

	ASSERT_EQ_INT(test_argv_init(&args), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "sessd"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "foo"), 0);

	ASSERT_EQ_INT(cli_parse(args.count, args.argv, &options), -EINVAL);
	ASSERT_EQ_INT(options.error_code, CLI_ERR_UNEXPECTED_POSITIONAL);
	ASSERT_TRUE(options.error_arg == args.argv[1]);
	return 0;
}

static int
test_end_of_options(void)
{
	struct test_argv   args;
	struct cli_options options;

	ASSERT_EQ_INT(test_argv_init(&args), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "sessd"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "--"), 0);

	/* The parser accept no positional arguments at all, so -- has nothing to
	 * terminate and is itself reported as an unexpected token. */
	ASSERT_EQ_INT(cli_parse(args.count, args.argv, &options), -EINVAL);
	ASSERT_EQ_INT(options.error_code, CLI_ERR_UNEXPECTED_POSITIONAL);
	ASSERT_TRUE(options.error_arg == args.argv[1]);
	return 0;
}

static int
test_help_then_unknown(void)
{
	struct test_argv   args;
	struct cli_options options;

	ASSERT_EQ_INT(test_argv_init(&args), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "sessd"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "--help"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "--unknown"), 0);

	ASSERT_EQ_INT(cli_parse(args.count, args.argv, &options), -EINVAL);
	ASSERT_EQ_INT(options.error_code, CLI_ERR_UNKNOWN_OPTION);
	ASSERT_TRUE(options.show_help);
	ASSERT_TRUE(options.error_arg == args.argv[2]);
	return 0;
}

static int
test_foreground_twice(void)
{
	struct test_argv   args;
	struct cli_options options;

	ASSERT_EQ_INT(test_argv_init(&args), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "sessd"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "--foreground"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "--foreground"), 0);

	ASSERT_EQ_INT(cli_parse(args.count, args.argv, &options), 0);
	ASSERT_TRUE(options.foreground);
	return 0;
}

static int
test_config_dash_value(void)
{
	struct test_argv   args;
	struct cli_options options;

	ASSERT_EQ_INT(test_argv_init(&args), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "sessd"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "--config"), 0);
	ASSERT_EQ_INT(test_argv_add(&args, "-foo"), 0);

	ASSERT_EQ_INT(cli_parse(args.count, args.argv, &options), 0);
	ASSERT_TRUE(options.config_path == args.argv[2]);
	return 0;
}

static int
test_usage_documents_last_wins(void)
{
	ASSERT_TRUE(strstr(cli_usage(), "last occurrence wins") != NULL);
	ASSERT_TRUE(strstr(cli_usage(), "space-separated only") != NULL);
	ASSERT_TRUE(strstr(cli_usage(), "--config=PATH is not supported") != NULL);
	ASSERT_TRUE(strstr(cli_usage(), "Short options are not supported") != NULL);
	ASSERT_TRUE(strstr(cli_usage_short(), "Usage: sessd") != NULL);
	return 0;
}

static int
test_invalid_parse_arguments(void)
{
	struct cli_options options;
	char               arg0[] = "sessd";
	char              *argv[] = { arg0, NULL };

	ASSERT_EQ_INT(cli_parse(1, NULL, &options), -EINVAL);
	ASSERT_EQ_INT(cli_parse(0, argv, &options), -EINVAL);
	ASSERT_EQ_INT(cli_parse(1, argv, NULL), -EINVAL);
	return 0;
}

static int
test_null_argv_element(void)
{
	struct cli_options options;
	char               arg0[] = "sessd";
	char              *argv[] = { arg0, NULL };

	ASSERT_EQ_INT(cli_parse(2, argv, &options), -EINVAL);
	ASSERT_EQ_INT(options.error_code, CLI_ERR_UNEXPECTED_POSITIONAL);
	ASSERT_TRUE(options.error_arg == NULL);
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_empty_argv),
	RUN_TEST(test_help),
	RUN_TEST(test_version),
	RUN_TEST(test_foreground),
	RUN_TEST(test_config_path_pointer),
	RUN_TEST(test_config_missing_value),
	RUN_TEST(test_config_empty_value),
	RUN_TEST(test_config_max_length_minus_one),
	RUN_TEST(test_config_too_long),
	RUN_TEST(test_config_last_wins),
	RUN_TEST(test_unknown_option),
	RUN_TEST(test_config_equals_syntax),
	RUN_TEST(test_short_option),
	RUN_TEST(test_positional_argument),
	RUN_TEST(test_end_of_options),
	RUN_TEST(test_help_then_unknown),
	RUN_TEST(test_foreground_twice),
	RUN_TEST(test_config_dash_value),
	RUN_TEST(test_usage_documents_last_wins),
	RUN_TEST(test_invalid_parse_arguments),
	RUN_TEST(test_null_argv_element),
};

TEST_MAIN(cases)
