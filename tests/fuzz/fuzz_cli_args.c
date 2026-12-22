/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sessd/cli.h"
#include "sessd/common.h"

#include "../../clients/client_common.h"

#include "fuzz_common.h"

/* A token may be as long as SESSD_MAX_PATH_LEN so cli_parse() can reach its
 * PATH_TOO_LONG branch; leave room for the two trailing NULs used by the
 * splitter and by the socket_path termination check. */
#define FUZZ_MAX_INPUT ((size_t)8192U)
#define FUZZ_MAX_TOKENS 8U
#define FUZZ_ARGV_SLOTS (FUZZ_MAX_TOKENS + 1U)

static void
fuzz_no_usage(FILE *stream)
{
	(void)stream;
}

/* All optional filters are enabled so every shared rule is reachable from the
 * fuzzed vector; print_usage is a no-op to keep syslog/stdout out of the loop. */
static const struct sessd_client_parse_spec fuzz_spec = {
	.program_name = "fuzz_last2",
	.print_usage = fuzz_no_usage,
	.allow_user = true,
	.allow_limit = true,
	.allow_bounds = true,
	.allow_file = true,
};

/**
 * check_client_contract() - pin the parser behaviours the harness promises.
 *
 * These are fixed vectors, not fuzz-dependent, so a regression in exit codes
 * or in the empty-placeholder handling is found on the very first input.
 */
static void
check_client_contract(void)
{
	char                             program[] = "fuzz_last2";
	char                             help[] = "--help";
	char                             version[] = "--version";
	char                             bogus[] = "--bogus";
	char                             user[] = "--user";
	char                             socket_eq[] = "--socket=/tmp/fuzz.sock";
	char                             empty[] = "";
	char                            *help_argv[] = { program, help, NULL };
	char                            *version_argv[] = { program, version, NULL };
	char                            *unknown_argv[] = { program, bogus, NULL };
	char                            *missing_argv[] = { program, user, NULL };
	char                            *socket_argv[] = { program, socket_eq, NULL };
	char                            *empty_argv[] = { empty, empty, NULL };
	struct sessd_client_command_line out;
	enum sessd_client_parse_status   status;
	int                              exit_code;
	int64_t                          timestamp_us;

	status = sessd_client_parse_args(2, help_argv, &fuzz_spec, &out, &exit_code);
	FUZZ_CHECK(status == SESSD_CLIENT_PARSE_EXIT && exit_code == 0);

	status = sessd_client_parse_args(2, version_argv, &fuzz_spec, &out, &exit_code);
	FUZZ_CHECK(status == SESSD_CLIENT_PARSE_EXIT && exit_code == 0);

	status = sessd_client_parse_args(2, unknown_argv, &fuzz_spec, &out, &exit_code);
	FUZZ_CHECK(status == SESSD_CLIENT_PARSE_EXIT && exit_code == 2);

	status = sessd_client_parse_args(2, missing_argv, &fuzz_spec, &out, &exit_code);
	FUZZ_CHECK(status == SESSD_CLIENT_PARSE_EXIT && exit_code == 2);

	status = sessd_client_parse_args(2, socket_argv, &fuzz_spec, &out, &exit_code);
	FUZZ_CHECK(status == SESSD_CLIENT_PARSE_CONTINUE && exit_code == 0);
	FUZZ_CHECK(strcmp(out.socket_path, "/tmp/fuzz.sock") == 0);

	/* An empty argv[0] is never parsed, and an empty token must not match the
	 * empty short_name placeholder of the long-only --socket rule: both cases
	 * must land on the unknown-option usage error (2), never on CONTINUE. */
	status = sessd_client_parse_args(2, empty_argv, &fuzz_spec, &out, &exit_code);
	FUZZ_CHECK(status == SESSD_CLIENT_PARSE_EXIT && exit_code == 2);

	/* Date-only detection uses the grammar, not the string length: a
	 * 10-character @epoch is an instant and must not gain a whole day. */
	FUZZ_CHECK(!sessd_client_until_is_date_only("@999999999"));
	FUZZ_CHECK(sessd_client_until_is_date_only("2020-01-01"));
	FUZZ_CHECK(!sessd_client_until_is_date_only("2020-01-01T00:00:00"));
	FUZZ_CHECK(sessd_client_parse_timestamp("@999999999", &timestamp_us) == 0);
	FUZZ_CHECK(timestamp_us == INT64_C(999999999) * SESSD_USEC_PER_SECOND);
}

/** check_daemon_contract() - pin the daemon-side cli_parse() error vocabulary. */
static void
check_daemon_contract(void)
{
	char               program[] = "sessd";
	char               config[] = "--config";
	char               config_path[] = "/etc/sessd.conf";
	char               config_eq[] = "--config=/etc/sessd.conf";
	char               stray[] = "stray";
	char              *ok_argv[] = { program, config, config_path, NULL };
	char              *eq_argv[] = { program, config_eq, NULL };
	char              *pos_argv[] = { program, stray, NULL };
	struct cli_options out;

	FUZZ_CHECK(cli_parse(3, ok_argv, &out) == 0);
	FUZZ_CHECK(out.error_code == CLI_OK);
	FUZZ_CHECK(strcmp(out.config_path, "/etc/sessd.conf") == 0);

	FUZZ_CHECK(cli_parse(2, eq_argv, &out) == -EINVAL);
	FUZZ_CHECK(out.error_code == CLI_ERR_UNSUPPORTED_SYNTAX);

	FUZZ_CHECK(cli_parse(2, pos_argv, &out) == -EINVAL);
	FUZZ_CHECK(out.error_code == CLI_ERR_UNEXPECTED_POSITIONAL);
}

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;
	/* --version writes one line to stdout on every hit; discard it so a long
	 * fuzz run does not drown the runner in output. Usage errors still print
	 * to stderr, where libFuzzer reports findings and stats. The client printf
	 * wrapper tolerates a stream that cannot be written. */
	if (freopen("/dev/null", "w", stdout) == NULL) {
		return 1;
	}
	check_client_contract();
	check_daemon_contract();
	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char                             buf[FUZZ_MAX_INPUT + 2U];
	char                            *tokens[FUZZ_MAX_TOKENS];
	char                            *argv[FUZZ_ARGV_SLOTS + 1U];
	char                             program[] = "fuzz_last2";
	struct sessd_client_command_line client;
	struct cli_options               daemon;
	enum sessd_client_parse_status   status;
	size_t                           count = 0;
	size_t                           start = 0;
	int                              argc;
	int                              exit_code = -1;
	int                              rc;

	if (size > FUZZ_MAX_INPUT) {
		return 0;
	}
	memcpy(buf, data, size);
	buf[size] = '\0';
	buf[size + 1U] = '\0';

	/* Split on NUL and space. Consecutive separators deliberately yield empty
	 * tokens so the empty-placeholder lookup stays covered by the fuzz loop. */
	for (size_t index = 0; index <= size && count < FUZZ_MAX_TOKENS; ++index) {
		if (index == size || data[index] == '\0' || data[index] == ' ') {
			buf[index] = '\0';
			tokens[count++] = &buf[start];
			start = index + 1U;
		}
	}

	argv[0] = program;
	for (size_t index = 0; index < count; ++index) {
		argv[index + 1U] = tokens[index];
	}
	argc = (int)(count + 1U);

	status = sessd_client_parse_args(argc, argv, &fuzz_spec, &client, &exit_code);
	if (status == SESSD_CLIENT_PARSE_CONTINUE) {
		FUZZ_CHECK(exit_code == 0);
		FUZZ_CHECK(client.socket_path != NULL);
		FUZZ_CHECK(strnlen(client.socket_path, FUZZ_MAX_INPUT + 2U) < FUZZ_MAX_INPUT + 2U);
		if (client.has_limit) {
			FUZZ_CHECK(client.limit <= (size_t)INT64_MAX);
		}
	} else {
		FUZZ_CHECK(status == SESSD_CLIENT_PARSE_EXIT);
		FUZZ_CHECK(exit_code == 0 || exit_code == 2);
	}

	rc = cli_parse(argc, argv, &daemon);
	FUZZ_CHECK(rc == 0 || rc == -EINVAL);
	if (rc == 0) {
		FUZZ_CHECK(daemon.error_code == CLI_OK);
		if (daemon.config_path != NULL) {
			FUZZ_CHECK(strnlen(daemon.config_path, FUZZ_MAX_INPUT + 2U) <
			           FUZZ_MAX_INPUT + 2U);
		}
	} else {
		FUZZ_CHECK(daemon.error_code != CLI_OK);
	}
	return 0;
}
