/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "client_common.h"

static int
test_formatting(void)
{
	char text[64];

	sessd_client_format_time(INT64_C(1700000000000000), false, text, sizeof(text));
	ASSERT_TRUE(text[0] != '\0');
	sessd_client_format_time(INT64_C(1700000000000000), true, text, sizeof(text));
	ASSERT_TRUE(strstr(text, ":") != NULL);
	sessd_client_format_time(INT64_C(1700000000000000), false, NULL, 0);
	sessd_client_format_clock(INT64_C(1700000000000000), text, sizeof(text));
	ASSERT_TRUE(strlen(text) == 5U);
	sessd_client_format_time(INT64_C(1700000000000000), false, text, 2U);
	ASSERT_TRUE(strcmp(text, "-") == 0);
	sessd_client_format_clock(INT64_C(1700000000000000), text, 2U);
	ASSERT_TRUE(strcmp(text, "-") == 0);

	sessd_client_format_duration(0, text, sizeof(text));
	ASSERT_TRUE(strcmp(text, "00:00") == 0);
	sessd_client_format_duration(INT64_C(3661000000), text, sizeof(text));
	ASSERT_TRUE(strcmp(text, "01:01") == 0);
	sessd_client_format_duration(INT64_C(2) * INT64_C(86400000000), text, sizeof(text));
	ASSERT_TRUE(strcmp(text, "2d+00:00") == 0);
	sessd_client_format_duration(-1, text, sizeof(text));
	ASSERT_TRUE(strcmp(text, "00:00") == 0);
	sessd_client_format_duration(-INT64_C(1000000), text, sizeof(text));
	ASSERT_TRUE(strcmp(text, "00:00") == 0);
	sessd_client_format_duration(0, NULL, 0);

	sessd_client_format_idle(0, false, text, sizeof(text));
	ASSERT_TRUE(strcmp(text, "?") == 0);
	sessd_client_format_idle(0, true, text, sizeof(text));
	ASSERT_TRUE(strcmp(text, "0") == 0);
	sessd_client_format_idle(INT64_C(125000000), true, text, sizeof(text));
	ASSERT_TRUE(strcmp(text, "00:02") == 0);
	sessd_client_format_idle(0, false, NULL, 0);

	sessd_client_format_user("alice", "", text, sizeof(text));
	ASSERT_TRUE(strcmp(text, "alice") == 0);
	sessd_client_format_user("alice", NULL, text, sizeof(text));
	ASSERT_TRUE(strcmp(text, "alice") == 0);
	sessd_client_format_user("alice",
	                         "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	                         text, sizeof(text));
	ASSERT_TRUE(strcmp(text, "alice (container:01234567)") == 0);
	sessd_client_format_user("alice", "lxc-name", text, sizeof(text));
	ASSERT_TRUE(strcmp(text, "alice (container:lxc-name)") == 0);
	sessd_client_format_user(NULL, "", text, sizeof(text));
	ASSERT_TRUE(text[0] == '\0');
	sessd_client_format_user("alice", "", NULL, 0);
	return 0;
}

static int
test_parse_shared_options(void)
{
	static const struct sessd_client_parse_spec spec = {
		.program_name = "test-tool",
		.print_usage = NULL,
		.allow_user = true,
		.allow_limit = true,
		.allow_bounds = true,
	};
	char                             arg0[] = "test-tool";
	char                             arg1[] = "--json";
	char                             arg2[] = "--socket";
	char                             arg3[] = "/tmp/golden.sock";
	char                             arg4[] = "-u";
	char                             arg5[] = "alice";
	char                             arg6[] = "-n";
	char                             arg7[] = "0";
	char                             arg8[] = "--since";
	char                             arg9[] = "2024-01-01";
	char                             arg10[] = "--until";
	char                             arg11[] = "2024-01-02";
	char                            *argv[] = { arg0, arg1, arg2, arg3,  arg4,  arg5, arg6,
	                                            arg7, arg8, arg9, arg10, arg11, NULL };
	struct sessd_client_command_line cli = { 0 };
	int                              exit_code = -1;

	ASSERT_EQ_INT(sessd_client_parse_args((int)(sizeof(argv) / sizeof(argv[0])) - 1, argv,
	                                      &spec, &cli, &exit_code),
	              SESSD_CLIENT_PARSE_CONTINUE);
	ASSERT_TRUE(cli.json);
	ASSERT_TRUE(strcmp(cli.socket_path, "/tmp/golden.sock") == 0);
	ASSERT_TRUE(strcmp(cli.user, "alice") == 0);
	ASSERT_TRUE(cli.has_limit);
	ASSERT_TRUE(cli.limit == 0U);
	ASSERT_TRUE(strcmp(cli.since_text, "2024-01-01") == 0);
	ASSERT_TRUE(strcmp(cli.until_text, "2024-01-02") == 0);

	{
		char                             equals_arg0[] = "test-tool";
		char                             equals_arg1[] = "--socket=/tmp/equals.sock";
		char                            *equals[] = { equals_arg0, equals_arg1, NULL };
		struct sessd_client_command_line equals_cli = { 0 };

		ASSERT_EQ_INT(sessd_client_parse_args(2, equals, &spec, &equals_cli, &exit_code),
		              SESSD_CLIENT_PARSE_CONTINUE);
		ASSERT_TRUE(strcmp(equals_cli.socket_path, "/tmp/equals.sock") == 0);
	}
	return 0;
}

static int
test_parse_file_option(void)
{
	static const struct sessd_client_parse_spec spec = {
		.program_name = "test-tool",
		.print_usage = NULL,
		.allow_file = true,
	};
	char  short_arg0[] = "test-tool";
	char  short_arg1[] = "-f";
	char  short_arg2[] = "/tmp/legacy.wtmp";
	char *short_argv[] = { short_arg0, short_arg1, short_arg2, NULL };
	char  long_arg0[] = "test-tool";
	char  long_arg1[] = "--file";
	char  long_arg2[] = "/tmp/rotated.wtmp";
	char *long_argv[] = { long_arg0, long_arg1, long_arg2, NULL };
	struct sessd_client_command_line cli = { 0 };
	int                              exit_code = -1;

	ASSERT_EQ_INT(sessd_client_parse_args(3, short_argv, &spec, &cli, &exit_code),
	              SESSD_CLIENT_PARSE_CONTINUE);
	ASSERT_TRUE(strcmp(cli.file_path, "/tmp/legacy.wtmp") == 0);
	ASSERT_EQ_INT(sessd_client_parse_args(3, long_argv, &spec, &cli, &exit_code),
	              SESSD_CLIENT_PARSE_CONTINUE);
	ASSERT_TRUE(strcmp(cli.file_path, "/tmp/rotated.wtmp") == 0);
	return 0;
}

static int
test_json_helpers(void)
{
	json_t *object = json_object();
	json_t *array = json_array();

	ASSERT_TRUE(object != NULL && array != NULL);
	ASSERT_EQ_INT(json_object_set_new(object, "text", json_string("value")), 0);
	ASSERT_EQ_INT(json_object_set_new(object, "number", json_integer(42)), 0);
	ASSERT_EQ_INT(json_object_set_new(object, "flag", json_true()), 0);
	ASSERT_EQ_INT(json_object_set_new(object, "wrong", array), 0);
	ASSERT_TRUE(strcmp(sessd_client_json_string(object, "text"), "value") == 0);
	ASSERT_TRUE(strcmp(sessd_client_json_string(object, "number"), "") == 0);
	ASSERT_TRUE(strcmp(sessd_client_json_string(object, "missing"), "") == 0);
	ASSERT_EQ_INT((int)sessd_client_json_int(object, "number"), 42);
	ASSERT_EQ_INT((int)sessd_client_json_int(object, "text"), 0);
	ASSERT_TRUE(sessd_client_json_bool(object, "flag"));
	ASSERT_TRUE(!sessd_client_json_bool(object, "text"));
	ASSERT_TRUE(!sessd_client_json_bool(object, "missing"));
	json_decref(object);
	return 0;
}

static int
test_request_guards(void)
{
	json_t *response = NULL;

	ASSERT_EQ_INT(sessd_client_request(NULL, "io.sessd.Who", NULL, &response, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_client_request("/tmp/sessd-no-such-client-socket", "io.sessd.Who", NULL,
	                                   &response, NULL),
	              -ENOENT);
	ASSERT_TRUE(response == NULL);
	return 0;
}

static int
make_server(const char *path)
{
	struct sockaddr_un address = { 0 };
	int                fd;

	(void)unlink(path);
	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	ASSERT_TRUE(fd >= 0);
	address.sun_family = AF_UNIX;
	for (size_t index = 0; index <= strlen(path); ++index) {
		address.sun_path[index] = path[index];
	}
	ASSERT_EQ_INT(bind(fd, (const struct sockaddr *)&address, sizeof(address)), 0);
	ASSERT_EQ_INT(listen(fd, 4), 0);
	return fd;
}

static pid_t
start_server(int listener, const char *reply, size_t reply_length, int delay_ms,
             bool close_without_reply)
{
	pid_t pid = fork();

	ASSERT_TRUE(pid >= 0);
	if (pid == 0) {
		int    client = accept(listener, NULL, NULL);
		size_t sent = 0;

		(void)close(listener);
		if (client >= 0) {
			char request[4096];
			bool complete = false;

			/* Read until the NUL terminator, because Varlink frames a request
			 * with it. One read() can stop in the middle of a frame, so a
			 * single read would reply before the full request arrived. */
			while (!complete) {
				ssize_t count = read(client, request, sizeof(request));

				if (count <= 0) {
					break;
				}
				complete = memchr(request, '\0', (size_t)count) != NULL;
			}
		}
		if (delay_ms > 0) {
			struct timespec delay = {
				.tv_sec = delay_ms / 1000,
				.tv_nsec = (long)(delay_ms % 1000) * 1000000L,
			};

			(void)nanosleep(&delay, NULL);
		}
		if (!close_without_reply && client >= 0) {
			while (sent < reply_length) {
				ssize_t count = write(client, reply + sent, reply_length - sent);

				if (count <= 0) {
					break;
				}
				sent += (size_t)count;
			}
		}
		if (client >= 0) {
			(void)close(client);
		}
		_exit(0);
	}
	(void)close(listener);
	return pid;
}

static int
run_request(const char *reply, size_t reply_length, int delay_ms, bool close_without_reply,
            int timeout_ms, json_t **out_response, char **out_error)
{
	char  directory[] = "/tmp/sessd-client-XXXXXX";
	char  path[sizeof(directory) + 16];
	pid_t child;
	int   listener;
	int   rc;

	ASSERT_TRUE(mkdtemp(directory) != NULL);
	(void)snprintf(path, sizeof(path), "%s/io.sessd", directory);
	listener = make_server(path);
	child = start_server(listener, reply, reply_length, delay_ms, close_without_reply);
	if (timeout_ms < 0) {
		rc = sessd_client_request(path, "io.sessd.Who", NULL, out_response, out_error);
	} else {
		rc = sessd_client_request_timeout(path, "io.sessd.Who", NULL, timeout_ms,
		                                  out_response, out_error);
	}
	ASSERT_TRUE(waitpid(child, NULL, 0) == child);
	(void)unlink(path);
	(void)rmdir(directory);
	return rc;
}

static int
test_request_success(void)
{
	static const char reply[] = "{\"parameters\":{\"ok\":true}}\0";
	json_t           *response = NULL;
	char             *error = NULL;

	ASSERT_EQ_INT(run_request(reply, sizeof(reply) - 1U, 0, false, 1000, &response, &error), 0);
	ASSERT_TRUE(response != NULL);
	ASSERT_TRUE(error == NULL);
	ASSERT_TRUE(json_is_true(json_object_get(json_object_get(response, "parameters"), "ok")));
	json_decref(response);
	return 0;
}

static int
test_request_error_response(void)
{
	static const char reply[] =
		"{\"error\":\"io.sessd.Error.NotFound\",\"parameters\":{\"detail\":\"missing\"}}\0";
	json_t *response = NULL;
	char   *error = NULL;

	ASSERT_EQ_INT(run_request(reply, sizeof(reply) - 1U, 0, false, 1000, &response, &error),
	              -EIO);
	ASSERT_TRUE(response == NULL);
	ASSERT_TRUE(error != NULL);
	ASSERT_TRUE(strcmp(error, "io.sessd.Error.NotFound: missing") == 0);
	free(error);

	error = NULL;
	ASSERT_EQ_INT(run_request(reply, sizeof(reply) - 1U, 0, false, 1000, &response, NULL),
	              -EIO);
	ASSERT_TRUE(response == NULL);
	return 0;
}

static int
test_request_error_without_detail(void)
{
	static const char reply[] = "{\"error\":\"io.sessd.Error.Internal\",\"parameters\":{}}\0";
	json_t           *response = NULL;
	char             *error = NULL;

	ASSERT_EQ_INT(run_request(reply, sizeof(reply) - 1U, 0, false, 1000, &response, &error),
	              -EIO);
	ASSERT_TRUE(error != NULL);
	ASSERT_TRUE(strcmp(error, "io.sessd.Error.Internal") == 0);
	free(error);
	return 0;
}

static int
test_request_error_without_parameters(void)
{
	static const char reply[] = "{\"error\":\"io.sessd.Error.Internal\"}\0";
	json_t           *response = NULL;
	char             *error = NULL;

	ASSERT_EQ_INT(run_request(reply, sizeof(reply) - 1U, 0, false, 1000, &response, &error),
	              -EIO);
	ASSERT_TRUE(response == NULL);
	ASSERT_TRUE(error != NULL);
	ASSERT_TRUE(strcmp(error, "io.sessd.Error.Internal") == 0);
	free(error);
	return 0;
}

static int
test_request_malformed_json(void)
{
	static const char reply[] = "garbage\0";
	json_t           *response = NULL;

	ASSERT_EQ_INT(run_request(reply, sizeof(reply) - 1U, 0, false, 1000, &response, NULL),
	              -EPROTO);
	ASSERT_TRUE(response == NULL);
	return 0;
}

static int
test_request_eof(void)
{
	json_t *response = NULL;

	ASSERT_EQ_INT(run_request(NULL, 0, 0, true, 1000, &response, NULL), -ECONNRESET);
	ASSERT_TRUE(response == NULL);
	return 0;
}

static int
test_request_timeout(void)
{
	json_t *response = NULL;
	int     rc;

	rc = run_request(NULL, 0, 500, true, 100, &response, NULL);
	ASSERT_TRUE(rc == -EAGAIN || rc == -ETIMEDOUT || rc == -EWOULDBLOCK);
	ASSERT_TRUE(response == NULL);
	return 0;
}

static int
test_request_oversized_response(void)
{
	size_t  length = 1024U * 1024U + 1024U;
	char   *reply = malloc(length);
	json_t *response = NULL;

	ASSERT_TRUE(reply != NULL);
	for (size_t index = 0; index < length; ++index) {
		reply[index] = 'a';
	}
	{
		int rc = run_request(reply, length, 0, false, 2000, &response, NULL);

		free(reply);
		ASSERT_EQ_INT(rc, -EMSGSIZE);
	}
	ASSERT_TRUE(response == NULL);
	return 0;
}

static int
test_request_default_timeout(void)
{
	json_t *response = NULL;
	int     rc;

	rc = run_request(NULL, 0, 5100, true, -1, &response, NULL);
	ASSERT_TRUE(rc == -EAGAIN || rc == -ETIMEDOUT || rc == -EWOULDBLOCK);
	ASSERT_TRUE(response == NULL);
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_parse_shared_options),
	RUN_TEST(test_parse_file_option),
	RUN_TEST(test_formatting),
	RUN_TEST(test_json_helpers),
	RUN_TEST(test_request_guards),
	RUN_TEST(test_request_success),
	RUN_TEST(test_request_error_response),
	RUN_TEST(test_request_error_without_detail),
	RUN_TEST(test_request_error_without_parameters),
	RUN_TEST(test_request_malformed_json),
	RUN_TEST(test_request_eof),
	RUN_TEST(test_request_timeout),
	RUN_TEST(test_request_default_timeout),
	RUN_TEST(test_request_oversized_response),
};

TEST_MAIN(cases)
