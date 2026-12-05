/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_CLIENT_COMMON_H
#define SESSD_CLIENT_COMMON_H

#include <jansson.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define SESSD_CLIENT_DEFAULT_SOCKET "/run/sessd/io.sessd"
#define SESSD_CLIENT_DEFAULT_TIMEOUT_MS 5000

/**
 * sessd_client_request() - call one Varlink method over the UNIX socket.
 * @socket_path: daemon socket.
 * @method: Varlink method name.
 * @parameters: request parameters; NULL means an empty object.
 * @out_response: receives the parsed response object; caller decrefs.
 * @out_error: on an io.sessd.Error response, receives a malloc'ed description.
 *
 * Return: 0 on success, negative errno on transport/JSON failure, or -EIO for
 * a Varlink error response.
 */
int sessd_client_request(const char *socket_path, const char *method, json_t *parameters,
                         json_t **out_response, char **out_error);

/**
 * sessd_client_request_timeout() - same call with an explicit deadline.
 *
 * Internal entry point used by tests; the CLI always uses the default timeout.
 * @param timeout_ms total connect/read/write budget in milliseconds.
 */
int sessd_client_request_timeout(const char *socket_path, const char *method, json_t *parameters,
                                 int timeout_ms, json_t **out_response, char **out_error);

/**
 * sessd_client_print_json() - print a JSON value with stable indentation.
 *
 * Indentation is two spaces and ASCII-only on purpose: golden tests and
 * shell pipelines compare this text byte by byte, so changing the dump flags
 * later would break them even though the JSON is still valid.
 */
int sessd_client_print_json(json_t *value);

/**
 * sessd_client_printf() - formatted output with a checked vfprintf call.
 *
 * The wrapper exists so there is one place that handles a failing vfprintf,
 * e.g. a closed stdout. There is no useful recovery for the caller here, so
 * the error is swallowed instead of checked at every call site.
 */
void sessd_client_printf(FILE *stream, const char *format, ...);

/**
 * sessd_client_parse_timestamp() - parse an epoch or YYYY-MM-DD[THH:MM:SS].
 */
int sessd_client_parse_timestamp(const char *text, int64_t *out_us);

/**
 * sessd_client_until_is_date_only() - detect the date-only timestamp grammar.
 *
 * A date-only bound (YYYY-MM-DD) covers the whole day, so callers extend it
 * to the final microsecond of that day. Detection uses the grammar, not the
 * string length: a 10-character @epoch such as @999999999 is a valid epoch
 * and must not be extended. Checking the length alone would turn that epoch
 * into a whole extra day of results, and the code assume nobody notices.
 */
bool sessd_client_until_is_date_only(const char *text);

/**
 * sessd_client_format_time() - local time, e.g. "Mon Mar 17 12:00".
 */
void sessd_client_format_time(int64_t timestamp_us, bool with_seconds, char *out, size_t size);

/**
 * sessd_client_format_clock() - local HH:MM.
 */
void sessd_client_format_clock(int64_t timestamp_us, char *out, size_t size);

/**
 * sessd_client_format_duration() - e.g. "00:05" or "2d+03:04".
 *
 * Short durations stay as MM:SS because that is what a human scanning a
 * session list reads fastest; the "Nd+HH:MM" form only appears once the
 * value spans days, to keep the column from growing without a good reason.
 */
void sessd_client_format_duration(int64_t duration_us, char *out, size_t size);

/**
 * sessd_client_format_idle() - "?", "0", or "HH:MM".
 *
 * The known flag is separate from the value: idle 0 (just started) and
 * idle unknown (no data for that session) both print differently, and a
 * plain -1 sentinel would mix up these two cases in the output.
 */
void sessd_client_format_idle(int64_t idle_us, bool known, char *out, size_t size);

/**
 * sessd_client_format_user() - append a container suffix for human output.
 *
 * A 64-hex container ID is shortened to 8 characters; LXC/nspawn names are
 * shown in full. The 8-character cut keeps the fixed-width `last` columns
 * readable, and it is enough to tell containers apart in the common case.
 * The suffix is "(container:<id>)". An empty container leaves the user
 * unchanged, because an empty suffix would only add noise to plain logins.
 */
void sessd_client_format_user(const char *user, const char *container, char *out, size_t size);

const char *sessd_client_json_string(json_t *object, const char *key);
int64_t     sessd_client_json_int(json_t *object, const char *key);
bool        sessd_client_json_bool(json_t *object, const char *key);

/**
 * struct sessd_client_command_line - options shared by the client binaries.
 *
 * Options that take a string keep a borrowed pointer into argv.  Parsing does
 * not validate timestamps or resolve anything; the caller owns that policy.
 */
struct sessd_client_command_line {
	const char *socket_path;
	const char *user;
	const char *since_text;
	const char *until_text;
	const char *file_path;
	size_t      limit;
	bool        has_limit;
	bool        json;
};

/**
 * struct sessd_client_parse_spec - per-program parser policy.
 *
 * print_usage is called on --help and after a usage error, so it must be safe
 * to call on stderr as well as stdout. Optional filters are enabled per
 * program so an unsupported option is a normal "unknown option" error; this
 * is not a bug in the parser, it is how a shared CLI keeps each binary's
 * surface small.
 */
struct sessd_client_parse_spec {
	const char *program_name;
	void (*print_usage)(FILE *stream);
	bool allow_user;
	bool allow_limit;
	bool allow_bounds;
	bool allow_file;
};

enum sessd_client_parse_status {
	SESSD_CLIENT_PARSE_CONTINUE = 0,
	SESSD_CLIENT_PARSE_EXIT = 1,
};

/**
 * sessd_client_parse_args() - parse the shared client options.
 * @param spec parser policy, including program name and usage callback.
 * @param out receives borrowed option values; socket_path defaults.
 * @param exit_code receives 0 for help/version and 2 for usage errors.
 *
 * Return: CONTINUE to run the command, EXIT to return exit_code immediately.
 */
enum sessd_client_parse_status sessd_client_parse_args(int argc, char **argv,
                                                       const struct sessd_client_parse_spec *spec,
                                                       struct sessd_client_command_line     *out,
                                                       int *exit_code);

/**
 * sessd_client_usage_error() - report a usage error and print the usage text.
 *
 * Return: 2, the conventional client usage exit status.
 */
int sessd_client_usage_error(const struct sessd_client_parse_spec *spec, const char *message);

#endif /* SESSD_CLIENT_COMMON_H */
