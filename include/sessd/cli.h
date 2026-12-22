/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_CLI_H
#define SESSD_CLI_H

#include <stdbool.h>

/**
 * enum cli_error_code - why daemon argument parsing failed.
 *
 * The codes are kept apart so the caller can print a precise hint instead of
 * one generic "bad arguments" line. UNKNOWN_OPTION is a flag we do not know,
 * MISSING_VALUE is --config with no following value, UNSUPPORTED_SYNTAX covers
 * --config=PATH and short options, UNEXPECTED_POSITIONAL is a bare argument,
 * and PATH_TOO_LONG is a path that will not fit our buffer. cli_parse() also
 * records the offending token in cli_options.error_arg, because the code alone
 * does not tell the user which token to fix. CLI_OK means parsing succeeded,
 * so it is the only zero value and never reaches an error path.
 */
enum cli_error_code {
	CLI_OK = 0,
	CLI_ERR_UNKNOWN_OPTION,
	CLI_ERR_MISSING_VALUE,
	CLI_ERR_UNSUPPORTED_SYNTAX,
	CLI_ERR_UNEXPECTED_POSITIONAL,
	CLI_ERR_PATH_TOO_LONG,
};

/**
 * struct cli_options - parsed daemon arguments.
 *
 * Filled by cli_parse(); config_path and error_arg are borrowed pointers into
 * argv and must not be freed. foreground/show_help/show_version are booleans.
 * error_code is CLI_OK or the parse failure, and error_arg is the offending
 * token (NULL when not applicable).
 */
struct cli_options {
	bool foreground;
	bool show_help;
	bool show_version;
	/* Borrowed pointer into argv; caller must not free it. NULL if unset. */
	const char *config_path;
	/* CLI_OK on success; a CLI_ERR_* value on failure. */
	enum cli_error_code error_code;
	/* Borrowed pointer into argv; the offending token, or NULL. */
	const char *error_arg;
};

/**
 * cli_usage() - return the daemon usage text.
 *
 * The text documents that --config takes a separate value, that the last
 * --config wins, and that --config=PATH, short options, and positional
 * arguments are rejected.
 * @return a static NUL-terminated usage string; never NULL.
 */
const char *cli_usage(void);

/**
 * cli_usage_short() - return the one-line usage hint for CLI errors.
 *
 * @return a static NUL-terminated hint; never NULL.
 */
const char *cli_usage_short(void);

/**
 * cli_parse() - parse daemon arguments without performing any I/O.
 * @param argc argument count.
 * @param argv argument vector; config_path and error_arg borrow from it.
 * @param out  parser output; zeroed before parsing.
 *
 * The parser never opens files, reads the environment, logs, or prints. The
 * caller decides how to render help, version, and error messages.
 *
 * @return 0 on success, -EINVAL on any parse error. On error,
 * out->error_code and out->error_arg describe the failure.
 */
int cli_parse(int argc, char **argv, struct cli_options *out);

#endif /* SESSD_CLI_H */
