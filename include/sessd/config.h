/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_CONFIG_H
#define SESSD_CONFIG_H

#include <stdbool.h>
#include <syslog.h>

#include "sessd/common.h"

/* Defaults match the documented system layout and the FHS paths used by the
 * packaged unit. Section names are short ASCII identifiers; 64 bytes leaves
 * room for a future name without another allocation. */
#define SESSD_CONFIG_DEFAULT_DB_PATH "/var/lib/sessd/history.db"
#define SESSD_CONFIG_DEFAULT_SOCKET_PATH "/run/sessd/io.sessd"
#define SESSD_CONFIG_DEFAULT_LOG_LEVEL LOG_INFO
#define SESSD_CONFIG_DEFAULT_PRUNE_AFTER_DAYS 365U
#define SESSD_CONFIG_DEFAULT_WTMP_PATH "/var/log/wtmp"
#define SESSD_CONFIG_DEFAULT_BTMP_PATH "/var/log/btmp"
/* A line can hold a maximum-length path plus a key, separator, and comment.
 * The parser uses a fixed fgets() buffer (not getline()), so an overlong line
 * is rejected with a parse error instead of growing an allocation without
 * bound; 8192 bytes is twice the largest path plus section/key overhead. */
#define SESSD_CONFIG_MAX_LINE_LEN 8192U
#define SESSD_CONFIG_MAX_SECTION_LEN 64U

/**
 * enum sessd_live_state_mode - startup source for the live-session view.
 *
 * AUTO tries systemd-logind and falls back to standalone with a warning.
 * SYSTEMD requires logind and fails startup when it is unavailable.
 * STANDALONE uses only PAM rows and PID monitoring. The choice is startup-only;
 * there is no runtime switching.
 */
enum sessd_live_state_mode {
	SESSD_LIVE_STATE_AUTO = 0,
	SESSD_LIVE_STATE_SYSTEMD = 1,
	SESSD_LIVE_STATE_STANDALONE = 2,
};

/**
 * enum config_error_code - why sessd_config_load() rejected a file.
 *
 * The codes stay separate so the daemon can tell an operator what to fix in
 * the file instead of just saying "bad config". IO is an open/read failure.
 * INVALID_SYNTAX is a malformed section header or a line with no '='.
 * INVALID_VALUE is a bad boolean or live_state value, while INVALID_LOG_LEVEL
 * is kept apart for log_level because that value comes from syslog.h and its
 * accepted range is not obvious from the file. PATH_TOO_LONG means a path
 * reached SESSD_MAX_PATH_LEN, which is a hard buffer limit we cannot grow.
 * CONFIG_OK means the file was read and parsed cleanly; it is the zero value.
 */
enum config_error_code {
	CONFIG_OK = 0,
	CONFIG_ERR_IO,
	CONFIG_ERR_INVALID_SYNTAX,
	CONFIG_ERR_INVALID_VALUE,
	CONFIG_ERR_INVALID_LOG_LEVEL,
	CONFIG_ERR_PATH_TOO_LONG,
};

/**
 * struct sessd_config - resolved daemon configuration.
 *
 * Filled by sessd_config_load(); all strings are fixed NUL-terminated buffers
 * owned by the struct. db_path and socket_path are absolute or relative to the
 * process working directory (never to the config file); realpath() is not
 * applied. log_level is a syslog priority. live_state is the startup mode.
 * shadow_wtmp/shadow_btmp enable the legacy writers, and the shadow_*_path
 * fields are their targets.
 *
 * ignored_keys counts unknown keys/sections (reported once after logging is
 * initialized, not fatal). error_line is the 1-based line of the last parse
 * error (0 when none); error_code is the matching enum. loaded_file is true
 * only when a file was opened and parsed successfully; it is false for
 * defaults and for every load error.
 *
 * The four fixed path buffers make this struct roughly 16 KiB. It is intended
 * for a single long-lived instance in the daemon, not for stack allocation on
 * a hot path or recursive callers.
 */
struct sessd_config {
	char                       db_path[SESSD_MAX_PATH_LEN];
	char                       socket_path[SESSD_MAX_PATH_LEN];
	int                        log_level;
	unsigned int               prune_after_days;
	enum sessd_live_state_mode live_state;
	bool                       shadow_wtmp;
	bool                       shadow_btmp;
	char                       shadow_wtmp_path[SESSD_MAX_PATH_LEN];
	char                       shadow_btmp_path[SESSD_MAX_PATH_LEN];
	size_t                     ignored_keys;
	size_t                     error_line;
	enum config_error_code     error_code;
	bool                       loaded_file;
};

/**
 * sessd_config_load() - load INI configuration or apply defaults.
 * @param path optional config path; NULL means "use defaults".
 * @param out  receives the configuration. Defaults are applied before parsing.
 *
 * A missing file is an error when `path` is non-NULL. Relative paths are
 * resolved against the process working directory, not against the config
 * file, and are used as written (no realpath()).
 *
 * @return 0 on success, negative errno on failure.
 */
int sessd_config_load(const char *path, struct sessd_config *out);

/**
 * sessd_config_error_string() - stable description for a config error.
 *
 * @param code error code from sessd_config_load().
 *
 * @return a static string; never NULL. Unknown values return a generic
 *         description instead of dereferencing the enum.
 */
const char *sessd_config_error_string(enum config_error_code code);

#endif /* SESSD_CONFIG_H */
