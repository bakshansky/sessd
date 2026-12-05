/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_LOG_H
#define SESSD_LOG_H

#include <stdbool.h>
#include <sys/types.h>
#include <syslog.h>

#define SESSD_LOG_DEFAULT_LEVEL LOG_INFO

#if defined(__GNUC__) || defined(__clang__)
#	define SESSD_PRINTF_FORMAT(format_index, first_argument)                                  \
		__attribute__((format(printf, format_index, first_argument)))
#else
#	define SESSD_PRINTF_FORMAT(format_index, first_argument)
#endif

/**
 * sessd_log_init() - initialize syslog and the foreground stderr mirror.
 * @param foreground     mirror messages to stderr when true.
 * @param syslog_priority highest enabled syslog level (LOG_EMERG..LOG_DEBUG).
 *
 * The priority is validated. The module keeps process-global state because
 * syslog itself is process-global; callers do not share it between threads.
 *
 * @return SESSD_OK on success, -EINVAL for an invalid priority.
 */
int sessd_log_init(bool foreground, int syslog_priority);

/**
 * sessd_log_set_level() - change the runtime maximum priority.
 *
 * @param syslog_priority new maximum, LOG_EMERG..LOG_DEBUG.
 *
 * Used by SIGHUP reload. The priority is validated; the syslog mask and the
 * foreground filter both follow the new value.
 *
 * @return SESSD_OK on success, -EINVAL for an invalid priority.
 */
int sessd_log_set_level(int syslog_priority);

/**
 * sessd_log_shutdown() - flush stderr and close the syslog connection.
 *
 * @return SESSD_OK, or -EIO when flushing stderr fails.
 */
int sessd_log_shutdown(void);

/**
 * sessd_log_error() - log a daemon error at LOG_ERR.
 * @param fmt printf-style format string.
 * @param... format arguments.
 *
 * Fire-and-forget: logging failures do not affect the caller.
 */
void sessd_log_error(const char *fmt, ...) SESSD_PRINTF_FORMAT(1, 2);

/**
 * sessd_log_warn() - log a daemon warning at LOG_WARNING.
 * @param fmt printf-style format string.
 * @param... format arguments.
 *
 * Fire-and-forget: logging failures do not affect the caller.
 */
void sessd_log_warn(const char *fmt, ...) SESSD_PRINTF_FORMAT(1, 2);

/**
 * sessd_log_info() - log daemon information at LOG_INFO.
 * @param fmt printf-style format string.
 * @param... format arguments.
 *
 * Fire-and-forget: logging failures do not affect the caller.
 */
void sessd_log_info(const char *fmt, ...) SESSD_PRINTF_FORMAT(1, 2);

/**
 * sessd_log_debug() - log a daemon debug message at LOG_DEBUG.
 * @param fmt printf-style format string.
 * @param... format arguments.
 *
 * Fire-and-forget: logging failures do not affect the caller.
 */
void sessd_log_debug(const char *fmt, ...) SESSD_PRINTF_FORMAT(1, 2);

/**
 * sessd_log_security() - log a security event through LOG_AUTH.
 * @param priority LOG_EMERG..LOG_DEBUG. Invalid values are clamped to LOG_ERR.
 * @param fmt      printf-style format string.
 * @param...      format arguments.
 *
 * Security events go through LOG_AUTH so that syslog policy can route
 * authentication data separately from daemon diagnostics. Mixing them into
 * LOG_DAEMON would bury auth records among routine noise. The one-shot
 * invalid-priority diagnostic is best-effort: it must not recurse into syslog,
 * or a bad priority would make this function call itself forever.
 */
void sessd_log_security(int priority, const char *fmt, ...) SESSD_PRINTF_FORMAT(2, 3);

/**
 * sessd_log_fatal() - report an unrecoverable startup error.
 *
 * Unlike the other logging helpers, this always mirrors to stderr even before
 * sessd_log_init() has run and regardless of the foreground flag. Privilege
 * checks happen before the logger is available, and a fatal error must be
 * visible to the administrator who started the process.
 *
 * @param fmt printf-style format string.
 * @param... format arguments.
 */
void sessd_log_fatal(const char *fmt, ...) SESSD_PRINTF_FORMAT(1, 2);

/**
 * sessd_log_structured_json() - emit one JSON machine-readable event.
 *
 * The JSON object contains timestamp, level, event, user, pid, and result,
 * plus journald aliases MESSAGE, PRIORITY, SESSD_EVENT, and SESSD_USER. It is
 * sent through syslog (and mirrored to stderr in foreground mode) so it works
 * without linking libsystemd.
 *
 * @param level syslog priority; invalid values are clamped to LOG_ERR.
 * @param event short event name, for example "login" or "prune".
 * @param user  affected user, or NULL/empty when not applicable.
 * @param pid   affected or peer PID, or 0 when unknown.
 * @param result "ok", an error code, or a degraded reason.
 */
void sessd_log_structured_json(int level, const char *event, const char *user, pid_t pid,
                               const char *result);

/**
 * enum sessd_audit_type - audit record classes emitted by sessd.
 *
 * SESSD_AUDIT_LOGIN is a successful login record (AUDIT_USER_LOGIN),
 * SESSD_AUDIT_ERROR is a failed authentication record (AUDIT_USER_ERR), and
 * SESSD_AUDIT_ACCOUNT is an account change or logout record (AUDIT_USER_ACCT).
 */
enum sessd_audit_type {
	SESSD_AUDIT_LOGIN = 0,   /**< successful login */
	SESSD_AUDIT_ERROR = 1,   /**< failed authentication */
	SESSD_AUDIT_ACCOUNT = 2, /**< account change or logout */
};

/**
 * sessd_log_audit() - emit a Linux audit userspace record if libaudit exists.
 *
 * When built without libaudit this is a no-op. Runtime audit_open failures are
 * contained and never affect the session operation.
 *
 * @param type audit class: successful login, failed login, or account change.
 * @param message short description.
 * @param user affected user, or NULL/empty.
 * @param pid affected or peer PID, or 0.
 */
void sessd_log_audit(enum sessd_audit_type type, const char *message, const char *user, pid_t pid);

#endif /* SESSD_LOG_H */
