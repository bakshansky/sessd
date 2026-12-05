/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "sessd/log.h"

#include <errno.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <syslog.h>
#include <time.h>

#ifdef HAVE_AUDIT
#	include <libaudit.h>
#else
#	pragma message("sessd: libaudit is unavailable; sessd_log_audit is a no-op")
#endif

#include "sessd/common.h"

#define SESSD_LOG_IDENT "sessd"
#define SESSD_LOG_STDERR_PREFIX "sessd: [%s] "

static bool g_foreground = false;
static int  g_level = SESSD_LOG_DEFAULT_LEVEL;

/**
 * level_name() - human-readable name for a syslog priority.
 *
 * The stderr mirror uses names instead of numeric levels so a person running
 * sessd in foreground can read it without a syslog decoder; unknown values
 * fall back to "unknown" rather than printing a number that looks valid.
 */
static const char *
level_name(int priority)
{
	switch (priority) {
	case LOG_EMERG:
		return "emerg";
	case LOG_ALERT:
		return "alert";
	case LOG_CRIT:
		return "crit";
	case LOG_ERR:
		return "error";
	case LOG_WARNING:
		return "warn";
	case LOG_NOTICE:
		return "notice";
	case LOG_INFO:
		return "info";
	case LOG_DEBUG:
		return "debug";
	default:
		return "unknown";
	}
}

/**
 * valid_priority() - reject a level that would corrupt the facility bits.
 *
 * vsyslog() packs facility and priority into one int; an out-of-range value
 * from configuration or an API caller must be rejected before that shift,
 * because its not possible to undo a bad facility after the message is sent.
 */
static bool
valid_priority(int priority)
{
	return priority >= LOG_EMERG && priority <= LOG_DEBUG;
}

/**
 * log_emit() - send one message to syslog and, in foreground, to stderr.
 *
 * The level check happens before formatting so filtered messages cost only a
 * comparison. See syslog(3) for the facility/priority encoding.
 */
static void
log_emit(int facility, int priority, const char *fmt, va_list ap)
{
	va_list ap_syslog;
	va_list ap_stderr;

	if (fmt == NULL || priority > g_level) {
		return;
	}

	va_copy(ap_syslog, ap);
	va_copy(ap_stderr, ap);
	unsigned int syslog_priority = (unsigned int)facility | (unsigned int)priority;

	vsyslog((int)syslog_priority, fmt, ap_syslog);
	if (g_foreground) {
		if (fprintf(stderr, SESSD_LOG_STDERR_PREFIX, level_name(priority)) < 0) {
			goto out;
		}
		if (vfprintf(stderr, fmt, ap_stderr) < 0) {
			goto out;
		}
	}

out:
	va_end(ap_syslog);
	va_end(ap_stderr);
}

int
sessd_log_init(bool foreground, int syslog_priority)
{
	if (!valid_priority(syslog_priority)) {
		return -EINVAL;
	}

	g_foreground = foreground;
	g_level = syslog_priority;
	openlog(SESSD_LOG_IDENT, LOG_PID | LOG_NDELAY, LOG_DAEMON);
	/* setlogmask() returns the previous mask, not an error code; treating
	 * that as a status would make a normal init look like a failure. */
	(void)setlogmask(LOG_UPTO(syslog_priority));
	return SESSD_OK;
}

int
sessd_log_set_level(int syslog_priority)
{
	if (!valid_priority(syslog_priority)) {
		return -EINVAL;
	}
	g_level = syslog_priority;
	(void)setlogmask(LOG_UPTO(syslog_priority));
	return SESSD_OK;
}

int
sessd_log_shutdown(void)
{
	int rc = SESSD_OK;

	if (fflush(stderr) != 0) {
		rc = -EIO;
	}
	closelog();
	g_foreground = false;
	return rc;
}

void
sessd_log_error(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	log_emit(LOG_DAEMON, LOG_ERR, fmt, ap);
	va_end(ap);
}

void
sessd_log_warn(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	log_emit(LOG_DAEMON, LOG_WARNING, fmt, ap);
	va_end(ap);
}

void
sessd_log_info(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	log_emit(LOG_DAEMON, LOG_INFO, fmt, ap);
	va_end(ap);
}

void
sessd_log_debug(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	log_emit(LOG_DAEMON, LOG_DEBUG, fmt, ap);
	va_end(ap);
}

void
sessd_log_fatal(const char *fmt, ...)
{
	va_list ap_syslog;
	va_list ap_stderr;

	if (fmt == NULL) {
		return;
	}
	va_start(ap_syslog, fmt);
	va_copy(ap_stderr, ap_syslog);
	vsyslog(LOG_DAEMON | LOG_CRIT, fmt, ap_syslog);
	if (fputs("sessd: [fatal] ", stderr) == EOF) {
		goto out;
	}
	(void)vfprintf(stderr, fmt, ap_stderr);
	(void)fflush(stderr);
out:
	va_end(ap_syslog);
	va_end(ap_stderr);
}

static void
append_literal(char *buffer, size_t size, size_t *position, const char *text)
{
	while (text != NULL && *text != '\0' && *position + 1U < size) {
		buffer[*position] = *text;
		*position += 1U;
		text += 1U;
	}
	if (*position < size) {
		buffer[*position] = '\0';
	}
}

static void
append_json_escaped(char *buffer, size_t size, size_t *position, const char *text)
{
	static const char hex[] = "0123456789abcdef";

	if (text == NULL) {
		return;
	}
	for (const unsigned char *cursor = (const unsigned char *)text; *cursor != '\0'; ++cursor) {
		char   escaped[6];
		size_t length = 1U;

		switch (*cursor) {
		case '"':
			escaped[0] = '\\';
			escaped[1] = '"';
			length = 2U;
			break;
		case '\\':
			escaped[0] = '\\';
			escaped[1] = '\\';
			length = 2U;
			break;
		case '\n':
			escaped[0] = '\\';
			escaped[1] = 'n';
			length = 2U;
			break;
		case '\r':
			escaped[0] = '\\';
			escaped[1] = 'r';
			length = 2U;
			break;
		case '\t':
			escaped[0] = '\\';
			escaped[1] = 't';
			length = 2U;
			break;
		default:
			if (*cursor < 0x20U || *cursor == 0x7FU) {
				unsigned int value = (unsigned int)*cursor;

				escaped[0] = '\\';
				escaped[1] = 'u';
				escaped[2] = '0';
				escaped[3] = '0';
				escaped[4] = hex[(value >> 4U) & 0x0FU];
				escaped[5] = hex[value & 0x0FU];
				length = 6U;
			} else {
				escaped[0] = (char)*cursor;
			}
			break;
		}
		if (*position + length + 1U > size) {
			return;
		}
		for (size_t index = 0; index < length; ++index) {
			buffer[*position] = escaped[index];
			*position += 1U;
		}
	}
}

static void
append_json_string_field(char *buffer, size_t size, size_t *position, const char *key,
                         const char *value, bool comma)
{
	if (comma) {
		append_literal(buffer, size, position, ",");
	}
	append_literal(buffer, size, position, "\"");
	append_literal(buffer, size, position, key);
	append_literal(buffer, size, position, "\":\"");
	append_json_escaped(buffer, size, position, value);
	append_literal(buffer, size, position, "\"");
}

void
sessd_log_structured_json(int level, const char *event, const char *user, pid_t pid,
                          const char *result)
{
	char            timestamp[64];
	char            pid_text[32];
	char            message_text[768];
	char            json[2048];
	char            user_copy[256];
	const char     *event_text = event == NULL ? "" : event;
	const char     *user_text = user == NULL ? "" : user;
	const char     *result_text = result == NULL ? "" : result;
	size_t          user_length = strnlen(user_text, sizeof(user_copy) - 1U);
	struct timespec now = { 0 };
	struct tm       broken_down = { 0 };
	int             priority = valid_priority(level) ? level : LOG_ERR;
	const char     *level_text = level_name(priority);
	size_t          position = 0;

	for (size_t index = 0; index < user_length; ++index) {
		user_copy[index] = user_text[index];
	}
	user_copy[user_length] = '\0';
	user_text = user_copy;

	if (clock_gettime(CLOCK_REALTIME, &now) == 0 &&
	    gmtime_r(&now.tv_sec, &broken_down) != NULL) {
		(void)snprintf(timestamp, sizeof(timestamp), "%04d-%02d-%02dT%02d:%02d:%02d.%06ldZ",
		               broken_down.tm_year + 1900, broken_down.tm_mon + 1,
		               broken_down.tm_mday, broken_down.tm_hour, broken_down.tm_min,
		               broken_down.tm_sec, (long)(now.tv_nsec / 1000L));
	} else {
		(void)snprintf(timestamp, sizeof(timestamp), "0");
	}
	(void)snprintf(pid_text, sizeof(pid_text), "%ld", (long)pid);
	(void)snprintf(message_text, sizeof(message_text), "%s user=%s pid=%ld result=%s",
	               event_text, user_text, (long)pid, result_text);

	append_literal(json, sizeof(json), &position, "{\"timestamp\":\"");
	append_json_escaped(json, sizeof(json), &position, timestamp);
	append_json_string_field(json, sizeof(json), &position, "level", level_text, true);
	append_json_string_field(json, sizeof(json), &position, "event", event_text, true);
	append_json_string_field(json, sizeof(json), &position, "user", user_text, true);
	append_literal(json, sizeof(json), &position, ",\"pid\":");
	append_literal(json, sizeof(json), &position, pid_text);
	append_json_string_field(json, sizeof(json), &position, "result", result_text, true);
	append_json_string_field(json, sizeof(json), &position, "MESSAGE", message_text, true);
	append_json_string_field(json, sizeof(json), &position, "PRIORITY", level_text, true);
	append_json_string_field(json, sizeof(json), &position, "SESSD_EVENT", event_text, true);
	append_json_string_field(json, sizeof(json), &position, "SESSD_USER", user_text, true);
	append_literal(json, sizeof(json), &position, "}");

	syslog(LOG_DAEMON | priority, "%s", json);
	if (g_foreground) {
		if (fputs(json, stderr) != EOF) {
			(void)fputc('\n', stderr);
		}
	}
}

void
sessd_log_audit(enum sessd_audit_type type, const char *message, const char *user, pid_t pid)
{
#ifdef HAVE_AUDIT
	char text[512];
	int  audit_type;
	int  fd;

	switch (type) {
	case SESSD_AUDIT_LOGIN:
		audit_type = AUDIT_USER_LOGIN;
		break;
	case SESSD_AUDIT_ERROR:
		audit_type = AUDIT_USER_ERR;
		break;
	case SESSD_AUDIT_ACCOUNT:
	default:
		audit_type = AUDIT_USER_ACCT;
		break;
	}
	(void)snprintf(text, sizeof(text), "sessd: %s user=%s pid=%ld",
	               message == NULL ? "" : message, user == NULL ? "" : user, (long)pid);
	fd = audit_open();
	if (fd < 0) {
		return;
	}
	{
		int audit_rc = audit_log_user_message(fd, audit_type, text, NULL, NULL, NULL,
		                                      type == SESSD_AUDIT_ERROR ? 0 : 1);

		(void)audit_rc;
	}
	(void)audit_close(fd);
#else
	(void)type;
	(void)message;
	(void)user;
	(void)pid;
#endif
}

void
sessd_log_security(int priority, const char *fmt, ...)
{
	static atomic_flag warned = ATOMIC_FLAG_INIT;
	va_list            ap;

	if (!valid_priority(priority)) {
		if (!atomic_flag_test_and_set_explicit(&warned, memory_order_relaxed)) {
			/* This diagnostic is intentionally outside syslog: the priority
			 * itself is invalid, so there is no trustworthy syslog level.
			 * atomic_flag makes the one-shot safe when PAM is called from
			 * concurrent service threads. */
			if (fprintf(stderr, "sessd: invalid priority %d\n", priority) < 0) {
				/* stderr may be closed in daemon mode; continue with LOG_ERR. */
			}
		}
		priority = LOG_ERR;
	}

	va_start(ap, fmt);
	log_emit(LOG_AUTH, priority, fmt, ap);
	va_end(ap);
}
