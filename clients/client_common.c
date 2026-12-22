/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "client_common.h"

#include "sessd/common.h"
#include "sessd/varlink_call.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define SESSD_CLIENT_MAX_REQUEST ((size_t)1024U * (size_t)1024U)
#define SESSD_CLIENT_MAX_RESPONSE ((size_t)1024U * (size_t)1024U)

/* The widths and offsets below are hard-coded because the accepted CLI forms
 * are all fixed-width (YYYY-MM-DD, YYYY-MM-DDTHH:MM:SS, @epoch). Parsing them
 * by hand, instead of strptime, keeps trailing garbage out and give scripted
 * callers the same result in every locale. */
#define SESSD_TS_DATE_LENGTH 10U
#define SESSD_TS_DATETIME_LENGTH 19U
#define SESSD_TS_YEAR_OFFSET 0U
#define SESSD_TS_YEAR_DIGITS 4U
#define SESSD_TS_MONTH_OFFSET 5U
#define SESSD_TS_DAY_OFFSET 8U
#define SESSD_TS_DATE_DIGITS 2U
#define SESSD_TS_DATE_SEPARATOR_1 4U
#define SESSD_TS_DATE_SEPARATOR_2 7U
#define SESSD_TS_TIME_SEPARATOR 10U
#define SESSD_TS_HOUR_OFFSET 11U
#define SESSD_TS_TIME_COLON_1 13U
#define SESSD_TS_MINUTE_OFFSET 14U
#define SESSD_TS_TIME_COLON_2 16U
#define SESSD_TS_SECOND_OFFSET 17U
#define SESSD_TS_TIME_DIGITS 2U
#define SESSD_TS_YEAR_BASE 1900
#define SESSD_TS_MONTH_MIN 1
#define SESSD_TS_MONTH_MAX 12
#define SESSD_TS_DAY_MIN 1
#define SESSD_TS_DAY_MAX 31
#define SESSD_TS_HOUR_MAX 23
#define SESSD_TS_MINUTE_MAX 59
#define SESSD_TS_SECOND_MAX 59

int
sessd_client_request(const char *socket_path, const char *method, json_t *parameters,
                     json_t **out_response, char **out_error)
{
	return sessd_client_request_timeout(socket_path, method, parameters,
	                                    SESSD_CLIENT_DEFAULT_TIMEOUT_MS, out_response,
	                                    out_error);
}

int
sessd_client_request_timeout(const char *socket_path, const char *method, json_t *parameters,
                             int timeout_ms, json_t **out_response, char **out_error)
{
	json_t *response = NULL;
	char   *error = NULL;
	int     rc;

	if (out_response == NULL) {
		return -EINVAL;
	}
	*out_response = NULL;
	if (out_error != NULL) {
		*out_error = NULL;
	}
	rc = sessd_varlink_call(socket_path, method, parameters, timeout_ms,
	                        SESSD_CLIENT_MAX_REQUEST, SESSD_CLIENT_MAX_RESPONSE,
	                        SESSD_VARLINK_RETURN_ERROR, &response, &error);
	if (rc != 0) {
		if (out_error != NULL) {
			*out_error = error;
		} else {
			free(error);
		}
		return rc;
	}
	*out_response = response;
	return 0;
}

void
sessd_client_printf(FILE *stream, const char *format, ...)
{
	va_list args;

	va_start(args, format);
	if (vfprintf(stream, format, args) < 0) {
		/* Swallow this on purpose: once stdout/stderr is closed (piped to
		 * head, say), the caller can do nothing about it, and reporting
		 * the error here would route straight back into this wrapper. */
	}
	va_end(args);
}

int
sessd_client_print_json(json_t *value)
{
	char *text;
	int   rc;

	if (value == NULL) {
		return -EINVAL;
	}
	text = json_dumps(value, JSON_INDENT(2) | JSON_ENSURE_ASCII);
	if (text == NULL) {
		return -ENOMEM;
	}
	rc = fputs(text, stdout) == EOF ? -EIO : 0;
	if (rc == 0 && fputc('\n', stdout) == EOF) {
		rc = -EIO;
	}
	free(text);
	return rc;
}

static int
parse_fixed_int(const char *text, size_t offset, size_t length, int *out)
{
	int value = 0;

	for (size_t index = 0; index < length; ++index) {
		char character = text[offset + index];

		if (character < '0' || character > '9') {
			return -EINVAL;
		}
		value = value * 10 + (int)(character - '0');
	}
	*out = value;
	return 0;
}

static int
parse_epoch_text(const char *text, int64_t *out_us)
{
	const char *digits = text[0] == '@' ? text + 1 : text;
	char       *end = NULL;
	long long   parsed;

	if (digits[0] == '\0') {
		return -EINVAL;
	}
	errno = 0;
	parsed = strtoll(digits, &end, 10);
	if (errno != 0 || end == digits || *end != '\0' ||
	    parsed > INT64_MAX / SESSD_USEC_PER_SECOND ||
	    parsed < INT64_MIN / SESSD_USEC_PER_SECOND) {
		return -EINVAL;
	}
	*out_us = (int64_t)parsed * SESSD_USEC_PER_SECOND;
	return 0;
}

static int
parse_date_part(const char *text, size_t length, int *year, int *month, int *day)
{
	if (length < SESSD_TS_DATE_LENGTH || text[SESSD_TS_DATE_SEPARATOR_1] != '-' ||
	    text[SESSD_TS_DATE_SEPARATOR_2] != '-') {
		return -EINVAL;
	}
	if (parse_fixed_int(text, SESSD_TS_YEAR_OFFSET, SESSD_TS_YEAR_DIGITS, year) != 0 ||
	    parse_fixed_int(text, SESSD_TS_MONTH_OFFSET, SESSD_TS_DATE_DIGITS, month) != 0 ||
	    parse_fixed_int(text, SESSD_TS_DAY_OFFSET, SESSD_TS_DATE_DIGITS, day) != 0) {
		return -EINVAL;
	}
	return 0;
}

static int
parse_time_part(const char *text, size_t length, int *hour, int *minute, int *second)
{
	*hour = 0;
	*minute = 0;
	*second = 0;
	if (length == SESSD_TS_DATE_LENGTH) {
		return 0;
	}
	if (length != SESSD_TS_DATETIME_LENGTH || text[SESSD_TS_TIME_SEPARATOR] != 'T' ||
	    text[SESSD_TS_TIME_COLON_1] != ':' || text[SESSD_TS_TIME_COLON_2] != ':') {
		return -EINVAL;
	}
	if (parse_fixed_int(text, SESSD_TS_HOUR_OFFSET, SESSD_TS_TIME_DIGITS, hour) != 0 ||
	    parse_fixed_int(text, SESSD_TS_MINUTE_OFFSET, SESSD_TS_TIME_DIGITS, minute) != 0 ||
	    parse_fixed_int(text, SESSD_TS_SECOND_OFFSET, SESSD_TS_TIME_DIGITS, second) != 0) {
		return -EINVAL;
	}
	return 0;
}

static int
validate_bounds(int month, int day, int hour, int minute, int second)
{
	if (month < SESSD_TS_MONTH_MIN || month > SESSD_TS_MONTH_MAX || day < SESSD_TS_DAY_MIN ||
	    day > SESSD_TS_DAY_MAX || hour > SESSD_TS_HOUR_MAX || minute > SESSD_TS_MINUTE_MAX ||
	    second > SESSD_TS_SECOND_MAX) {
		return -EINVAL;
	}
	return 0;
}

static bool
is_epoch_text(const char *text, size_t length)
{
	if (text[0] == '@') {
		return true;
	}
	return text[0] >= '0' && text[0] <= '9' && length != SESSD_TS_DATE_LENGTH &&
	       length != SESSD_TS_DATETIME_LENGTH;
}

static bool
datetime_is_normalized(const struct tm *value, int year, int month, int day, int hour, int minute,
                       int second)
{
	return value->tm_year == year - SESSD_TS_YEAR_BASE && value->tm_mon == month - 1 &&
	       value->tm_mday == day && value->tm_hour == hour && value->tm_min == minute &&
	       value->tm_sec == second;
}

static int
parse_local_datetime(const char *text, size_t length, int64_t *out_us)
{
	int       year;
	int       month;
	int       day;
	int       hour;
	int       minute;
	int       second;
	struct tm value = { 0 };
	time_t    epoch;

	if (length != SESSD_TS_DATE_LENGTH && length != SESSD_TS_DATETIME_LENGTH) {
		return -EINVAL;
	}
	if (parse_date_part(text, length, &year, &month, &day) != 0 ||
	    parse_time_part(text, length, &hour, &minute, &second) != 0 ||
	    validate_bounds(month, day, hour, minute, second) != 0) {
		return -EINVAL;
	}
	value.tm_year = year - SESSD_TS_YEAR_BASE;
	value.tm_mon = month - 1;
	value.tm_mday = day;
	value.tm_hour = hour;
	value.tm_min = minute;
	value.tm_sec = second;
	value.tm_isdst = -1;
	errno = 0;
	epoch = mktime(&value);
	/* glibc 2.35 sets errno=ENOENT when mktime() crosses the epoch without
	 * a timezone file, while still returning the correct negative time_t.
	 * Only EOVERFLOW is a real failure; field normalization below catches
	 * invalid dates regardless of errno. */
	if (epoch == (time_t)-1 && errno == EOVERFLOW) {
		return -EINVAL;
	}
	/* mktime() happily rolls Feb 30 into Mar 1 instead of rejecting it, so
	 * compare the normalized fields back with what the user typed. Without
	 * this check a typo would silently become a date one month later. */
	if (!datetime_is_normalized(&value, year, month, day, hour, minute, second)) {
		return -EINVAL;
	}
	*out_us = (int64_t)epoch * SESSD_USEC_PER_SECOND;
	return 0;
}

int
sessd_client_parse_timestamp(const char *text, int64_t *out_us)
{
	size_t length;

	if (text == NULL || out_us == NULL || text[0] == '\0') {
		return -EINVAL;
	}
	length = strlen(text);
	if (is_epoch_text(text, length)) {
		return parse_epoch_text(text, out_us);
	}
	return parse_local_datetime(text, length, out_us);
}

bool
sessd_client_until_is_date_only(const char *text)
{
	/* Only a bare YYYY-MM-DD is "until the end of that day"; a 10-character
	 * @epoch is an instant and must not get a whole day added to it. Checking
	 * the '-' at offset 4 costs nothing and keeps the two spellings apart,
	 * which otherwise look identical by length. */
	return text != NULL && text[0] != '@' && strlen(text) == SESSD_TS_DATE_LENGTH &&
	       text[SESSD_TS_DATE_SEPARATOR_1] == '-';
}

void
sessd_client_format_time(int64_t timestamp_us, bool with_seconds, char *out, size_t size)
{
	time_t    seconds = (time_t)(timestamp_us / INT64_C(1000000));
	struct tm value;

	if (out == NULL || size < 2U) {
		return;
	}
	if (localtime_r(&seconds, &value) == NULL ||
	    strftime(out, size, with_seconds ? "%a %b %e %H:%M:%S %Y" : "%a %b %e %H:%M", &value) ==
	            0U) {
		out[0] = '-';
		out[1] = '\0';
	}
}

static void
append_char(char *out, size_t size, size_t *position, char character)
{
	if (*position + 1U < size) {
		out[*position] = character;
		*position += 1U;
		out[*position] = '\0';
	}
}

static void
append_uint(char *out, size_t size, size_t *position, unsigned long long value, unsigned int width)
{
	char         digits[32];
	unsigned int count = 0;

	do {
		digits[count] = (char)('0' + (int)(value % 10U));
		value /= 10U;
		count += 1U;
	} while (value > 0U && count < sizeof(digits));
	while (count < width) {
		append_char(out, size, position, '0');
		width -= 1U;
	}
	while (count > 0U) {
		count -= 1U;
		append_char(out, size, position, digits[count]);
	}
}

void
sessd_client_format_clock(int64_t timestamp_us, char *out, size_t size)
{
	time_t    seconds = (time_t)(timestamp_us / INT64_C(1000000));
	struct tm value;

	if (out == NULL || size < 2U) {
		return;
	}
	if (localtime_r(&seconds, &value) == NULL || strftime(out, size, "%H:%M", &value) == 0U) {
		out[0] = '-';
		out[1] = '\0';
	}
}

void
sessd_client_format_duration(int64_t duration_us, char *out, size_t size)
{
	int64_t total_seconds = duration_us / INT64_C(1000000);
	int64_t days;
	int64_t hours;
	int64_t minutes;
	size_t  position = 0;

	if (out == NULL || size == 0U) {
		return;
	}
	out[0] = '\0';
	if (total_seconds < 0) {
		total_seconds = 0;
	}
	days = total_seconds / INT64_C(86400);
	hours = (total_seconds % INT64_C(86400)) / INT64_C(3600);
	minutes = (total_seconds % INT64_C(3600)) / INT64_C(60);
	if (days > 0) {
		append_uint(out, size, &position, (unsigned long long)days, 0U);
		append_char(out, size, &position, 'd');
		append_char(out, size, &position, '+');
	}
	append_uint(out, size, &position, (unsigned long long)hours, 2U);
	append_char(out, size, &position, ':');
	append_uint(out, size, &position, (unsigned long long)minutes, 2U);
}

void
sessd_client_format_idle(int64_t idle_us, bool known, char *out, size_t size)
{
	int64_t total_seconds;
	size_t  position = 0;

	if (out == NULL || size == 0U) {
		return;
	}
	out[0] = '\0';
	if (!known) {
		append_char(out, size, &position, '?');
		return;
	}
	total_seconds = idle_us / INT64_C(1000000);
	if (total_seconds < 60) {
		append_char(out, size, &position, '0');
		return;
	}
	append_uint(out, size, &position, (unsigned long long)(total_seconds / INT64_C(3600)), 2U);
	append_char(out, size, &position, ':');
	append_uint(out, size, &position,
	            (unsigned long long)((total_seconds % INT64_C(3600)) / INT64_C(60)), 2U);
}

void
sessd_client_format_user(const char *user, const char *container, char *out, size_t size)
{
	const char *container_text = container == NULL ? "" : container;
	size_t      container_length = strlen(container_text);
	size_t      position = 0;
	bool        hex_id = container_length == 64U;

	if (out == NULL || size == 0U) {
		return;
	}
	out[0] = '\0';
	if (hex_id) {
		for (size_t index = 0; index < container_length; ++index) {
			char value = container_text[index];

			if (!((value >= '0' && value <= '9') || (value >= 'a' && value <= 'f') ||
			      (value >= 'A' && value <= 'F'))) {
				hex_id = false;
				break;
			}
		}
	}
	if (hex_id) {
		container_length = 8U;
	}
	for (size_t index = 0; user != NULL && user[index] != '\0'; ++index) {
		append_char(out, size, &position, user[index]);
	}
	if (container_length > 0U) {
		static const char prefix[] = " (container:";

		for (size_t index = 0; index < sizeof(prefix) - 1U; ++index) {
			append_char(out, size, &position, prefix[index]);
		}
		for (size_t index = 0; index < container_length; ++index) {
			append_char(out, size, &position, container_text[index]);
		}
		append_char(out, size, &position, ')');
	}
}

const char *
sessd_client_json_string(json_t *object, const char *key)
{
	json_t *value = json_object_get(object, key);

	return json_is_string(value) ? json_string_value(value) : "";
}

int64_t
sessd_client_json_int(json_t *object, const char *key)
{
	json_t *value = json_object_get(object, key);

	return json_is_integer(value) ? (int64_t)json_integer_value(value) : 0;
}

bool
sessd_client_json_bool(json_t *object, const char *key)
{
	json_t *value = json_object_get(object, key);

	return json_is_true(value);
}
