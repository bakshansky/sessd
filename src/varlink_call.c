/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "sessd/varlink_call.h"

#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define SESSD_VARLINK_DEFAULT_TIMEOUT_MS 500

static int64_t
monotonic_ms(void)
{
	struct timespec timestamp;

	if (clock_gettime(CLOCK_MONOTONIC, &timestamp) != 0) {
		return 0;
	}
	return (int64_t)timestamp.tv_sec * INT64_C(1000) + (int64_t)(timestamp.tv_nsec / 1000000L);
}

static bool
deadline_expired(int64_t deadline)
{
	return monotonic_ms() >= deadline;
}

static int
wait_for_fd(int fd, short events, int64_t deadline)
{
	for (;;) {
		int64_t       now = monotonic_ms();
		int64_t       remaining;
		struct pollfd descriptor = { .fd = fd, .events = events, .revents = 0 };
		int           rc;

		if (now >= deadline) {
			return -ETIMEDOUT;
		}
		remaining = deadline - now;
		if (remaining > (int64_t)INT_MAX) {
			remaining = INT_MAX;
		}
		rc = poll(&descriptor, 1, (int)remaining);
		if (rc < 0) {
			if (errno == EINTR) {
				continue;
			}
			return -errno;
		}
		if (rc == 0) {
			return -ETIMEDOUT;
		}
		{
			unsigned int revents = (unsigned int)descriptor.revents;
			unsigned int wanted = (unsigned int)events;

			if ((revents & wanted) != 0U) {
				return 0;
			}
			if ((revents & (unsigned int)(POLLERR | POLLHUP | POLLNVAL)) != 0U) {
				return -ECONNRESET;
			}
		}
		return 0;
	}
}

static int
connect_unix(const char *socket_path, int64_t deadline)
{
	struct sockaddr_un address = { 0 };
	int                fd;
	int                error = 0;
	socklen_t          error_size = sizeof(error);

	if (socket_path == NULL || strlen(socket_path) >= sizeof(address.sun_path)) {
		return -ENAMETOOLONG;
	}
	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd < 0) {
		return -errno;
	}
	address.sun_family = AF_UNIX;
	for (size_t index = 0; index <= strlen(socket_path); ++index) {
		address.sun_path[index] = socket_path[index];
	}
	if (connect(fd, (const struct sockaddr *)&address, sizeof(address)) != 0) {
		int rc;

		/* The socket is nonblocking, so EINPROGRESS is the normal case here
		 * and means "still connecting", not a failure. Poll POLLOUT next, then
		 * read SO_ERROR to learn real connect result. */
		if (errno != EINPROGRESS) {
			rc = -errno;
			(void)close(fd);
			return rc;
		}
		rc = wait_for_fd(fd, POLLOUT, deadline);
		if (rc != 0) {
			(void)close(fd);
			return rc;
		}
		if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &error_size) != 0) {
			rc = -errno;
			(void)close(fd);
			return rc;
		}
		if (error != 0) {
			(void)close(fd);
			return -error;
		}
	}
	return fd;
}

static int
send_all(int fd, const char *buffer, size_t length, int64_t deadline)
{
	size_t sent = 0;

	while (sent < length) {
		ssize_t count;

		if (deadline_expired(deadline)) {
			return -ETIMEDOUT;
		}
		/* MSG_NOSIGNAL because a dead varlink peer should not kill PAM
		 * and leave the user staring at failed login with no clue. */
		count = send(fd, buffer + sent, length - sent, MSG_NOSIGNAL);

		if (count < 0) {
			int rc;

			if (errno == EINTR) {
				continue;
			}
			if (errno == EAGAIN || errno == EWOULDBLOCK) {
				rc = wait_for_fd(fd, POLLOUT, deadline);
				if (rc != 0) {
					return rc;
				}
				continue;
			}
			return -errno;
		}
		if (count == 0) {
			return -EPIPE;
		}
		sent += (size_t)count;
	}
	return deadline_expired(deadline) ? -ETIMEDOUT : 0;
}

static int
receive_frame(int fd, char **out, size_t max_size, int64_t deadline)
{
	size_t capacity = max_size < 4096U ? max_size : 4096U;
	size_t length = 0;
	char  *buffer;

	if (max_size < 2U) {
		return -EINVAL;
	}
	buffer = malloc(capacity);
	if (buffer == NULL) {
		return -ENOMEM;
	}
	for (;;) {
		ssize_t count;
		size_t  old_length;

		if (deadline_expired(deadline)) {
			free(buffer);
			return -ETIMEDOUT;
		}
		if (length == capacity) {
			char  *grown;
			size_t next_capacity;

			if (capacity >= max_size) {
				free(buffer);
				return -EMSGSIZE;
			}
			next_capacity = capacity > max_size / 2U ? max_size : capacity * 2U;
			grown = realloc(buffer, next_capacity);
			if (grown == NULL) {
				free(buffer);
				return -ENOMEM;
			}
			buffer = grown;
			capacity = next_capacity;
		}
		count = read(fd, buffer + length, capacity - length);
		if (count < 0) {
			if (errno == EINTR) {
				continue;
			}
			if (errno == EAGAIN || errno == EWOULDBLOCK) {
				int rc = wait_for_fd(fd, POLLIN, deadline);

				if (rc != 0) {
					free(buffer);
					return rc;
				}
				continue;
			}
			free(buffer);
			return -errno;
		}
		if (count == 0) {
			free(buffer);
			return -ECONNRESET;
		}
		if (deadline_expired(deadline)) {
			free(buffer);
			return -ETIMEDOUT;
		}
		old_length = length;
		length += (size_t)count;
		/* Varlink frames are NUL-terminated JSON. Check only the bytes just
		 * read, so a NUL from an earlier read is not mistaken for the end of
		 * this frame. */
		if (memchr(buffer + old_length, '\0', (size_t)count) != NULL) {
			*out = buffer;
			return 0;
		}
	}
}

static char *
error_text(const char *code, const char *detail)
{
	size_t code_length = code == NULL ? 0U : strlen(code);
	size_t detail_length = detail == NULL ? 0U : strlen(detail);
	size_t total = code_length + (detail_length > 0U ? 2U + detail_length : 0U) + 1U;
	char  *text = malloc(total);

	if (text == NULL) {
		return NULL;
	}
	if (code_length > 0U) {
		memcpy(text, code, code_length);
	}
	if (detail_length > 0U) {
		text[code_length] = ':';
		text[code_length + 1U] = ' ';
		memcpy(text + code_length + 2U, detail, detail_length);
	}
	text[total - 1U] = '\0';
	return text;
}

static int
handle_response(json_t *response, enum sessd_varlink_error_mode mode, json_t **out_response,
                char **out_error)
{
	if (mode == SESSD_VARLINK_RETURN_OBJECT) {
		*out_response = response;
		return 0;
	}
	{
		json_t *error = json_object_get(response, "error");

		if (json_is_string(error)) {
			json_t     *parameters = json_object_get(response, "parameters");
			const char *detail = NULL;

			if (json_is_object(parameters)) {
				detail = json_string_value(json_object_get(parameters, "detail"));
				if (!json_is_string(json_object_get(parameters, "detail"))) {
					detail = json_string_value(
						json_object_get(parameters, "message"));
				}
			}
			if (out_error != NULL) {
				*out_error = error_text(json_string_value(error), detail);
			}
			json_decref(response);
			return -EIO;
		}
	}
	*out_response = response;
	return 0;
}

int
sessd_varlink_call(const char *socket_path, const char *method, json_t *parameters, int timeout_ms,
                   size_t max_request, size_t max_response, enum sessd_varlink_error_mode mode,
                   json_t **out_response, char **out_error)
{
	json_t      *request = NULL;
	json_t      *empty_parameters = NULL;
	json_error_t error;
	char        *dump = NULL;
	char        *frame = NULL;
	size_t       needed;
	size_t       request_length;
	int64_t      deadline;
	int          fd;
	int          rc;

	if (socket_path == NULL || method == NULL || out_response == NULL || max_request == 0U ||
	    max_response == 0U || socket_path[0] == '\0') {
		return -EINVAL;
	}
	*out_response = NULL;
	if (out_error != NULL) {
		*out_error = NULL;
	}
	if (timeout_ms <= 0) {
		timeout_ms = SESSD_VARLINK_DEFAULT_TIMEOUT_MS;
	}
	deadline = monotonic_ms() + (int64_t)timeout_ms;

	request = json_object();
	if (request == NULL) {
		return -ENOMEM;
	}
	if (json_object_set_new(request, "method", json_string(method)) != 0) {
		json_decref(request);
		return -ENOMEM;
	}
	if (parameters == NULL) {
		empty_parameters = json_object();
		if (empty_parameters == NULL) {
			json_decref(request);
			return -ENOMEM;
		}
		parameters = empty_parameters;
	}
	if (json_object_set(request, "parameters", parameters) != 0) {
		json_decref(empty_parameters);
		json_decref(request);
		return -ENOMEM;
	}
	json_decref(empty_parameters);

	needed = json_dumpb(request, NULL, 0, JSON_COMPACT);
	if (needed == 0U || needed >= max_request) {
		json_decref(request);
		return needed == 0U ? -ENOMEM : -EMSGSIZE;
	}
	dump = json_dumps(request, JSON_COMPACT);
	json_decref(request);
	if (dump == NULL) {
		return -ENOMEM;
	}
	request_length = strlen(dump) + 1U;
	if (request_length > max_request) {
		free(dump);
		return -EMSGSIZE;
	}

	fd = connect_unix(socket_path, deadline);
	if (fd < 0) {
		free(dump);
		return fd;
	}
	rc = send_all(fd, dump, request_length, deadline);
	free(dump);
	if (rc != 0) {
		(void)close(fd);
		return rc;
	}
	rc = receive_frame(fd, &frame, max_response, deadline);
	(void)close(fd);
	if (rc != 0) {
		return rc;
	}

	{
		json_t *response = json_loads(frame, JSON_REJECT_DUPLICATES, &error);

		free(frame);
		if (response == NULL) {
			return mode == SESSD_VARLINK_RETURN_OBJECT ? -EIO : -EPROTO;
		}
		return handle_response(response, mode, out_response, out_error);
	}
}
