/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <pwd.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <jansson.h>

#include "sessd-version.h"
#include "sessd/common.h"
#include "sessd/db.h"
#include "sessd/live_state.h"
#include "sessd/session.h"
#include "sessd/varlink.h"

#include "varlink_dispatch.h"

struct fixture {
	char                         directory[SESSD_MAX_PATH_LEN];
	char                         socket_path[SESSD_MAX_PATH_LEN];
	struct sessd_db             *db;
	struct sessd_session_manager session;
	struct sessd_live_state     *live;
	struct sessd_varlink_server *server;
};

struct fake_logind_v {
	const char *ids[2];
	const char *users[2];
	const char *ttys[2];
	const char *services[2];
	const char *hosts[2];
	pid_t       leaders[2];
	int64_t     starts[2];
	int64_t     idles[2];
	bool        idle_known[2];
	size_t      count;
};

static struct fake_logind_v fake_v;

static int
fake_v_get_sessions(char ***out)
{
	if (fake_v.count == 0) {
		*out = NULL;
		return 0;
	}
	*out = (char **)calloc(fake_v.count + 1U, sizeof(**out));
	if (*out == NULL) {
		return -ENOMEM;
	}
	for (size_t index = 0; index < fake_v.count; ++index) {
		(*out)[index] = strdup(fake_v.ids[index]);
		if ((*out)[index] == NULL) {
			return -ENOMEM;
		}
	}
	return (int)fake_v.count;
}

static void
fake_v_free_sessions(char **sessions)
{
	if (sessions == NULL) {
		return;
	}
	for (size_t index = 0; sessions[index] != NULL; ++index) {
		free(sessions[index]);
	}
	free((void *)sessions);
}

static int
fake_v_string(const char *session, char **out, const char *const *values)
{
	for (size_t index = 0; index < fake_v.count; ++index) {
		if (strcmp(session, fake_v.ids[index]) == 0) {
			*out = strdup(values[index]);
			return *out == NULL ? -ENOMEM : 0;
		}
	}
	return -ENOENT;
}

static int
fake_v_user(const char *session, char **out)
{
	return fake_v_string(session, out, fake_v.users);
}

static int
fake_v_tty(const char *session, char **out)
{
	return fake_v_string(session, out, fake_v.ttys);
}

static int
fake_v_service(const char *session, char **out)
{
	return fake_v_string(session, out, fake_v.services);
}

static int
fake_v_host(const char *session, char **out)
{
	return fake_v_string(session, out, fake_v.hosts);
}

static int
fake_v_leader(const char *session, pid_t *out)
{
	for (size_t index = 0; index < fake_v.count; ++index) {
		if (strcmp(session, fake_v.ids[index]) == 0) {
			*out = fake_v.leaders[index];
			return 0;
		}
	}
	return -ENOENT;
}

static int
fake_v_start_time(const char *session, int64_t *out_us)
{
	for (size_t index = 0; index < fake_v.count; ++index) {
		if (strcmp(session, fake_v.ids[index]) == 0) {
			*out_us = fake_v.starts[index];
			return 0;
		}
	}
	return -ENOENT;
}

static int
fake_v_idle(void *bus, const char *session, bool *known, int64_t *idle_us)
{
	(void)bus;
	for (size_t index = 0; index < fake_v.count; ++index) {
		if (strcmp(session, fake_v.ids[index]) == 0) {
			*known = fake_v.idle_known[index];
			*idle_us = fake_v.idles[index];
			return 0;
		}
	}
	return -ENOENT;
}

static int
fake_v_bus_open(void **bus)
{
	*bus = (void *)&fake_v;
	return 0;
}

static int
fake_v_bus_fd(void *bus)
{
	(void)bus;
	return 42;
}

static int
fake_v_bus_events(void *bus)
{
	(void)bus;
	return 0;
}

static int
fake_v_bus_process(void *bus)
{
	(void)bus;
	return 0;
}

static int
fake_v_bus_match(void *bus, void *userdata)
{
	(void)bus;
	(void)userdata;
	return 0;
}

static void
fake_v_bus_close(void *bus)
{
	(void)bus;
}

static const struct sessd_logind_ops fake_v_logind_ops = {
	.get_sessions = fake_v_get_sessions,
	.free_sessions = fake_v_free_sessions,
	.get_user = fake_v_user,
	.get_tty = fake_v_tty,
	.get_service = fake_v_service,
	.get_host = fake_v_host,
	.get_leader = fake_v_leader,
	.get_start_time = fake_v_start_time,
	.get_idle = fake_v_idle,
};

static const struct sessd_live_state_ops fake_v_live_ops = {
	.logind = &fake_v_logind_ops,
	.bus_open = fake_v_bus_open,
	.bus_fd = fake_v_bus_fd,
	.bus_get_events = fake_v_bus_events,
	.bus_process = fake_v_bus_process,
	.bus_match_name_owner = fake_v_bus_match,
	.bus_close = fake_v_bus_close,
};

static void
set_path(char *destination, size_t size, const char *source)
{
	size_t length = strlen(source);
	size_t index;

	if (length >= size) {
		length = size - 1U;
	}
	for (index = 0; index < length; ++index) {
		destination[index] = source[index];
	}
	destination[length] = '\0';
}

static int
fixture_init_full(struct fixture *fixture, int idle_timeout_ms,
                  const struct sessd_varlink_io_ops *ops, enum sessd_live_state_mode mode,
                  const struct sessd_live_state_ops *live_ops)
{
	char   template[] = "/tmp/sessd-varlink-XXXXXX";
	char  *created;
	size_t length;

	*fixture = (struct fixture){ 0 };
	created = mkdtemp(template);
	ASSERT_TRUE(created != NULL);
	ASSERT_EQ_INT(chmod(created, 0755), 0);
	set_path(fixture->directory, sizeof(fixture->directory), created);
	set_path(fixture->socket_path, sizeof(fixture->socket_path), fixture->directory);
	length = strlen(fixture->socket_path);
	set_path(fixture->socket_path + length, sizeof(fixture->socket_path) - length, "/io.sessd");

	ASSERT_EQ_INT(sessd_db_open(":memory:", &fixture->db), 0);
	ASSERT_EQ_INT(sessd_session_init(&fixture->session, fixture->db,
	                                 SESSD_SESSION_DEFAULT_TIMEOUT_US),
	              0);
	ASSERT_EQ_INT(sessd_live_state_init(mode, fixture->db, &fixture->session, live_ops,
	                                    &fixture->live),
	              0);
	ASSERT_EQ_INT(sessd_varlink_server_init_with_ops(
			      &fixture->server, fixture->db, &fixture->session, fixture->live, NULL,
			      fixture->socket_path, idle_timeout_ms, ops),
	              0);
	return 0;
}

static int
fixture_init_with_ops(struct fixture *fixture, int idle_timeout_ms,
                      const struct sessd_varlink_io_ops *ops)
{
	return fixture_init_full(fixture, idle_timeout_ms, ops, SESSD_LIVE_STATE_STANDALONE, NULL);
}

static int
fixture_init(struct fixture *fixture, int idle_timeout_ms)
{
	return fixture_init_with_ops(fixture, idle_timeout_ms, NULL);
}

static int
fixture_init_systemd(struct fixture *fixture, int idle_timeout_ms)
{
	return fixture_init_full(fixture, idle_timeout_ms, NULL, SESSD_LIVE_STATE_SYSTEMD,
	                         &fake_v_live_ops);
}

static void
fixture_destroy(struct fixture *fixture)
{
	sessd_varlink_server_destroy(fixture->server);
	sessd_live_state_destroy(fixture->live);
	(void)sessd_db_close(fixture->db);
	(void)rmdir(fixture->directory);
}

static int
connect_client(const char *path)
{
	struct sockaddr_un address = { 0 };
	int                fd;

	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	ASSERT_TRUE(fd >= 0);
	address.sun_family = AF_UNIX;
	set_path(address.sun_path, sizeof(address.sun_path), path);
	ASSERT_EQ_INT(connect(fd, (const struct sockaddr *)&address, sizeof(address)), 0);
	return fd;
}

static int
send_json(int fd, const char *json)
{
	size_t length = strlen(json);
	size_t sent = 0;

	while (sent < length) {
		ssize_t count = write(fd, json + sent, length - sent);

		if (count < 0) {
			if (errno == EINTR) {
				continue;
			}
			return -errno;
		}
		sent += (size_t)count;
	}
	if (write(fd, "", 1U) != 1) {
		return -EIO;
	}
	return 0;
}

static int
read_json(int fd, char *buffer, size_t size)
{
	size_t total = 0;

	while (total + 1U < size) {
		ssize_t count = read(fd, buffer + total, 1U);

		if (count < 0) {
			if (errno == EINTR) {
				continue;
			}
			return -errno;
		}
		if (count == 0) {
			break;
		}
		if (buffer[total] == '\0') {
			buffer[total] = '\0';
			return 0;
		}
		total += 1U;
	}
	buffer[total] = '\0';
	return total == 0U ? -EIO : 0;
}

static json_t *
exchange(struct fixture *fixture, const char *request)
{
	char    response[SESSD_MAX_MESSAGE_SIZE];
	json_t *parsed;
	int     fd;

	fd = connect_client(fixture->socket_path);
	if (fd < 0) {
		return NULL;
	}
	if (send_json(fd, request) != 0 || sessd_varlink_server_poll(fixture->server, 100) != 0 ||
	    sessd_varlink_server_poll(fixture->server, 100) != 0 ||
	    read_json(fd, response, sizeof(response)) != 0) {
		(void)close(fd);
		return NULL;
	}
	(void)close(fd);
	parsed = json_loads(response, 0, NULL);
	return parsed;
}

static int
test_getinfo(void)
{
	struct fixture fixture;
	json_t        *response;
	json_t        *parameters;

	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	response = exchange(&fixture, "{\"method\":\"org.varlink.service.GetInfo\"}");
	parameters = json_object_get(response, "parameters");
	ASSERT_TRUE(parameters != NULL);
	ASSERT_TRUE(strcmp(json_string_value(json_object_get(parameters, "product")), "sessd") ==
	            0);
	ASSERT_TRUE(strcmp(json_string_value(json_object_get(parameters, "version")),
	                   SESSD_VERSION_STRING) == 0);
	ASSERT_TRUE(strcmp(json_string_value(json_object_get(parameters, "url")),
	                   "https://github.com/bakshansky/sessd") == 0);
	ASSERT_EQ_INT((int)json_integer_value(json_object_get(parameters, "api_version")),
	              (int)SESSD_VARLINK_API_VERSION);
	json_decref(response);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_interface_description(void)
{
	static const char *const methods[] = {
		"method Login(", "method LoginConfirmed(", "method Confirm(", "method Logout(",
		"method Who(",   "method Last(",           "method Lastlog(", "method Status(",
		"method Prune(",
	};
	struct fixture fixture;
	json_t        *response;
	json_t        *parameters;
	const char    *description;

	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	response = exchange(&fixture, "{\"method\":\"org.varlink.service.GetInterfaceDescription\","
	                              "\"parameters\":{\"interface\":\"io.sessd\"}}");
	parameters = json_object_get(response, "parameters");
	description = json_string_value(json_object_get(parameters, "description"));
	ASSERT_TRUE(description != NULL);
	ASSERT_TRUE(strstr(description, "interface io.sessd") != NULL);
	ASSERT_TRUE(strstr(description, ", ...)") == NULL);
	for (size_t index = 0; index < sizeof(methods) / sizeof(methods[0]); ++index) {
		ASSERT_TRUE(strstr(description, methods[index]) != NULL);
	}
	json_decref(response);

	response = exchange(&fixture, "{\"method\":\"org.varlink.service.GetInterfaceDescription\","
	                              "\"parameters\":{\"interface\":\"org.varlink.service\"}}");
	parameters = json_object_get(response, "parameters");
	description = json_string_value(json_object_get(parameters, "description"));
	ASSERT_TRUE(description != NULL);
	ASSERT_TRUE(strstr(description, "interface org.varlink.service") != NULL);
	ASSERT_TRUE(strstr(description, "method GetInterfaceDescription(interface: string)") !=
	            NULL);
	json_decref(response);
	fixture_destroy(&fixture);
	return 0;
}

static json_t *
login_request(void)
{
	return json_pack("{s:s,s:{s:s,s:s,s:s,s:s,s:i,s:s}}", "method", "io.sessd.Login",
	                 "parameters", "event_id", "varlink-event", "user", "alice", "tty", "pts/9",
	                 "service", "sshd", "pid", 999, "boot_id", "boot-a");
}

static int
test_permission_denied(void)
{
	struct fixture fixture;
	json_t        *request;
	json_t        *response;
	json_t        *error;
	char          *dump;
	int            fd;
	int            pipe_fd[2];
	pid_t          child;

	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	request = login_request();
	dump = json_dumps(request, JSON_COMPACT);
	ASSERT_TRUE(dump != NULL);
	json_decref(request);

	if (geteuid() != 0) {
		response = exchange(&fixture, dump);
		error = json_object_get(response, "error");
		ASSERT_TRUE(error != NULL);
		ASSERT_TRUE(strcmp(json_string_value(error), "io.sessd.Error.PermissionDenied") ==
		            0);
		json_decref(response);
	} else {
		ASSERT_EQ_INT(pipe(pipe_fd), 0);
		child = fork();
		ASSERT_TRUE(child >= 0);
		if (child == 0) {
			char           response_buffer[SESSD_MAX_MESSAGE_SIZE];
			int            rc = -1;
			struct passwd *account = getpwnam("nobody");

			(void)close(pipe_fd[0]);
			if (account == NULL || setgid(account->pw_gid) != 0 ||
			    setuid(account->pw_uid) != 0) {
				_exit(1);
			}
			fd = connect_client(fixture.socket_path);
			if (send_json(fd, dump) == 0 &&
			    read_json(fd, response_buffer, sizeof(response_buffer)) == 0) {
				rc = (int)write(pipe_fd[1], response_buffer,
				                strlen(response_buffer) + 1U);
			}
			(void)close(fd);
			free(dump);
			fixture_destroy(&fixture);
			_exit(rc > 0 ? 0 : 1);
		}
		(void)close(pipe_fd[1]);
		{
			char          response_buffer[SESSD_MAX_MESSAGE_SIZE];
			struct pollfd pipe_event = { .fd = pipe_fd[0], .events = POLLIN };
			int           attempt;

			for (attempt = 0; attempt < 20; ++attempt) {
				(void)sessd_varlink_server_poll(fixture.server, 50);
				if (poll(&pipe_event, 1, 0) > 0) {
					ssize_t count = read(pipe_fd[0], response_buffer,
					                     sizeof(response_buffer) - 1U);

					if (count > 0) {
						response_buffer[count] = '\0';
						break;
					}
				}
			}
			ASSERT_TRUE(attempt < 20);
			(void)waitpid(child, NULL, 0);
			response = json_loads(response_buffer, 0, NULL);
			ASSERT_TRUE(response != NULL);
			error = json_object_get(response, "error");
			ASSERT_TRUE(error != NULL);
			ASSERT_TRUE(strcmp(json_string_value(error),
			                   "io.sessd.Error.PermissionDenied") == 0);
			json_decref(response);
		}
		(void)close(pipe_fd[0]);
	}
	free(dump);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_login_confirm_who(void)
{
	struct fixture fixture;
	json_t        *request;
	json_t        *response;
	json_t        *parameters;
	char          *dump;
	const char    *session_id;

	TEST_SKIP_IF(geteuid() != 0);
	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	request = login_request();
	dump = json_dumps(request, JSON_COMPACT);
	json_decref(request);
	response = exchange(&fixture, dump);
	parameters = json_object_get(response, "parameters");
	session_id = json_string_value(json_object_get(parameters, "session_id"));
	ASSERT_TRUE(session_id != NULL);
	{
		json_t *confirm = json_pack("{s:s,s:{s:s}}", "method", "io.sessd.Confirm",
		                            "parameters", "session_id", session_id);
		char   *confirm_dump;

		ASSERT_TRUE(confirm != NULL);
		confirm_dump = json_dumps(confirm, JSON_COMPACT);
		json_decref(confirm);
		ASSERT_TRUE(confirm_dump != NULL);
		json_decref(response);
		response = exchange(&fixture, confirm_dump);
		free(confirm_dump);
		ASSERT_TRUE(json_object_get(response, "error") == NULL);
		json_decref(response);
	}
	response = exchange(&fixture, "{\"method\":\"io.sessd.Who\"}");
	parameters = json_object_get(response, "parameters");
	ASSERT_TRUE(json_array_size(json_object_get(parameters, "sessions")) == 1);
	json_decref(response);
	free(dump);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_message_too_large(void)
{
	struct fixture fixture;
	char          *payload;
	json_t        *response;
	int            fd;

	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	fd = connect_client(fixture.socket_path);
	ASSERT_EQ_INT(sessd_varlink_server_poll(fixture.server, 100), 0);
	payload = malloc(SESSD_MAX_MESSAGE_SIZE + 1U);
	ASSERT_TRUE(payload != NULL);
	for (size_t index = 0; index < SESSD_MAX_MESSAGE_SIZE + 1U; ++index) {
		payload[index] = 'a';
	}
	ASSERT_TRUE(write(fd, payload, SESSD_MAX_MESSAGE_SIZE + 1U) > 0);
	(void)sessd_varlink_server_poll(fixture.server, 100);
	{
		char response_buffer[1024];

		ASSERT_EQ_INT(read_json(fd, response_buffer, sizeof(response_buffer)), 0);
		response = json_loads(response_buffer, 0, NULL);
		ASSERT_TRUE(response != NULL);
		ASSERT_TRUE(strcmp(json_string_value(json_object_get(response, "error")),
		                   "io.sessd.Error.MessageTooLarge") == 0);
		json_decref(response);
	}
	free(payload);
	(void)close(fd);
	fixture_destroy(&fixture);
	return 0;
}

static int fake_accept_calls;
static int fake_accept_mode;

static int fake_accept_fd = -1;

static int
fake_accept(int listener_fd)
{
	(void)listener_fd;
	fake_accept_calls += 1;
	if (fake_accept_calls == 1) {
		if (fake_accept_mode == 1) {
			errno = EMFILE;
			return -1;
		}
		if (fake_accept_mode == 2) {
			errno = EACCES;
			return -1;
		}
		if (fake_accept_mode == 3) {
			return (int)(1U << 20U);
		}
		if (fake_accept_mode == 4) {
			return fake_accept_fd;
		}
		if (fake_accept_mode == 5) {
			errno = EMFILE;
			return -1;
		}
		errno = ECONNABORTED;
		return -1;
	}
	if (fake_accept_mode == 5 && fake_accept_calls == 2) {
		return fake_accept_fd;
	}
	errno = EAGAIN;
	return -1;
}

static int fake_read_calls;
static int fake_read_mode;

static ssize_t
fake_read_eintr(int fd, void *buffer, size_t length)
{
	fake_read_calls += 1;
	if (fake_read_calls == 1) {
		if (fake_read_mode == 2) {
			errno = EIO;
			return -1;
		}
		if (fake_read_mode == 3) {
			return 0;
		}
		errno = EINTR;
		return -1;
	}
	return read(fd, buffer, length);
}

static int fake_write_calls;
static int fake_write_mode;

static ssize_t
fake_write(int fd, const void *buffer, size_t length)
{
	fake_write_calls += 1;
	if (fake_write_mode == 1) {
		errno = EPIPE;
		return -1;
	}
	if (fake_write_mode == 2) {
		if (fake_write_calls == 1) {
			size_t partial = length > 10U ? 10U : length;

			return write(fd, buffer, partial);
		}
		if (fake_write_calls == 2) {
			errno = EAGAIN;
			return -1;
		}
	}
	if (fake_write_mode == 3 && fake_write_calls == 1) {
		errno = EINTR;
		return -1;
	}
	if (fake_write_mode == 4) {
		return 0;
	}
	return write(fd, buffer, length);
}

static int
test_max_message_size(void)
{
	struct fixture    fixture;
	static const char prefix[] = "{\"method\":\"io.sessd.Who\",\"parameters\":{\"pad\":\"";
	static const char suffix[] = "\"}}";
	const size_t      total = SESSD_MAX_MESSAGE_SIZE - 1U;
	const size_t      prefix_length = sizeof(prefix) - 1U;
	const size_t      suffix_length = sizeof(suffix) - 1U;
	char             *request;
	json_t           *response;
	json_t           *parameters;

	ASSERT_TRUE(prefix_length + suffix_length < total);
	request = malloc(total + 1U);
	ASSERT_TRUE(request != NULL);
	for (size_t index = 0; index < prefix_length; ++index) {
		request[index] = prefix[index];
	}
	for (size_t index = 0; index < total - prefix_length - suffix_length; ++index) {
		request[prefix_length + index] = 'a';
	}
	for (size_t index = 0; index < suffix_length; ++index) {
		request[total - suffix_length + index] = suffix[index];
	}
	request[total] = '\0';

	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	response = exchange(&fixture, request);
	ASSERT_TRUE(response != NULL);
	ASSERT_TRUE(json_object_get(response, "error") == NULL);
	parameters = json_object_get(response, "parameters");
	ASSERT_TRUE(json_array_size(json_object_get(parameters, "sessions")) == 0);
	json_decref(response);
	free(request);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_accept_errors(void)
{
	struct fixture                    fixture;
	const struct sessd_varlink_io_ops ops = { .accept = fake_accept };

	fake_accept_calls = 0;
	fake_accept_mode = 1;
	ASSERT_EQ_INT(fixture_init_with_ops(&fixture, 1000, &ops), 0);
	ASSERT_EQ_INT(sessd_varlink_server_accept_all(fixture.server), 0);
	ASSERT_EQ_INT(fake_accept_calls, 3);
	fixture_destroy(&fixture);

	fake_accept_calls = 0;
	fake_accept_mode = 0;
	ASSERT_EQ_INT(fixture_init_with_ops(&fixture, 1000, &ops), 0);
	ASSERT_EQ_INT(sessd_varlink_server_accept_all(fixture.server), 0);
	ASSERT_EQ_INT(fake_accept_calls, 2);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_accept_emfile_drops_one(void)
{
	struct fixture                    fixture;
	const struct sessd_varlink_io_ops ops = { .accept = fake_accept };
	int                               pipe_fds[2];

	ASSERT_EQ_INT(pipe(pipe_fds), 0);
	fake_accept_fd = pipe_fds[0];
	fake_accept_calls = 0;
	fake_accept_mode = 5;
	ASSERT_EQ_INT(fixture_init_with_ops(&fixture, 1000, &ops), 0);
	ASSERT_EQ_INT(sessd_varlink_server_accept_all(fixture.server), 0);
	ASSERT_EQ_INT(fake_accept_calls, 3);
	(void)close(pipe_fds[1]);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_accept_other_errors(void)
{
	struct fixture                    fixture;
	const struct sessd_varlink_io_ops ops = { .accept = fake_accept };
	int                               pipe_fds[2];

	fake_accept_calls = 0;
	fake_accept_mode = 2;
	ASSERT_EQ_INT(fixture_init_with_ops(&fixture, 1000, &ops), 0);
	/* A transient accept error is logged and stops this pass, not fatal; only
	 * EBADF/EINVAL (a broken listener) would be returned to the caller. */
	ASSERT_EQ_INT(sessd_varlink_server_accept_all(fixture.server), 0);
	fixture_destroy(&fixture);

	fake_accept_calls = 0;
	fake_accept_mode = 3;
	ASSERT_EQ_INT(fixture_init_with_ops(&fixture, 1000, &ops), 0);
	ASSERT_EQ_INT(sessd_varlink_server_accept_all(fixture.server), 0);
	ASSERT_EQ_INT(fake_accept_calls, 2);
	fixture_destroy(&fixture);

	ASSERT_EQ_INT(pipe(pipe_fds), 0);
	fake_accept_fd = pipe_fds[0];
	fake_accept_calls = 0;
	fake_accept_mode = 4;
	ASSERT_EQ_INT(fixture_init_with_ops(&fixture, 1000, &ops), 0);
	ASSERT_EQ_INT(sessd_varlink_server_accept_all(fixture.server), 0);
	ASSERT_EQ_INT(fake_accept_calls, 2);
	(void)close(pipe_fds[1]);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_read_eintr(void)
{
	struct fixture                    fixture;
	const struct sessd_varlink_io_ops ops = { .read = fake_read_eintr };
	char                              response[SESSD_MAX_MESSAGE_SIZE];
	int                               fd;

	fake_read_calls = 0;
	ASSERT_EQ_INT(fixture_init_with_ops(&fixture, 1000, &ops), 0);
	fd = connect_client(fixture.socket_path);
	ASSERT_EQ_INT(send_json(fd, "{\"method\":\"org.varlink.service.GetInfo\"}"), 0);
	ASSERT_EQ_INT(sessd_varlink_server_poll(fixture.server, 100), 0);
	ASSERT_EQ_INT(sessd_varlink_server_poll(fixture.server, 100), 0);
	ASSERT_TRUE(fake_read_calls >= 2);
	ASSERT_EQ_INT(read_json(fd, response, sizeof(response)), 0);
	(void)close(fd);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_read_failures(void)
{
	struct fixture                    fixture;
	const struct sessd_varlink_io_ops ops = { .read = fake_read_eintr };
	int                               fd;

	fake_read_calls = 0;
	fake_read_mode = 2;
	ASSERT_EQ_INT(fixture_init_with_ops(&fixture, 1000, &ops), 0);
	fd = connect_client(fixture.socket_path);
	ASSERT_EQ_INT(sessd_varlink_server_poll(fixture.server, 100), 0);
	ASSERT_EQ_INT(sessd_varlink_server_handle_client(fixture.server, 0, POLLIN), 0);
	ASSERT_EQ_INT(sessd_varlink_server_client_fd(fixture.server, 0), -1);
	(void)close(fd);
	fixture_destroy(&fixture);

	fake_read_calls = 0;
	fake_read_mode = 3;
	ASSERT_EQ_INT(fixture_init_with_ops(&fixture, 1000, &ops), 0);
	fd = connect_client(fixture.socket_path);
	ASSERT_EQ_INT(sessd_varlink_server_poll(fixture.server, 100), 0);
	ASSERT_EQ_INT(sessd_varlink_server_handle_client(fixture.server, 0, POLLIN), 0);
	ASSERT_EQ_INT(sessd_varlink_server_client_fd(fixture.server, 0), -1);
	(void)close(fd);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_write_epipe(void)
{
	struct fixture                    fixture;
	const struct sessd_varlink_io_ops ops = { .write = fake_write };
	int                               fd;

	fake_write_calls = 0;
	fake_write_mode = 1;
	ASSERT_EQ_INT(fixture_init_with_ops(&fixture, 1000, &ops), 0);
	fd = connect_client(fixture.socket_path);
	ASSERT_EQ_INT(send_json(fd, "{\"method\":\"org.varlink.service.GetInfo\"}"), 0);
	ASSERT_EQ_INT(sessd_varlink_server_poll(fixture.server, 100), 0);
	ASSERT_EQ_INT(sessd_varlink_server_poll(fixture.server, 100), 0);
	ASSERT_TRUE(fake_write_calls >= 1);
	ASSERT_EQ_INT(sessd_varlink_server_client_fd(fixture.server, 0), -1);
	(void)close(fd);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_write_eintr_and_zero(void)
{
	struct fixture                    fixture;
	const struct sessd_varlink_io_ops ops = { .write = fake_write };
	int                               fd;

	fake_write_calls = 0;
	fake_write_mode = 3;
	ASSERT_EQ_INT(fixture_init_with_ops(&fixture, 1000, &ops), 0);
	fd = connect_client(fixture.socket_path);
	ASSERT_EQ_INT(send_json(fd, "{\"method\":\"org.varlink.service.GetInfo\"}"), 0);
	ASSERT_EQ_INT(sessd_varlink_server_poll(fixture.server, 100), 0);
	ASSERT_EQ_INT(sessd_varlink_server_poll(fixture.server, 100), 0);
	ASSERT_TRUE(fake_write_calls >= 2);
	(void)close(fd);
	fixture_destroy(&fixture);

	fake_write_calls = 0;
	fake_write_mode = 4;
	ASSERT_EQ_INT(fixture_init_with_ops(&fixture, 1000, &ops), 0);
	fd = connect_client(fixture.socket_path);
	ASSERT_EQ_INT(send_json(fd, "{\"method\":\"org.varlink.service.GetInfo\"}"), 0);
	ASSERT_EQ_INT(sessd_varlink_server_poll(fixture.server, 100), 0);
	ASSERT_EQ_INT(sessd_varlink_server_poll(fixture.server, 100), 0);
	ASSERT_EQ_INT(sessd_varlink_server_client_fd(fixture.server, 0), -1);
	(void)close(fd);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_write_partial(void)
{
	struct fixture                    fixture;
	const struct sessd_varlink_io_ops ops = { .write = fake_write };
	char                              response[SESSD_MAX_MESSAGE_SIZE];
	int                               fd;

	fake_write_calls = 0;
	fake_write_mode = 2;
	ASSERT_EQ_INT(fixture_init_with_ops(&fixture, 1000, &ops), 0);
	fd = connect_client(fixture.socket_path);
	ASSERT_EQ_INT(send_json(fd, "{\"method\":\"org.varlink.service.GetInfo\"}"), 0);
	ASSERT_EQ_INT(sessd_varlink_server_poll(fixture.server, 100), 0);
	ASSERT_EQ_INT(sessd_varlink_server_poll(fixture.server, 100), 0);
	ASSERT_EQ_INT(sessd_varlink_server_poll(fixture.server, 100), 0);
	ASSERT_TRUE(fake_write_calls >= 3);
	ASSERT_EQ_INT(read_json(fd, response, sizeof(response)), 0);
	(void)close(fd);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_drain_pending_output(void)
{
	struct fixture                    fixture;
	const struct sessd_varlink_io_ops ops = { .write = fake_write };
	char                              response[SESSD_MAX_MESSAGE_SIZE];
	int                               fd;

	fake_write_calls = 0;
	fake_write_mode = 2;
	ASSERT_EQ_INT(fixture_init_with_ops(&fixture, 1000, &ops), 0);
	fd = connect_client(fixture.socket_path);
	ASSERT_EQ_INT(send_json(fd, "{\"method\":\"org.varlink.service.GetInfo\"}"), 0);
	ASSERT_EQ_INT(sessd_varlink_server_poll(fixture.server, 100), 0);
	ASSERT_EQ_INT(sessd_varlink_server_poll(fixture.server, 100), 0);
	ASSERT_TRUE(((unsigned int)sessd_varlink_server_client_events(fixture.server, 0) &
	             (unsigned int)POLLOUT) != 0U);
	ASSERT_EQ_INT(sessd_varlink_server_drain(fixture.server, 1000), 0);
	ASSERT_EQ_INT(read_json(fd, response, sizeof(response)), 0);
	(void)close(fd);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_too_many_connections(void)
{
	struct fixture fixture;
	int            clients[SESSD_MAX_CONNECTIONS + 1U];
	char           response[1024];

	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	for (size_t index = 0; index < SESSD_ARRAY_SIZE(clients); ++index) {
		clients[index] = connect_client(fixture.socket_path);
		ASSERT_TRUE(clients[index] >= 0);
	}
	ASSERT_EQ_INT(sessd_varlink_server_accept_all(fixture.server), 0);
	ASSERT_EQ_INT(read_json(clients[SESSD_MAX_CONNECTIONS], response, sizeof(response)), 0);
	ASSERT_TRUE(strstr(response, "io.sessd.Error.TooManyConnections") != NULL);
	for (size_t index = 0; index < SESSD_ARRAY_SIZE(clients); ++index) {
		(void)close(clients[index]);
	}
	fixture_destroy(&fixture);
	return 0;
}

static int
test_idle_timeout(void)
{
	struct fixture  fixture;
	struct timespec delay = { .tv_sec = 0, .tv_nsec = 100000000L };
	int             fd;
	char            byte;

	ASSERT_EQ_INT(fixture_init(&fixture, 50), 0);
	fd = connect_client(fixture.socket_path);
	ASSERT_EQ_INT(sessd_varlink_server_poll(fixture.server, 100), 0);
	while (nanosleep(&delay, &delay) != 0 && errno == EINTR) {
	}
	(void)sessd_varlink_server_poll(fixture.server, 0);
	ASSERT_TRUE(read(fd, &byte, 1U) == 0);
	(void)close(fd);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_accept_loop(void)
{
	struct fixture fixture;
	int            first;
	int            second;
	char           response_buffer[1024];

	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	first = connect_client(fixture.socket_path);
	second = connect_client(fixture.socket_path);
	ASSERT_EQ_INT(send_json(first, "{\"method\":\"org.varlink.service.GetInfo\"}"), 0);
	ASSERT_EQ_INT(send_json(second, "{\"method\":\"org.varlink.service.GetInfo\"}"), 0);
	ASSERT_EQ_INT(sessd_varlink_server_poll(fixture.server, 100), 0);
	ASSERT_EQ_INT(sessd_varlink_server_poll(fixture.server, 100), 0);
	ASSERT_EQ_INT(read_json(first, response_buffer, sizeof(response_buffer)), 0);
	ASSERT_EQ_INT(read_json(second, response_buffer, sizeof(response_buffer)), 0);
	(void)close(first);
	(void)close(second);
	fixture_destroy(&fixture);
	return 0;
}

static int
insert_login(struct fixture *fixture, const char *event_id, const char *session_id,
             const char *user, int64_t timestamp_us, enum sessd_event_status status)
{
	struct sessd_event_t event = {
		.event_id = event_id,
		.session_id = session_id,
		.timestamp_us = timestamp_us,
		.type = SESSD_EVENT_LOGIN,
		.status = status,
		.user = user,
		.tty = "pts/0",
		.host = "host-a",
		.service = "sshd",
		.source_ip = "10.0.0.1",
		.container = NULL,
		.pid = 100,
		.pid_start_ticks = 200,
		.boot_id = "boot-a",
		.logout_us = 0,
	};

	return sessd_db_event_insert(fixture->db, &event, NULL);
}

static const char *
response_error(json_t *response)
{
	return json_string_value(json_object_get(response, "error"));
}

static int
test_read_model(void)
{
	struct fixture fixture;
	json_t        *response;
	json_t        *parameters;
	json_t        *array;
	json_t        *item;

	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	ASSERT_EQ_INT(
		insert_login(&fixture, "read-1", "session-a", "alice", 1000, SESSD_EVENT_CONFIRMED),
		0);
	ASSERT_EQ_INT(
		insert_login(&fixture, "read-2", "session-b", "bob", 2000, SESSD_EVENT_CONFIRMED),
		0);
	ASSERT_EQ_INT(sessd_db_event_close(fixture.db, "session-b", 2500), 0);
	ASSERT_EQ_INT(
		insert_login(&fixture, "read-3", "session-c", "alice", 3000, SESSD_EVENT_ABORTED),
		0);

	response = exchange(&fixture, "{\"method\":\"io.sessd.Status\"}");
	parameters = json_object_get(response, "parameters");
	ASSERT_TRUE(json_is_true(json_object_get(parameters, "healthy")));
	ASSERT_TRUE(json_is_true(json_object_get(parameters, "db_ok")));
	ASSERT_TRUE(json_is_false(json_object_get(parameters, "db_degraded")));
	ASSERT_TRUE(strcmp(json_string_value(json_object_get(parameters, "db_degraded_reason")),
	                   "none") == 0);
	ASSERT_EQ_INT((int)json_integer_value(json_object_get(parameters, "schema_version")),
	              SESSD_DB_SCHEMA_VERSION);
	ASSERT_TRUE(strcmp(json_string_value(json_object_get(parameters, "live_state_mode")),
	                   "standalone") == 0);
	ASSERT_TRUE(json_is_false(json_object_get(parameters, "logind_healthy")));
	ASSERT_EQ_INT((int)json_integer_value(json_object_get(parameters, "active_sessions_pam")),
	              1);
	ASSERT_EQ_INT(
		(int)json_integer_value(json_object_get(parameters, "active_sessions_logind")), 0);
	json_decref(response);

	response = exchange(&fixture, "{\"method\":\"io.sessd.Who\"}");
	parameters = json_object_get(response, "parameters");
	{
		json_t *who = json_array_get(json_object_get(parameters, "sessions"), 0);

		ASSERT_EQ_INT((int)json_array_size(json_object_get(parameters, "sessions")), 1);
		ASSERT_TRUE(strcmp(json_string_value(json_object_get(who, "source")), "pam") == 0);
	}
	json_decref(response);

	response = exchange(&fixture, "{\"method\":\"io.sessd.Last\"}");
	parameters = json_object_get(response, "parameters");
	ASSERT_EQ_INT((int)json_array_size(json_object_get(parameters, "sessions")), 2);
	json_decref(response);

	response = exchange(&fixture, "{\"method\":\"io.sessd.Last\",\"parameters\":"
	                              "{\"user\":\"alice\",\"limit\":1}}");
	parameters = json_object_get(response, "parameters");
	array = json_object_get(parameters, "sessions");
	ASSERT_EQ_INT((int)json_array_size(array), 1);
	item = json_array_get(array, 0);
	ASSERT_TRUE(strcmp(json_string_value(json_object_get(item, "session_id")), "session-a") ==
	            0);
	ASSERT_TRUE(strcmp(json_string_value(json_object_get(item, "type")), "login") == 0);
	ASSERT_TRUE(json_is_true(json_object_get(item, "still_logged_in")));
	json_decref(response);

	response = exchange(&fixture, "{\"method\":\"io.sessd.Last\",\"parameters\":"
	                              "{\"since_us\":1500,\"limit\":-1}}");
	parameters = json_object_get(response, "parameters");
	array = json_object_get(parameters, "sessions");
	ASSERT_EQ_INT((int)json_array_size(array), 1);
	item = json_array_get(array, 0);
	ASSERT_TRUE(strcmp(json_string_value(json_object_get(item, "session_id")), "session-b") ==
	            0);
	ASSERT_TRUE(json_is_false(json_object_get(item, "still_logged_in")));
	ASSERT_EQ_INT((int)json_integer_value(json_object_get(item, "logout_us")), 2500);
	ASSERT_TRUE(json_is_true(json_object_get(item, "logout_known")));
	json_decref(response);

	response = exchange(&fixture, "{\"method\":\"io.sessd.Lastlog\",\"parameters\":"
	                              "{\"user\":\"alice\"}}");
	parameters = json_object_get(response, "parameters");
	array = json_object_get(parameters, "entries");
	ASSERT_EQ_INT((int)json_array_size(array), 1);
	item = json_array_get(array, 0);
	ASSERT_EQ_INT((int)json_integer_value(json_object_get(item, "last_login_us")), 1000);
	ASSERT_TRUE(strcmp(json_string_value(json_object_get(item, "tty")), "pts/0") == 0);
	json_decref(response);

	response = exchange(&fixture, "{\"method\":\"io.sessd.Lastlog\",\"parameters\":"
	                              "{\"user\":\"nobody\"}}");
	parameters = json_object_get(response, "parameters");
	ASSERT_EQ_INT((int)json_array_size(json_object_get(parameters, "entries")), 0);
	json_decref(response);

	response = exchange(&fixture, "{\"method\":\"org.varlink.service."
	                              "GetInterfaceDescription\",\"parameters\":"
	                              "{\"interface\":\"org.varlink.service\"}}");
	parameters = json_object_get(response, "parameters");
	ASSERT_TRUE(json_string_value(json_object_get(parameters, "description")) != NULL);
	json_decref(response);

	fixture_destroy(&fixture);
	return 0;
}

static int
test_login_lifecycle(void)
{
	struct fixture fixture;
	json_t        *request;
	json_t        *response;
	json_t        *parameters;
	char          *dump;
	char           session_id[SESSD_UUID_STR_LEN];
	const char    *value;

	TEST_SKIP_IF(geteuid() != 0);
	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);

	request = json_pack("{s:s,s:{s:s,s:s,s:s,s:s,s:i,s:s}}", "method", "io.sessd.Login",
	                    "parameters", "event_id", "life-1", "user", "carol", "tty", "pts/2",
	                    "service", "sshd", "pid", 123, "boot_id", "boot-a");
	ASSERT_TRUE(request != NULL);
	dump = json_dumps(request, JSON_COMPACT);
	json_decref(request);
	ASSERT_TRUE(dump != NULL);
	response = exchange(&fixture, dump);
	free(dump);
	ASSERT_TRUE(response_error(response) == NULL);
	parameters = json_object_get(response, "parameters");
	value = json_string_value(json_object_get(parameters, "session_id"));
	ASSERT_TRUE(value != NULL);
	set_path(session_id, sizeof(session_id), value);
	ASSERT_TRUE(strcmp(json_string_value(json_object_get(parameters, "status")), "pending") ==
	            0);
	ASSERT_TRUE(json_is_false(json_object_get(parameters, "existing")));
	json_decref(response);

	request = json_pack("{s:s,s:{s:s}}", "method", "io.sessd.Confirm", "parameters",
	                    "session_id", session_id);
	ASSERT_TRUE(request != NULL);
	dump = json_dumps(request, JSON_COMPACT);
	json_decref(request);
	response = exchange(&fixture, dump);
	free(dump);
	ASSERT_TRUE(response_error(response) == NULL);
	json_decref(response);

	response = exchange(&fixture, "{\"method\":\"io.sessd.Who\"}");
	parameters = json_object_get(response, "parameters");
	ASSERT_EQ_INT((int)json_array_size(json_object_get(parameters, "sessions")), 1);
	json_decref(response);

	request = json_pack("{s:s,s:{s:s,s:I}}", "method", "io.sessd.Logout", "parameters",
	                    "session_id", session_id, "logout_us", (json_int_t)0);
	ASSERT_TRUE(request != NULL);
	dump = json_dumps(request, JSON_COMPACT);
	json_decref(request);
	response = exchange(&fixture, dump);
	free(dump);
	ASSERT_TRUE(response_error(response) == NULL);
	json_decref(response);

	response = exchange(&fixture, "{\"method\":\"io.sessd.Last\",\"parameters\":"
	                              "{\"user\":\"carol\"}}");
	parameters = json_object_get(response, "parameters");
	{
		json_t *item = json_array_get(json_object_get(parameters, "sessions"), 0);

		ASSERT_TRUE(item != NULL);
		ASSERT_TRUE(json_is_false(json_object_get(item, "still_logged_in")));
		ASSERT_TRUE(json_integer_value(json_object_get(item, "logout_us")) > 0);
		ASSERT_TRUE(json_is_true(json_object_get(item, "logout_known")));
		ASSERT_TRUE(strcmp(json_string_value(json_object_get(item, "status")), "closed") ==
		            0);
	}
	json_decref(response);

	response = exchange(&fixture, "{\"method\":\"io.sessd.Logout\",\"parameters\":"
	                              "{\"session_id\":\"missing\"}}");
	ASSERT_TRUE(response_error(response) != NULL);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.NotFound") == 0);
	json_decref(response);

	response = exchange(&fixture, "{\"method\":\"io.sessd.Confirm\",\"parameters\":"
	                              "{\"session_id\":\"missing\"}}");
	ASSERT_TRUE(response_error(response) != NULL);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.NotFound") == 0);
	json_decref(response);

	fixture_destroy(&fixture);
	return 0;
}

static int
test_login_confirmed_and_logout(void)
{
	struct fixture fixture;
	json_t        *request;
	json_t        *response;
	json_t        *parameters;
	char          *dump;
	char           session_id[SESSD_UUID_STR_LEN];
	const char    *value;

	TEST_SKIP_IF(geteuid() != 0);
	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);

	request =
		json_pack("{s:s,s:{s:s,s:s,s:s,s:s,s:i,s:s}}", "method", "io.sessd.LoginConfirmed",
		          "parameters", "event_id", "pam-event", "user", "pam", "tty", "ssh",
		          "service", "sshd", "pid", 222, "boot_id", "boot-pam");
	ASSERT_TRUE(request != NULL);
	dump = json_dumps(request, JSON_COMPACT);
	json_decref(request);
	ASSERT_TRUE(dump != NULL);
	response = exchange(&fixture, dump);
	free(dump);
	ASSERT_TRUE(response_error(response) == NULL);
	parameters = json_object_get(response, "parameters");
	value = json_string_value(json_object_get(parameters, "session_id"));
	ASSERT_TRUE(value != NULL);
	set_path(session_id, sizeof(session_id), value);
	ASSERT_TRUE(strcmp(json_string_value(json_object_get(parameters, "status")), "confirmed") ==
	            0);
	ASSERT_TRUE(json_is_false(json_object_get(parameters, "existing")));
	json_decref(response);

	request = json_pack("{s:s,s:{s:s,s:s,s:s,s:s}}", "method", "io.sessd.LoginConfirmed",
	                    "parameters", "event_id", "pam-event", "user", "pam", "tty", "ssh",
	                    "service", "sshd");
	ASSERT_TRUE(request != NULL);
	dump = json_dumps(request, JSON_COMPACT);
	json_decref(request);
	response = exchange(&fixture, dump);
	free(dump);
	ASSERT_TRUE(response_error(response) == NULL);
	parameters = json_object_get(response, "parameters");
	ASSERT_TRUE(strcmp(json_string_value(json_object_get(parameters, "session_id")),
	                   session_id) == 0);
	ASSERT_TRUE(json_is_true(json_object_get(parameters, "existing")));
	json_decref(response);

	response = exchange(&fixture, "{\"method\":\"io.sessd.Who\"}");
	parameters = json_object_get(response, "parameters");
	ASSERT_EQ_INT((int)json_array_size(json_object_get(parameters, "sessions")), 1);
	json_decref(response);

	request = json_pack("{s:s,s:{s:s,s:I}}", "method", "io.sessd.Logout", "parameters",
	                    "session_id", session_id, "logout_us", (json_int_t)1);
	ASSERT_TRUE(request != NULL);
	dump = json_dumps(request, JSON_COMPACT);
	json_decref(request);
	response = exchange(&fixture, dump);
	free(dump);
	ASSERT_TRUE(response_error(response) != NULL);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.InvalidArgument") == 0);
	json_decref(response);

	request = json_pack("{s:s,s:{s:s,s:I}}", "method", "io.sessd.Logout", "parameters",
	                    "session_id", session_id, "logout_us",
	                    (json_int_t)INT64_C(2147483647) * INT64_C(1000000));
	ASSERT_TRUE(request != NULL);
	dump = json_dumps(request, JSON_COMPACT);
	json_decref(request);
	response = exchange(&fixture, dump);
	free(dump);
	ASSERT_TRUE(response_error(response) != NULL);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.InvalidArgument") == 0);
	json_decref(response);

	response = exchange(&fixture, "{\"method\":\"io.sessd.Who\"}");
	parameters = json_object_get(response, "parameters");
	ASSERT_EQ_INT((int)json_array_size(json_object_get(parameters, "sessions")), 1);
	json_decref(response);

	request = json_pack("{s:s,s:{s:s,s:I}}", "method", "io.sessd.Logout", "parameters",
	                    "session_id", session_id, "logout_us", (json_int_t)0);
	ASSERT_TRUE(request != NULL);
	dump = json_dumps(request, JSON_COMPACT);
	json_decref(request);
	response = exchange(&fixture, dump);
	free(dump);
	ASSERT_TRUE(response_error(response) == NULL);
	json_decref(response);

	response = exchange(&fixture, "{\"method\":\"io.sessd.Who\"}");
	parameters = json_object_get(response, "parameters");
	ASSERT_EQ_INT((int)json_array_size(json_object_get(parameters, "sessions")), 0);
	json_decref(response);

	response = exchange(&fixture, "{\"method\":\"io.sessd.Last\",\"parameters\":"
	                              "{\"user\":\"pam\"}}");
	parameters = json_object_get(response, "parameters");
	{
		json_t *item = json_array_get(json_object_get(parameters, "sessions"), 0);

		ASSERT_TRUE(item != NULL);
		ASSERT_TRUE(json_is_false(json_object_get(item, "still_logged_in")));
		ASSERT_TRUE(json_integer_value(json_object_get(item, "logout_us")) > 0);
		ASSERT_TRUE(json_is_true(json_object_get(item, "logout_known")));
	}
	json_decref(response);

	fixture_destroy(&fixture);
	return 0;
}

static int
test_prune(void)
{
	struct fixture fixture;
	json_t        *response;
	json_t        *parameters;

	TEST_SKIP_IF(geteuid() != 0);
	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	/*
	 * Prune only deletes "history" rows: the query deliberately keeps
	 * LOGIN rows that are still PENDING or CONFIRMED (see
	 * sessd_db_prune_before()).  A CONFIRMED session is live and must
	 * survive a prune even when its timestamp is old.
	 *
	 * Use CLOSED sessions instead: a logout turns each login into history,
	 * so pruning the old rows must then remove all three.  All timestamps
	 * are supplied explicitly by the fixtures, so no wall-clock value
	 * (and therefore no libc-specific clock behaviour) is involved.
	 */
	ASSERT_EQ_INT(
		insert_login(&fixture, "prune-1", "prune-a", "p1", 100, SESSD_EVENT_CONFIRMED), 0);
	ASSERT_EQ_INT(sessd_db_event_close(fixture.db, "prune-a", 150), 0);
	ASSERT_EQ_INT(
		insert_login(&fixture, "prune-2", "prune-b", "p2", 200, SESSD_EVENT_CONFIRMED), 0);
	ASSERT_EQ_INT(sessd_db_event_close(fixture.db, "prune-b", 250), 0);
	ASSERT_EQ_INT(
		insert_login(&fixture, "prune-3", "prune-c", "p3", 300, SESSD_EVENT_CONFIRMED), 0);
	ASSERT_EQ_INT(sessd_db_event_close(fixture.db, "prune-c", 350), 0);

	response = exchange(&fixture, "{\"method\":\"io.sessd.Prune\",\"parameters\":"
	                              "{\"before_timestamp_us\":0}}");
	parameters = json_object_get(response, "parameters");
	ASSERT_TRUE(parameters != NULL);
	ASSERT_TRUE(json_is_integer(json_object_get(parameters, "deleted_count")));
	ASSERT_EQ_INT((int)json_integer_value(json_object_get(parameters, "deleted_count")), 0);
	json_decref(response);

	/* A cutoff of 1000 is above all three closed sessions (100/200/300),
	 * so prune must delete all three and report the count. */
	response = exchange(&fixture, "{\"method\":\"io.sessd.Prune\",\"parameters\":"
	                              "{\"before_timestamp_us\":1000}}");
	parameters = json_object_get(response, "parameters");
	ASSERT_TRUE(parameters != NULL);
	ASSERT_TRUE(json_is_integer(json_object_get(parameters, "deleted_count")));
	ASSERT_EQ_INT((int)json_integer_value(json_object_get(parameters, "deleted_count")), 3);
	json_decref(response);

	response = exchange(&fixture, "{\"method\":\"io.sessd.Prune\",\"parameters\":"
	                              "{\"before_timestamp_us\":1000}}");
	parameters = json_object_get(response, "parameters");
	ASSERT_EQ_INT((int)json_integer_value(json_object_get(parameters, "deleted_count")), 0);
	json_decref(response);

	response = exchange(&fixture, "{\"method\":\"io.sessd.Prune\"}");
	ASSERT_TRUE(response_error(response) != NULL);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.InvalidArgument") == 0);
	json_decref(response);

	fixture_destroy(&fixture);
	return 0;
}

static int
test_invalid_requests(void)
{
	struct fixture fixture;
	json_t        *response;
	json_t        *parameters;

	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);

	response = exchange(&fixture, "not json");
	ASSERT_TRUE(response_error(response) != NULL);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.InvalidArgument") == 0);
	json_decref(response);

	response = exchange(&fixture, "[]");
	ASSERT_TRUE(response_error(response) != NULL);
	json_decref(response);

	response = exchange(&fixture, "{}");
	ASSERT_TRUE(response_error(response) != NULL);
	json_decref(response);

	response = exchange(&fixture, "{\"method\":\"io.sessd.Missing\"}");
	ASSERT_TRUE(response_error(response) != NULL);
	ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.UnknownMethod") == 0);
	json_decref(response);

	response = exchange(&fixture, "{\"method\":\"org.varlink.service."
	                              "GetInterfaceDescription\",\"parameters\":"
	                              "{\"interface\":\"io.unknown\"}}");
	ASSERT_TRUE(response_error(response) != NULL);
	ASSERT_TRUE(strcmp(response_error(response), "org.varlink.service.InterfaceNotFound") == 0);
	json_decref(response);

	response = exchange(&fixture, "{\"method\":\"org.varlink.service."
	                              "GetInterfaceDescription\",\"parameters\":{}}");
	ASSERT_TRUE(response_error(response) != NULL);
	ASSERT_TRUE(strcmp(response_error(response), "org.varlink.service.InvalidParameter") == 0);
	json_decref(response);

	response = exchange(&fixture, "{\"method\":\"io.sessd.Lastb\"}");
	if (geteuid() == 0) {
		ASSERT_TRUE(response_error(response) == NULL);
		parameters = json_object_get(response, "parameters");
		ASSERT_EQ_INT((int)json_array_size(json_object_get(parameters, "entries")), 0);
	} else {
		ASSERT_TRUE(strcmp(response_error(response), "io.sessd.Error.PermissionDenied") ==
		            0);
	}
	json_decref(response);

	response = exchange(&fixture, "{\"method\":\"io.sessd.Confirm\",\"parameters\":{}}");
	ASSERT_TRUE(response_error(response) != NULL);
	json_decref(response);

	response = exchange(&fixture, "{\"method\":\"io.sessd.Logout\",\"parameters\":{}}");
	ASSERT_TRUE(response_error(response) != NULL);
	json_decref(response);

	response = exchange(&fixture, "{\"method\":\"io.sessd.Who\",\"parameters\":[]}");
	ASSERT_TRUE(response_error(response) == NULL);
	parameters = json_object_get(response, "parameters");
	ASSERT_EQ_INT((int)json_array_size(json_object_get(parameters, "sessions")), 0);
	json_decref(response);

	response = exchange(&fixture, "{\"method\":\"io.sessd.Login\",\"parameters\":{}}");
	ASSERT_TRUE(response_error(response) != NULL);
	json_decref(response);

	fixture_destroy(&fixture);
	return 0;
}

static int
test_api_guards(void)
{
	struct fixture               fixture;
	struct sessd_varlink_server *server = NULL;

	ASSERT_EQ_INT(sessd_varlink_server_poll(NULL, 0), -EINVAL);
	ASSERT_EQ_INT(sessd_varlink_server_drain(NULL, 0), -EINVAL);
	ASSERT_EQ_INT(sessd_varlink_server_drain(NULL, -1), -EINVAL);
	ASSERT_EQ_INT(sessd_varlink_server_handle_client(NULL, 0, 0), -EINVAL);
	ASSERT_EQ_INT(sessd_varlink_server_accept_all(NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_varlink_server_init(NULL, NULL, NULL, NULL, NULL, NULL, 0), -EINVAL);
	ASSERT_EQ_INT(
		sessd_varlink_server_init(&server, NULL, NULL, NULL, NULL, "/tmp/sessd-null", 1000),
		-EINVAL);
	ASSERT_TRUE(server == NULL);
	sessd_varlink_server_expire_idle(NULL);
	sessd_varlink_server_destroy(NULL);
	ASSERT_EQ_INT(sessd_varlink_server_listener_fd(NULL), -1);
	ASSERT_EQ_INT(sessd_varlink_server_client_fd(NULL, 0), -1);
	ASSERT_EQ_INT((int)sessd_varlink_server_max_clients(), (int)SESSD_MAX_CONNECTIONS);

	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	{
		char                         long_path[SESSD_MAX_PATH_LEN + 1U];
		struct sessd_varlink_server *bad = (struct sessd_varlink_server *)&bad;

		for (size_t index = 0; index < SESSD_MAX_PATH_LEN; ++index) {
			long_path[index] = 'a';
		}
		long_path[SESSD_MAX_PATH_LEN] = '\0';
		ASSERT_EQ_INT(sessd_varlink_server_init(&bad, fixture.db, &fixture.session,
		                                        fixture.live, NULL, long_path, 1000),
		              -ENAMETOOLONG);
		ASSERT_TRUE(bad == NULL);
		bad = (struct sessd_varlink_server *)&bad;
		ASSERT_EQ_INT(sessd_varlink_server_init(&bad, fixture.db, &fixture.session,
		                                        fixture.live, NULL, "", 1000),
		              -EINVAL);
		ASSERT_TRUE(bad == NULL);
	}
	ASSERT_EQ_INT(sessd_varlink_server_client_fd(fixture.server, SESSD_MAX_CONNECTIONS), -1);
	ASSERT_EQ_INT(sessd_varlink_server_handle_client(fixture.server, SESSD_MAX_CONNECTIONS, 0),
	              -EINVAL);
	ASSERT_EQ_INT(sessd_varlink_server_handle_client(fixture.server, 0, 0), 0);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_multiple_frames(void)
{
	struct fixture fixture;
	const char    *first = "{\"method\":\"org.varlink.service.GetInfo\"}";
	const char    *second = "{\"method\":\"io.sessd.Status\"}";
	char           payload[256];
	char           response[2048];
	size_t         used = 0;
	size_t         first_length = strlen(first) + 1U;
	size_t         second_length = strlen(second) + 1U;
	json_t        *parsed;
	int            fd;

	ASSERT_TRUE(first_length + second_length <= sizeof(payload));
	for (size_t index = 0; index < first_length; ++index) {
		payload[index] = first[index];
	}
	used = first_length;
	for (size_t index = 0; index < second_length; ++index) {
		payload[used + index] = second[index];
	}
	used += second_length;

	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	fd = connect_client(fixture.socket_path);
	ASSERT_TRUE(write(fd, payload, used) == (ssize_t)used);
	ASSERT_EQ_INT(sessd_varlink_server_poll(fixture.server, 100), 0);
	ASSERT_EQ_INT(sessd_varlink_server_poll(fixture.server, 100), 0);

	ASSERT_EQ_INT(read_json(fd, response, sizeof(response)), 0);
	parsed = json_loads(response, 0, NULL);
	ASSERT_TRUE(parsed != NULL);
	ASSERT_TRUE(strcmp(json_string_value(json_object_get(json_object_get(parsed, "parameters"),
	                                                     "product")),
	                   "sessd") == 0);
	json_decref(parsed);

	ASSERT_EQ_INT(read_json(fd, response, sizeof(response)), 0);
	parsed = json_loads(response, 0, NULL);
	ASSERT_TRUE(parsed != NULL);
	ASSERT_EQ_INT((int)json_integer_value(json_object_get(json_object_get(parsed, "parameters"),
	                                                      "schema_version")),
	              SESSD_DB_SCHEMA_VERSION);
	json_decref(parsed);

	(void)close(fd);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_eof_drains_complete_frames(void)
{
	struct fixture fixture;
	const char    *first = "{\"method\":\"org.varlink.service.GetInfo\"}";
	const char    *second = "{\"method\":\"io.sessd.Status\"}";
	char           payload[256];
	char           response[2048];
	size_t         used = 0;
	json_t        *parsed;
	int            fd;

	/* Two complete frames followed by EOF must both be answered: closing the
	 * client on read()==0 before draining loses the second request, and a
	 * client that half-closes after sending is a normal pattern. */
	ASSERT_TRUE(strlen(first) + 1U + strlen(second) + 1U <= sizeof(payload));
	memcpy(payload, first, strlen(first) + 1U);
	used = strlen(first) + 1U;
	memcpy(payload + used, second, strlen(second) + 1U);
	used += strlen(second) + 1U;

	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	fd = connect_client(fixture.socket_path);
	ASSERT_TRUE(write(fd, payload, used) == (ssize_t)used);
	ASSERT_EQ_INT(shutdown(fd, SHUT_WR), 0);
	/* The first poll reads both frames and queues the first reply. The reply
	 * is flushed and the second frame processed on subsequent iterations. */
	for (int attempt = 0; attempt < 4; ++attempt) {
		ASSERT_EQ_INT(sessd_varlink_server_poll(fixture.server, 100), 0);
	}

	ASSERT_EQ_INT(read_json(fd, response, sizeof(response)), 0);
	parsed = json_loads(response, 0, NULL);
	ASSERT_TRUE(parsed != NULL);
	ASSERT_TRUE(strcmp(json_string_value(json_object_get(json_object_get(parsed, "parameters"),
	                                                     "product")),
	                   "sessd") == 0);
	json_decref(parsed);

	ASSERT_EQ_INT(read_json(fd, response, sizeof(response)), 0);
	parsed = json_loads(response, 0, NULL);
	ASSERT_TRUE(parsed != NULL);
	ASSERT_EQ_INT((int)json_integer_value(json_object_get(json_object_get(parsed, "parameters"),
	                                                      "schema_version")),
	              SESSD_DB_SCHEMA_VERSION);
	json_decref(parsed);

	(void)close(fd);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_init_rejects_nonsocket_path(void)
{
	char                         template[] = "/tmp/sessd-varlink-nonsocket-XXXXXX";
	char                         path[SESSD_MAX_PATH_LEN];
	char                        *directory = mkdtemp(template);
	struct sessd_db             *db = NULL;
	struct sessd_session_manager session;
	struct sessd_live_state     *live = NULL;
	struct sessd_varlink_server *server = NULL;

	ASSERT_TRUE(directory != NULL);
	set_path(path, sizeof(path), directory);
	set_path(path + strlen(path), sizeof(path) - strlen(path), "/io.sessd");
	{
		int fd = open(path, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);

		ASSERT_TRUE(fd >= 0);
		ASSERT_EQ_INT(close(fd), 0);
	}
	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&session, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	ASSERT_EQ_INT(sessd_live_state_init(SESSD_LIVE_STATE_STANDALONE, db, &session, NULL, &live),
	              0);
	ASSERT_EQ_INT(sessd_varlink_server_init(&server, db, &session, live, NULL, path, 1000),
	              -EEXIST);
	ASSERT_TRUE(server == NULL);
	sessd_live_state_destroy(live);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	(void)unlink(path);
	(void)rmdir(directory);
	return 0;
}

static int
test_drain_inflight(void)
{
	struct fixture fixture;
	char           response[SESSD_MAX_MESSAGE_SIZE];
	json_t        *parsed;
	int            fd;

	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	fd = connect_client(fixture.socket_path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(send_json(fd, "{\"method\":\"org.varlink.service.GetInfo\"}"), 0);
	ASSERT_EQ_INT(sessd_varlink_server_drain(fixture.server, 1000), 0);
	ASSERT_EQ_INT(read_json(fd, response, sizeof(response)), 0);
	parsed = json_loads(response, 0, NULL);
	ASSERT_TRUE(parsed != NULL);
	ASSERT_TRUE(json_is_object(json_object_get(parsed, "parameters")));
	json_decref(parsed);
	ASSERT_EQ_INT(close(fd), 0);
	fixture_destroy(&fixture);
	return 0;
}

static int
corrupt_page(const char *path)
{
	unsigned char junk[4096];
	int           fd;

	for (size_t index = 0; index < sizeof(junk); ++index) {
		junk[index] = 0xffU;
	}
	fd = open(path, O_RDWR);
	ASSERT_TRUE(fd >= 0);
	ASSERT_TRUE(lseek(fd, 4096, SEEK_SET) == 4096);
	ASSERT_TRUE(write(fd, junk, sizeof(junk)) == (ssize_t)sizeof(junk));
	ASSERT_EQ_INT(close(fd), 0);
	return 0;
}

static int
test_status_reports_corruption(void)
{
	char                         path[] = "/tmp/sessd-status-corrupt-XXXXXX";
	struct sessd_db             *db = NULL;
	struct sessd_session_manager session;
	struct sessd_live_state     *live = NULL;
	json_t                      *request;
	json_t                      *response;
	int                          fd;

	fd = mkstemp(path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(close(fd), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	ASSERT_EQ_INT(sessd_db_open(path, &db), 0);
	for (int index = 0; index < 50; ++index) {
		char id[32];

		(void)snprintf(id, sizeof(id), "status-%d", index);
		ASSERT_EQ_INT(sessd_db_event_insert(db,
		                                    &(struct sessd_event_t){
							    .event_id = id,
							    .session_id = id,
							    .timestamp_us = 1000 + index,
							    .type = SESSD_EVENT_LOGIN,
							    .status = SESSD_EVENT_CONFIRMED,
							    .user = "alice",
							    .tty = "pts/0",
							    .service = "sshd",
						    },
		                                    NULL),
		              0);
	}
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	ASSERT_EQ_INT(corrupt_page(path), 0);
	ASSERT_EQ_INT(sessd_db_open(path, &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&session, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	ASSERT_EQ_INT(sessd_live_state_init(SESSD_LIVE_STATE_STANDALONE, db, &session, NULL, &live),
	              0);

	request = json_pack("{s:s}", "method", "io.sessd.Status");
	ASSERT_TRUE(request != NULL);
	response = sessd_varlink_dispatch(db, &session, live, NULL, 0, 0, request);
	json_decref(request);
	ASSERT_TRUE(response != NULL);
	ASSERT_TRUE(json_is_false(json_object_get(response, "healthy")));
	ASSERT_TRUE(json_is_false(json_object_get(response, "db_ok")));
	ASSERT_TRUE(json_is_true(json_object_get(response, "db_degraded")));
	ASSERT_TRUE(strcmp(json_string_value(json_object_get(response, "db_degraded_reason")),
	                   "corruption") == 0);
	json_decref(response);
	sessd_live_state_destroy(live);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	(void)unlink(path);
	return 0;
}

static int
test_golden_last_session_json(void)
{
	static const char expected[] =
		"{\"parameters\":{\"sessions\":[{\"session_id\":\"session-a\","
		"\"event_id\":\"last-1\",\"user\":\"alice\",\"tty\":\"pts/0\","
		"\"host\":\"host-a\",\"service\":\"sshd\",\"container\":\"\",\"source\":\"pam\","
		"\"login_us\":1000,\"idle_us\":0,\"idle_known\":false,"
		"\"logout_us\":0,\"logout_known\":false,\"still_logged_in\":true,"
		"\"status\":\"confirmed\",\"type\":\"login\"}]}}";
	struct fixture fixture;
	json_t        *response;
	char          *dump;

	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	ASSERT_EQ_INT(
		insert_login(&fixture, "last-1", "session-a", "alice", 1000, SESSD_EVENT_CONFIRMED),
		0);
	response = exchange(&fixture, "{\"method\":\"io.sessd.Last\"}");
	ASSERT_TRUE(response != NULL);
	dump = json_dumps(response, JSON_COMPACT);
	ASSERT_TRUE(dump != NULL);
	ASSERT_TRUE(strcmp(dump, expected) == 0);
	free(dump);
	json_decref(response);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_golden_who_pam_json(void)
{
	static const char expected[] =
		"{\"parameters\":{\"sessions\":[{\"session_id\":\"session-a\","
		"\"event_id\":\"last-1\",\"user\":\"alice\",\"tty\":\"pts/0\","
		"\"host\":\"host-a\",\"service\":\"sshd\",\"container\":\"\",\"source\":\"pam\","
		"\"login_us\":1000,\"idle_us\":0,\"idle_known\":false,"
		"\"logout_us\":0,\"logout_known\":false,\"still_logged_in\":true,"
		"\"status\":\"confirmed\",\"type\":\"login\"}]}}";
	struct fixture fixture;
	json_t        *response;
	char          *dump;

	ASSERT_EQ_INT(fixture_init(&fixture, 1000), 0);
	ASSERT_EQ_INT(
		insert_login(&fixture, "last-1", "session-a", "alice", 1000, SESSD_EVENT_CONFIRMED),
		0);
	response = exchange(&fixture, "{\"method\":\"io.sessd.Who\"}");
	ASSERT_TRUE(response != NULL);
	dump = json_dumps(response, JSON_COMPACT);
	ASSERT_TRUE(dump != NULL);
	ASSERT_TRUE(strcmp(dump, expected) == 0);
	free(dump);
	json_decref(response);
	fixture_destroy(&fixture);
	return 0;
}

static int
test_golden_who_logind_dedup_json(void)
{
	static const char expected[] =
		"{\"parameters\":{\"sessions\":[{\"session_id\":\"session-pam\","
		"\"event_id\":\"event-pam\",\"user\":\"alice\",\"tty\":\"pts/0\","
		"\"host\":\"host-a\",\"service\":\"sshd\",\"container\":\"\",\"source\":\"pam\","
		"\"login_us\":5000,\"idle_us\":9000000,\"idle_known\":true,"
		"\"logout_us\":0,\"logout_known\":false,\"still_logged_in\":true,"
		"\"status\":\"confirmed\",\"type\":\"login\"},{"
		"\"session_id\":\"\",\"event_id\":\"\",\"user\":\"bob\","
		"\"tty\":\"pts/2\",\"host\":\"host-b\",\"service\":\"sshd\","
		"\"container\":\"\",\"source\":\"logind\",\"login_us\":1712345678901234,"
		"\"idle_us\":42000000,\"idle_known\":true,"
		"\"logout_us\":0,\"logout_known\":false,"
		"\"still_logged_in\":true,\"status\":\"active\",\"type\":\"login\"}]}}";
	struct fixture fixture;
	json_t        *response;
	char          *dump;

	fake_v = (struct fake_logind_v){ 0 };
	fake_v.count = 2;
	fake_v.ids[0] = "c1";
	fake_v.users[0] = "alice";
	fake_v.ttys[0] = "pts/0";
	fake_v.services[0] = "sshd";
	fake_v.hosts[0] = "host-a";
	fake_v.leaders[0] = 100;
	fake_v.starts[0] = 123;
	fake_v.idles[0] = 9000000;
	fake_v.idle_known[0] = true;
	fake_v.ids[1] = "c2";
	fake_v.users[1] = "bob";
	fake_v.ttys[1] = "pts/2";
	fake_v.services[1] = "sshd";
	fake_v.hosts[1] = "host-b";
	fake_v.leaders[1] = 200;
	fake_v.starts[1] = INT64_C(1712345678901234);
	fake_v.idles[1] = 42000000;
	fake_v.idle_known[1] = true;

	ASSERT_EQ_INT(fixture_init_systemd(&fixture, 1000), 0);
	ASSERT_EQ_INT(insert_login(&fixture, "event-pam", "session-pam", "alice", 5000,
	                           SESSD_EVENT_CONFIRMED),
	              0);
	response = exchange(&fixture, "{\"method\":\"io.sessd.Who\"}");
	ASSERT_TRUE(response != NULL);
	dump = json_dumps(response, JSON_COMPACT);
	ASSERT_TRUE(dump != NULL);
	ASSERT_TRUE(strcmp(dump, expected) == 0);
	free(dump);
	json_decref(response);
	fixture_destroy(&fixture);
	fake_v = (struct fake_logind_v){ 0 };
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_getinfo),
	RUN_TEST(test_interface_description),
	RUN_TEST(test_status_reports_corruption),
	RUN_TEST(test_golden_last_session_json),
	RUN_TEST(test_golden_who_pam_json),
	RUN_TEST(test_golden_who_logind_dedup_json),
	RUN_TEST(test_permission_denied),
	RUN_TEST(test_login_confirm_who),
	RUN_TEST(test_message_too_large),
	RUN_TEST(test_max_message_size),
	RUN_TEST(test_accept_errors),
	RUN_TEST(test_accept_emfile_drops_one),
	RUN_TEST(test_accept_other_errors),
	RUN_TEST(test_read_eintr),
	RUN_TEST(test_read_failures),
	RUN_TEST(test_write_epipe),
	RUN_TEST(test_write_eintr_and_zero),
	RUN_TEST(test_write_partial),
	RUN_TEST(test_drain_pending_output),
	RUN_TEST(test_too_many_connections),
	RUN_TEST(test_idle_timeout),
	RUN_TEST(test_accept_loop),
	RUN_TEST(test_read_model),
	RUN_TEST(test_login_lifecycle),
	RUN_TEST(test_login_confirmed_and_logout),
	RUN_TEST(test_prune),
	RUN_TEST(test_invalid_requests),
	RUN_TEST(test_api_guards),
	RUN_TEST(test_multiple_frames),
	RUN_TEST(test_eof_drains_complete_frames),
	RUN_TEST(test_drain_inflight),
	RUN_TEST(test_init_rejects_nonsocket_path),
};

TEST_MAIN(cases)
