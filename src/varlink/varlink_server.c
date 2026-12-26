/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "sessd/varlink.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <jansson.h>

#include "sessd/common.h"
#include "sessd/log.h"
#include "sessd/pid_monitor.h"
#include "sessd/util_time.h"
#include "varlink_dispatch.h"

/* Linux >= 6.5 defines SO_PEERPIDFD as 77 in asm-generic/socket.h; older libc
 * headers (glibc 2.35 on Ubuntu 22.04, musl 1.2) do not expose it. Keep the
 * numeric value in sync with the kernel UAPI constant. */
#ifndef SO_PEERPIDFD
#	define SO_PEERPIDFD 77
#endif

/* Keep a plain copy of the cap because stringifying SESSD_MAX_MESSAGE_SIZE
 * would carry its "U" suffix into the error detail shown to clients. The
 * static assertion is what stops the two values from drift apart silently,
 * so a future cap change cannot make the message lie about the real limit. */
#define SESSD_MAX_MESSAGE_SIZE_DECIMAL 65536
#define SESSD_STR_HELPER(x) #x
#define SESSD_STR(x) SESSD_STR_HELPER(x)
#define SESSD_MAX_MESSAGE_SIZE_TEXT SESSD_STR(SESSD_MAX_MESSAGE_SIZE_DECIMAL)

_Static_assert(SESSD_MAX_MESSAGE_SIZE_DECIMAL == (int)SESSD_MAX_MESSAGE_SIZE,
               "error detail must match SESSD_MAX_MESSAGE_SIZE");

/**
 * struct varlink_client - one accepted connection.
 *
 * fd is -1 for a free slot. uid/gid/peer_pid_log are captured once with
 * SO_PEERCRED at accept() and deliberately never re-read: re-reading would give
 * no benefit (credentials are fixed for a UNIX socket) and would race with
 * close/reuse. peer_pidfd is the kernel pidfd from SO_PEERPIDFD, or -1 when
 * unavailable; peer_pid_log is log-only and never used to identify a session.
 * input/output are fixed buffers owned by the slot; input_length/output_length/
 * output_sent track partial frames so a slow peer cannot force a realloc.
 * last_active_ms uses CLOCK_MONOTONIC so wall-clock jumps cannot expire a live
 * client. closing is set once the peer is being disconnected and the last reply
 * has been written.
 */
struct varlink_client {
	int           fd;
	int           peer_pidfd;
	uid_t         uid;
	gid_t         gid;
	pid_t         peer_pid_log;
	unsigned char input[SESSD_MAX_MESSAGE_SIZE];
	size_t        input_length;
	char          output[SESSD_MAX_RESPONSE_SIZE];
	size_t        output_length;
	size_t        output_sent;
	int64_t       last_active_ms;
	bool          closing;
};

/**
 * struct sessd_varlink_server - listener, clients, and borrowed dependencies.
 *
 * socket_path is a NUL-terminated copy, not a pointer into argv, because the
 * server unlinks it at destroy time, long after main() may have reused that
 * memory. db, session, and live_state are borrowed from main() and must
 * outlive the server - the destructor does not own them. pid_monitor is also
 * borrowed from main() and passed to the dispatcher so a live LoginConfirmed
 * can bind its session_id to the connection's peer pidfd. io is the injectable
 * syscall surface so tests can simulate accept/read/write failures without
 * real sockets. clients is a fixed array of SESSD_MAX_CONNECTIONS slots; the
 * hard bound is the DoS guard from ADR-0002 (an unlimited list of sockets would
 * let a local peer exhaust the process), and it is why a full server sends
 * TooManyConnections instead of growing.
 */
struct sessd_varlink_server {
	int                           listener_fd;
	int                           reserve_fd;
	char                          socket_path[SESSD_MAX_PATH_LEN];
	struct sessd_db              *db;
	struct sessd_session_manager *session;
	struct sessd_live_state      *live_state;
	struct sessd_pid_monitor     *pid_monitor;
	struct sessd_varlink_io_ops   io;
	int                           idle_timeout_ms;
	struct varlink_client         clients[SESSD_MAX_CONNECTIONS];
};

static int64_t
monotonic_ms(void)
{
	struct timespec timestamp;

	if (clock_gettime(CLOCK_MONOTONIC, &timestamp) != 0) {
		return 0;
	}
	return (int64_t)timestamp.tv_sec * INT64_C(1000) + (int64_t)(timestamp.tv_nsec / 1000000L);
}

static int
set_fd_flags(int fd)
{
	int          flags;
	unsigned int updated;

	if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
		return -errno;
	}
	flags = fcntl(fd, F_GETFL);
	if (flags < 0) {
		return -errno;
	}
	updated = (unsigned int)flags | (unsigned int)O_NONBLOCK;
	if (fcntl(fd, F_SETFL, (int)updated) < 0) {
		return -errno;
	}
	return 0;
}

static void
client_reset(struct varlink_client *client, struct sessd_varlink_server *server)
{
	if (client->peer_pidfd >= 0) {
		/* The Varlink socket is per-call while the PAM process (and its
		 * session) outlives the call. If the pidfd is already readable,
		 * resolve the exit now to cover the race where the socket hangup
		 * is serviced before the pidfd exit. Otherwise retain the pidfd
		 * for a bounded grace period so poll(pidfd) closes the session
		 * when the peer process exits. */
		struct pollfd descriptor = {
			.fd = client->peer_pidfd,
			.events = POLLIN,
		};
		int rc = poll(&descriptor, 1U, 0);

		if (rc > 0) {
			if (server != NULL && server->pid_monitor != NULL) {
				int64_t closed = 0;
				int     exit_rc = sessd_pid_monitor_handle_pidfd_exit(
					server->pid_monitor, client->peer_pidfd, &closed);

				if (exit_rc != 0 && exit_rc != -ENOENT) {
					sessd_log_warn("varlink: peer pidfd exit: %s\n",
					               strerror(-exit_rc));
				}
			}
			(void)close(client->peer_pidfd);
		} else if (server != NULL && server->pid_monitor != NULL) {
			int64_t now_ms = 0;

			if (sessd_time_now_ms(&now_ms) == 0 &&
			    sessd_pid_monitor_retain_pidfd(server->pid_monitor, client->peer_pidfd,
			                                   now_ms + SESSD_PIDFD_RETAIN_MS) != 0) {
				(void)close(client->peer_pidfd);
			}
		} else {
			(void)close(client->peer_pidfd);
		}
		client->peer_pidfd = -1;
	}
	if (client->fd >= 0) {
		(void)close(client->fd);
	}
	client->fd = -1;
	client->uid = 0;
	client->gid = 0;
	client->peer_pid_log = 0;
	client->input_length = 0;
	client->output_length = 0;
	client->output_sent = 0;
	client->last_active_ms = 0;
	client->closing = false;
}

static void
client_close(struct varlink_client *client, struct sessd_varlink_server *server)
{
	client_reset(client, server);
}

static int
default_accept(int listener_fd)
{
	return accept(listener_fd, NULL, NULL);
}

static ssize_t
default_read(int fd, void *buffer, size_t length)
{
	return read(fd, buffer, length);
}

static ssize_t
default_write(int fd, const void *buffer, size_t length)
{
	return write(fd, buffer, length);
}

static int
default_peer_pidfd(int fd)
{
	int       pidfd = -1;
	socklen_t length = sizeof(pidfd);

	if (getsockopt(fd, SOL_SOCKET, SO_PEERPIDFD, &pidfd, &length) != 0 ||
	    length != sizeof(pidfd) || pidfd < 0) {
		return -1;
	}
	if (fcntl(pidfd, F_SETFD, FD_CLOEXEC) < 0) {
		(void)close(pidfd);
		return -1;
	}
	return pidfd;
}

static const struct sessd_varlink_io_ops default_io_ops = {
	.accept = default_accept,
	.read = default_read,
	.write = default_write,
	.peer_pidfd = default_peer_pidfd,
};

static int
client_flush(struct varlink_client *client, struct sessd_varlink_server *server)
{
	while (client->output_sent < client->output_length) {
		ssize_t count = server->io.write(client->fd, client->output + client->output_sent,
		                                 client->output_length - client->output_sent);

		if (count < 0) {
			if (errno == EINTR) {
				continue;
			}
			if (errno == EAGAIN || errno == EWOULDBLOCK) {
				return 0;
			}
			client_close(client, server);
			return 0;
		}
		if (count == 0) {
			client_close(client, server);
			return 0;
		}
		client->output_sent += (size_t)count;
	}

	client->output_length = 0;
	client->output_sent = 0;
	if (client->closing) {
		client_close(client, server);
	}
	return 0;
}

static int
client_queue_error(struct varlink_client *client, struct sessd_varlink_server *server,
                   const char *code, const char *detail)
{
	json_t *error;
	size_t  needed;
	char   *dump;
	size_t  length;

	/* An in-flight reply owns the output buffer until the last byte is sent.
	 * Writing an error over it now would splice two JSON frames into one and
	 * the peer would see a truncated document. */
	if (client->output_sent < client->output_length) {
		return 0;
	}
	error = sessd_varlink_error(code, detail);
	if (error == NULL) {
		client_close(client, server);
		return -ENOMEM;
	}
	needed = json_dumpb(error, NULL, 0, JSON_COMPACT);
	if (needed == 0U || needed >= sizeof(client->output)) {
		json_decref(error);
		client_close(client, server);
		return needed == 0U ? -ENOMEM : -E2BIG;
	}
	dump = json_dumps(error, JSON_COMPACT);
	json_decref(error);
	if (dump == NULL) {
		client_close(client, server);
		return -ENOMEM;
	}
	length = strlen(dump);
	for (size_t index = 0; index < length; ++index) {
		client->output[index] = dump[index];
	}
	client->output[length] = '\0';
	client->output_length = length + 1U;
	client->output_sent = 0;
	client->closing = true;
	free(dump);
	return client_flush(client, server);
}

static int
client_queue_response(struct varlink_client *client, struct sessd_varlink_server *server,
                      json_t *response)
{
	json_t *envelope = NULL;
	size_t  needed;
	char   *dump = NULL;
	size_t  length;

	/* Drop a late reply rather than scribble over one that is still going
	 * out; otherwise the peer reads a half-old, half-new JSON frame. */
	if (client->output_sent < client->output_length) {
		json_decref(response);
		return 0;
	}
	if (json_object_get(response, "error") != NULL) {
		envelope = response;
	} else {
		envelope = json_object();
		if (envelope == NULL) {
			json_decref(response);
			client_close(client, server);
			return -ENOMEM;
		}
		if (json_object_set(envelope, "parameters", response) != 0) {
			json_decref(envelope);
			json_decref(response);
			client_close(client, server);
			return -ENOMEM;
		}
		json_decref(response);
	}
	needed = json_dumpb(envelope, NULL, 0, JSON_COMPACT);
	if (needed == 0U) {
		json_decref(envelope);
		client_close(client, server);
		return -ENOMEM;
	}
	if (needed >= sizeof(client->output)) {
		json_decref(envelope);
		return client_queue_error(client, server, "io.sessd.Error.MessageTooLarge",
		                          "response exceeds the size limit");
	}
	dump = json_dumps(envelope, JSON_COMPACT);
	json_decref(envelope);
	if (dump == NULL) {
		client_close(client, server);
		return -ENOMEM;
	}
	length = strlen(dump);
	for (size_t index = 0; index < length; ++index) {
		client->output[index] = dump[index];
	}
	client->output[length] = '\0';
	client->output_length = length + 1U;
	client->output_sent = 0;
	free(dump);
	return client_flush(client, server);
}

static int
client_process_message(struct varlink_client *client, struct sessd_varlink_server *server,
                       size_t length)
{
	json_error_t error;
	json_t      *request;
	json_t      *response;

	request = json_loadb((const char *)client->input, length, JSON_REJECT_DUPLICATES, &error);
	if (request == NULL) {
		response = sessd_varlink_error("io.sessd.Error.InvalidArgument", "invalid JSON");
	} else {
		response = sessd_varlink_dispatch(
			server->db, server->session, server->live_state, server->pid_monitor,
			client->uid, client->peer_pid_log, client->peer_pidfd, request);
		json_decref(request);
	}
	if (response == NULL) {
		response = sessd_varlink_error("io.sessd.Error.Internal", "dispatch failed");
	}
	return client_queue_response(client, server, response);
}

/**
 * client_drain_input() - process complete NUL-terminated frames in order.
 *
 * A single read may contain several NUL-terminated requests, so we loop over
 * frames instead of assuming one read equals one request. We stop as soon as a
 * reply cannot be flushed, because the output buffer is shared: continuing
 * would either overwrite that reply or lose the next one, so the leftover
 * input waits for POLLOUT.
 */
static int
client_drain_input(struct varlink_client *client, struct sessd_varlink_server *server)
{
	while (client->fd >= 0) {
		size_t index;
		size_t remaining;
		bool   complete = false;
		int    rc;

		for (index = 0; index < client->input_length; ++index) {
			if (client->input[index] == '\0') {
				complete = true;
				break;
			}
		}
		if (!complete) {
			return 0;
		}
		remaining = client->input_length - index - 1U;
		rc = client_process_message(client, server, index);
		if (rc != 0 || client->fd < 0) {
			return rc;
		}
		for (size_t offset = 0; offset < remaining; ++offset) {
			client->input[offset] = client->input[index + 1U + offset];
		}
		client->input_length = remaining;
		if (client->output_sent < client->output_length) {
			return 0;
		}
	}
	return 0;
}

static int
client_read(struct varlink_client *client, struct sessd_varlink_server *server)
{
	for (;;) {
		size_t  available;
		ssize_t count;
		int     rc;

		/* Full does not automatically mean oversized: the last byte may be
		 * the NUL of a complete frame. Drain first, otherwise we would reject
		 * a valid request that just happened to fill the buffer exactly. */
		if (client->input_length == sizeof(client->input)) {
			rc = client_drain_input(client, server);
			if (rc != 0 || client->fd < 0) {
				return rc;
			}
			if (client->output_sent < client->output_length) {
				return 0;
			}
			if (client->input_length == sizeof(client->input)) {
				sessd_log_security(LOG_WARNING, "message too large: uid=%u\n",
				                   (unsigned int)client->uid);
				/* A literal assembled at compile time cannot be truncated
				 * by snprintf, so the cap in the detail is always complete. */
				return client_queue_error(
					client, server, "io.sessd.Error.MessageTooLarge",
					"message exceeds " SESSD_MAX_MESSAGE_SIZE_TEXT " bytes");
			}
			continue;
		}
		available = sizeof(client->input) - client->input_length;
		count = server->io.read(client->fd, client->input + client->input_length,
		                        available);
		if (count < 0) {
			if (errno == EINTR) {
				continue;
			}
			if (errno == EAGAIN || errno == EWOULDBLOCK) {
				break;
			}
			client_close(client, server);
			return 0;
		}
		if (count == 0) {
			/* EOF on a stream only stops new bytes, it does not throw away
			 * frames already buffered. Answer those before closing the slot,
			 * or a client that shut down its write side loses its last reply. */
			rc = client_drain_input(client, server);
			if (rc != 0 || client->fd < 0) {
				return rc;
			}
			if (client->input_length > 0U &&
			    client->output_sent == client->output_length) {
				/* A partial frame after EOF can never get its NUL, so no
				 * amount of waiting will make it parseable - log and drop it. */
				sessd_log_security(LOG_WARNING, "incomplete frame at EOF: uid=%u\n",
				                   (unsigned int)client->uid);
			}
			client_close(client, server);
			return 0;
		}
		client->input_length += (size_t)count;
	}
	return client_drain_input(client, server);
}

static int
client_handle(struct varlink_client *client, struct sessd_varlink_server *server, short revents)
{
	unsigned int events = (unsigned int)revents;
	bool         hangup = (events & (unsigned int)(POLLERR | POLLHUP | POLLNVAL)) != 0U;
	int          rc;

	client->last_active_ms = monotonic_ms();

	/* POLLHUP means the peer closed its writing side, not that our data is
	 * gone: a half-closed socket can still be written to. Flush and read first
	 * so a queued reply or a last complete request is not dropped during
	 * teardown - closing early is how a "clean" shutdown loses the final
	 * response. */
	if (client->output_sent < client->output_length) {
		rc = client_flush(client, server);
		if (rc != 0 || client->fd < 0) {
			return rc;
		}
	}
	if ((events & (unsigned int)POLLIN) != 0U) {
		rc = client_read(client, server);
		if (rc != 0 || client->fd < 0) {
			return rc;
		}
	}
	if (client->input_length > 0U && client->output_sent == client->output_length) {
		rc = client_drain_input(client, server);
		if (rc != 0 || client->fd < 0) {
			return rc;
		}
	}
	if (hangup) {
		client_close(client, server);
	}
	return 0;
}

static int
make_parent_dir(const char *path)
{
	char   directory[SESSD_MAX_PATH_LEN];
	char  *slash;
	size_t length;

	if (strlen(path) >= sizeof(directory)) {
		return -ENAMETOOLONG;
	}
	for (length = 0; length <= strlen(path); ++length) {
		directory[length] = path[length];
	}
	slash = strrchr(directory, '/');
	if (slash == NULL) {
		return 0;
	}
	*slash = '\0';
	if (directory[0] == '\0') {
		return 0;
	}
	{
		/* Override the daemon's private umask 0077 only for mkdir. With 0077
		 * the socket directory would be 0700 and unprivileged read clients
		 * could not traverse it, so the socket would exist but be unreachable.
		 * Restore the old umask immediately; the database must stay private. */
		mode_t previous_umask = umask(0022);
		int    mkdir_rc = mkdir(directory, 0755);

		(void)umask(previous_umask);
		if (mkdir_rc != 0 && errno != EEXIST) {
			return -errno;
		}
	}
	return 0;
}

static int
listener_open(const char *path, int *out_fd)
{
	struct sockaddr_un address = { 0 };
	struct stat        info;
	int                fd;
	int                rc;

	if (strlen(path) >= sizeof(address.sun_path)) {
		return -ENAMETOOLONG;
	}
	rc = make_parent_dir(path);
	if (rc != 0) {
		return rc;
	}
	if (lstat(path, &info) == 0) {
		if (!S_ISSOCK(info.st_mode)) {
			return -EEXIST;
		}
		if (unlink(path) != 0) {
			return -errno;
		}
	} else if (errno != ENOENT) {
		return -errno;
	}

	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) {
		return -errno;
	}
	/* Linux creates an AF_UNIX socket inode with mode 0777 & ~umask, and
	 * fchmod() on the socket fd does not change its filesystem mode. Set
	 * the umask to 0111 only across bind() so the socket is borne with mode
	 * 0666 without any path-based chmod() that a path swap could redirect
	 * onto an attacker's file. Restore the private umask immediately; the
	 * database and other files must stay private. */
	address.sun_family = AF_UNIX;
	for (size_t index = 0; index <= strlen(path); ++index) {
		address.sun_path[index] = path[index];
	}
	{
		mode_t previous_umask = umask(0111);
		int    bind_rc = bind(fd, (const struct sockaddr *)&address, sizeof(address));

		rc = bind_rc == 0 ? 0 : -errno;
		(void)umask(previous_umask);
	}
	if (rc != 0) {
		(void)close(fd);
		return rc;
	}
	if (listen(fd, (int)SESSD_MAX_CONNECTIONS) != 0) {
		rc = -errno;
		(void)close(fd);
		(void)unlink(path);
		return rc;
	}
	rc = set_fd_flags(fd);
	if (rc != 0) {
		(void)close(fd);
		(void)unlink(path);
		return rc;
	}
	*out_fd = fd;
	return 0;
}

int
sessd_varlink_server_init_with_ops(struct sessd_varlink_server **out, struct sessd_db *db,
                                   struct sessd_session_manager *session,
                                   struct sessd_live_state      *live_state,
                                   struct sessd_pid_monitor *pid_monitor, const char *socket_path,
                                   int idle_timeout_ms, const struct sessd_varlink_io_ops *ops)
{
	struct sessd_varlink_server *server;
	int                          rc;
	size_t                       index;

	if (out == NULL) {
		return -EINVAL;
	}
	*out = NULL;
	if (db == NULL || session == NULL || live_state == NULL || socket_path == NULL ||
	    socket_path[0] == '\0' || idle_timeout_ms <= 0) {
		return -EINVAL;
	}
	if (strlen(socket_path) >= SESSD_MAX_PATH_LEN) {
		return -ENAMETOOLONG;
	}
	server = calloc(1, sizeof(*server));
	if (server == NULL) {
		return -ENOMEM;
	}
	server->listener_fd = -1;
	server->reserve_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
	if (server->reserve_fd < 0) {
		rc = -errno;
		free(server);
		return rc;
	}
	server->db = db;
	server->session = session;
	server->live_state = live_state;
	server->pid_monitor = pid_monitor;
	server->io = default_io_ops;
	if (ops != NULL) {
		if (ops->accept != NULL) {
			server->io.accept = ops->accept;
		}
		if (ops->read != NULL) {
			server->io.read = ops->read;
		}
		if (ops->write != NULL) {
			server->io.write = ops->write;
		}
		if (ops->peer_pidfd != NULL) {
			server->io.peer_pidfd = ops->peer_pidfd;
		}
	}
	server->idle_timeout_ms = idle_timeout_ms;
	for (index = 0; index < SESSD_MAX_CONNECTIONS; ++index) {
		server->clients[index].fd = -1;
		server->clients[index].peer_pidfd = -1;
	}
	for (index = 0; index <= strlen(socket_path); ++index) {
		server->socket_path[index] = socket_path[index];
	}
	rc = listener_open(socket_path, &server->listener_fd);
	if (rc != 0) {
		(void)close(server->reserve_fd);
		free(server);
		return rc;
	}
	*out = server;
	return 0;
}

int
sessd_varlink_server_init(struct sessd_varlink_server **out, struct sessd_db *db,
                          struct sessd_session_manager *session,
                          struct sessd_live_state      *live_state,
                          struct sessd_pid_monitor *pid_monitor, const char *socket_path,
                          int idle_timeout_ms)
{
	return sessd_varlink_server_init_with_ops(out, db, session, live_state, pid_monitor,
	                                          socket_path, idle_timeout_ms, NULL);
}

int
sessd_varlink_server_drain(struct sessd_varlink_server *server, int timeout_ms)
{
	int64_t deadline;

	if (server == NULL || timeout_ms < 0) {
		return -EINVAL;
	}
	if (server->listener_fd >= 0) {
		/* Drain the backlog we already owe clients before shutdown() takes
		 * effect; those peers would otherwise hang on a connect() that was
		 * accepted by the kernel but never handled by us. */
		(void)sessd_varlink_server_accept_all(server);
		(void)shutdown(server->listener_fd, SHUT_RDWR);
	}
	deadline = monotonic_ms() + (int64_t)timeout_ms;
	for (;;) {
		struct pollfd fds[SESSD_MAX_CONNECTIONS];
		size_t        indices[SESSD_MAX_CONNECTIONS];
		size_t        count = 0;
		bool          pending_output = false;
		int64_t       now;
		int64_t       remaining;
		int           wait_ms;
		int           rc;

		for (size_t index = 0; index < SESSD_MAX_CONNECTIONS; ++index) {
			struct varlink_client *client = &server->clients[index];

			if (client->fd < 0) {
				continue;
			}
			fds[count].fd = client->fd;
			fds[count].events = POLLIN;
			if (client->output_sent < client->output_length) {
				fds[count].events = (short)((unsigned int)fds[count].events |
				                            (unsigned int)POLLOUT);
				pending_output = true;
			}
			fds[count].revents = 0;
			indices[count] = index;
			count += 1U;
		}
		if (count == 0U) {
			break;
		}
		now = monotonic_ms();
		if (now >= deadline) {
			break;
		}
		remaining = deadline - now;
		wait_ms = remaining > INT64_C(100) ? 100 : (int)remaining;
		rc = poll(fds, (nfds_t)count, wait_ms);
		if (rc < 0) {
			if (errno == EINTR) {
				continue;
			}
			return -errno;
		}
		if (rc == 0) {
			if (!pending_output) {
				break;
			}
			continue;
		}
		for (size_t index = 0; index < count; ++index) {
			if (fds[index].revents != 0) {
				(void)sessd_varlink_server_handle_client(server, indices[index],
				                                         fds[index].revents);
			}
		}
	}
	return 0;
}

void
sessd_varlink_server_destroy(struct sessd_varlink_server *server)
{
	size_t index;

	if (server == NULL) {
		return;
	}
	for (index = 0; index < SESSD_MAX_CONNECTIONS; ++index) {
		client_reset(&server->clients[index], server);
	}
	if (server->listener_fd >= 0) {
		(void)close(server->listener_fd);
	}
	if (server->reserve_fd >= 0) {
		(void)close(server->reserve_fd);
	}
	(void)unlink(server->socket_path);
	free(server);
}

int
sessd_varlink_server_listener_fd(const struct sessd_varlink_server *server)
{
	return server == NULL ? -1 : server->listener_fd;
}

size_t
sessd_varlink_server_max_clients(void)
{
	return SESSD_MAX_CONNECTIONS;
}

int
sessd_varlink_server_client_fd(const struct sessd_varlink_server *server, size_t index)
{
	if (server == NULL || index >= SESSD_MAX_CONNECTIONS) {
		return -1;
	}
	return server->clients[index].fd;
}

int
sessd_varlink_server_client_pidfd(const struct sessd_varlink_server *server, size_t index)
{
	if (server == NULL || index >= SESSD_MAX_CONNECTIONS) {
		return -1;
	}
	return server->clients[index].peer_pidfd;
}

int
sessd_varlink_server_accept_all(struct sessd_varlink_server *server)
{
	if (server == NULL) {
		return -EINVAL;
	}
	for (;;) {
		/* Start with an impossible uid and fill it only from SO_PEERCRED. If
		 * the option is missing or truncated we keep this sentinel and the
		 * root-only gate rejects the call; guessing uid 0 here would be a
		 * privilege escalation, so failing closed is the safe default. The
		 * peer pidfd is equally mandatory: without it the daemon cannot
		 * detect process exit, so the connection is dropped. */
		struct ucred credentials = { .uid = (uid_t)-1, .gid = (gid_t)-1, .pid = -1 };
		socklen_t    credentials_size = sizeof(credentials);
		int          peer_pidfd = -1;
		struct varlink_client *slot = NULL;
		int                    fd;
		int                    rc;
		size_t                 index;

		fd = server->io.accept(server->listener_fd);
		if (fd < 0) {
			if (errno == EINTR) {
				continue;
			}
			if (errno == EAGAIN || errno == EWOULDBLOCK) {
				return 0;
			}
			if (errno == ECONNABORTED) {
				continue;
			}
			if (errno == EMFILE || errno == ENFILE) {
				int saved_errno = errno;

				/* At EMFILE the listener stays readable and every accept()
				 * fails, so a level-triggered loop would spin at 100% CPU.
				 * Closing the reserve fd frees one descriptor; accepting and
				 * immediately dropping a pending connection consumes the
				 * readable event, then reopening the reserve keeps the trick
				 * available for the next burst. */
				if (server->reserve_fd >= 0) {
					int dropped;

					(void)close(server->reserve_fd);
					server->reserve_fd = -1;
					dropped = server->io.accept(server->listener_fd);
					if (dropped >= 0) {
						(void)close(dropped);
					}
					server->reserve_fd =
						open("/dev/null", O_RDONLY | O_CLOEXEC);
					sessd_log_error("varlink accept: %s; dropped one pending "
					                "connection\n",
					                strerror(saved_errno));
					if (server->reserve_fd >= 0) {
						continue;
					}
				}
				sessd_log_error("varlink accept: %s\n", strerror(saved_errno));
				return -EMFILE;
			}
			/* Only a broken listener (EBADF) or a programming error (EINVAL)
			 * means we cannot recover, so those are fatal. Network transients
			 * (ENETDOWN, EPROTO, ENOBUFS, and so on) are logged and skipped:
			 * one bad accept should not stop the daemon serving other clients.
			 * We return rather than continue because, unlike EINTR, retrying
			 * these immediately would just busy-loop. */
			if (errno == EBADF || errno == EINVAL) {
				return -errno;
			}
			sessd_log_warn("varlink accept: transient error: %s\n", strerror(errno));
			return 0;
		}
		rc = set_fd_flags(fd);
		if (rc != 0) {
			(void)close(fd);
			continue;
		}
		if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &credentials, &credentials_size) != 0 ||
		    credentials_size != sizeof(credentials)) {
			(void)close(fd);
			continue;
		}
		peer_pidfd = server->io.peer_pidfd(fd);
		if (peer_pidfd < 0) {
			(void)close(fd);
			continue;
		}
		for (index = 0; index < SESSD_MAX_CONNECTIONS; ++index) {
			if (server->clients[index].fd < 0) {
				slot = &server->clients[index];
				break;
			}
		}
		if (slot == NULL) {
			sessd_log_security(LOG_WARNING, "too many connections: uid=%u\n",
			                   (unsigned int)credentials.uid);
			static const char too_many[] =
				"{\"error\":\"io.sessd.Error.TooManyConnections\","
				"\"parameters\":{\"detail\":\"too many connections\"}}\0";
			ssize_t ignored = server->io.write(fd, too_many, sizeof(too_many) - 1U);

			(void)ignored;
			(void)close(peer_pidfd);
			(void)close(fd);
			continue;
		}
		if (server->pid_monitor != NULL &&
		    sessd_pid_monitor_register_pidfd(server->pid_monitor, peer_pidfd,
		                                     credentials.pid) != 0) {
			(void)close(peer_pidfd);
			(void)close(fd);
			continue;
		}
		slot->fd = fd;
		slot->peer_pidfd = peer_pidfd;
		slot->uid = credentials.uid;
		slot->gid = credentials.gid;
		slot->peer_pid_log = credentials.pid;
		slot->input_length = 0;
		slot->output_length = 0;
		slot->output_sent = 0;
		slot->last_active_ms = monotonic_ms();
		slot->closing = false;
	}
}

int
sessd_varlink_server_client_events(const struct sessd_varlink_server *server, size_t index)
{
	const struct varlink_client *client;
	int                          events = POLLIN;

	if (server == NULL || index >= SESSD_MAX_CONNECTIONS) {
		return 0;
	}
	client = &server->clients[index];
	if (client->fd < 0) {
		return 0;
	}
	if (client->output_sent < client->output_length) {
		events = (int)((unsigned int)events | (unsigned int)POLLOUT);
	}
	return events;
}

int
sessd_varlink_server_next_timeout_ms(const struct sessd_varlink_server *server, int64_t now_ms)
{
	int64_t timeout = -1;

	if (server == NULL || server->idle_timeout_ms <= 0) {
		return -1;
	}
	for (size_t index = 0; index < SESSD_MAX_CONNECTIONS; ++index) {
		const struct varlink_client *client = &server->clients[index];
		int64_t                      deadline;

		if (client->fd < 0) {
			continue;
		}
		deadline = client->last_active_ms + server->idle_timeout_ms - now_ms;
		if (deadline < 0) {
			deadline = 0;
		}
		if (timeout < 0 || deadline < timeout) {
			timeout = deadline;
		}
	}
	return timeout < 0 ? -1 : (int)timeout;
}

int
sessd_varlink_server_handle_client(struct sessd_varlink_server *server, size_t index, short revents)
{
	if (server == NULL || index >= SESSD_MAX_CONNECTIONS) {
		return -EINVAL;
	}
	if (server->clients[index].fd < 0) {
		return 0;
	}
	return client_handle(&server->clients[index], server, revents);
}

void
sessd_varlink_server_expire_idle(struct sessd_varlink_server *server)
{
	int64_t now;
	size_t  index;

	if (server == NULL) {
		return;
	}
	now = monotonic_ms();
	for (index = 0; index < SESSD_MAX_CONNECTIONS; ++index) {
		struct varlink_client *client = &server->clients[index];

		/* The boundary is inclusive rather then exclusive: a client sitting
		 * exactly at the idle limit is closed. See ADR-0002. */
		if (client->fd >= 0 &&
		    now - client->last_active_ms >= (int64_t)server->idle_timeout_ms) {
			client_close(client, server);
		}
	}
}

int
sessd_varlink_server_poll(struct sessd_varlink_server *server, int timeout_ms)
{
	struct pollfd fds[1U + SESSD_MAX_CONNECTIONS];
	size_t        client_indices[SESSD_MAX_CONNECTIONS];
	size_t        client_count = 0;
	size_t        index;
	int           rc;

	if (server == NULL) {
		return -EINVAL;
	}
	fds[0].fd = server->listener_fd;
	fds[0].events = POLLIN;
	fds[0].revents = 0;
	for (index = 0; index < SESSD_MAX_CONNECTIONS; ++index) {
		if (server->clients[index].fd >= 0) {
			fds[1U + client_count].fd = server->clients[index].fd;
			fds[1U + client_count].events = POLLIN;
			if (server->clients[index].output_sent <
			    server->clients[index].output_length) {
				fds[1U + client_count].events =
					(short)((unsigned int)fds[1U + client_count].events |
					        (unsigned int)POLLOUT);
			}
			fds[1U + client_count].revents = 0;
			client_indices[client_count] = index;
			client_count += 1U;
		}
	}

	rc = poll(fds, (nfds_t)(1U + client_count), timeout_ms);
	if (rc < 0) {
		return errno == EINTR ? 0 : -errno;
	}
	if (((unsigned int)fds[0].revents & (unsigned int)POLLIN) != 0U) {
		int accept_rc = sessd_varlink_server_accept_all(server);

		if (accept_rc != 0) {
			return accept_rc;
		}
	}
	for (index = 0; index < client_count; ++index) {
		if (fds[1U + index].revents != 0) {
			(void)sessd_varlink_server_handle_client(server, client_indices[index],
			                                         fds[1U + index].revents);
		}
	}
	sessd_varlink_server_expire_idle(server);
	return 0;
}
