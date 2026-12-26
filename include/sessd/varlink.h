/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_VARLINK_H
#define SESSD_VARLINK_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "sessd/db.h"
#include "sessd/session.h"

/* API version is the protocol contract, not the package version. Version 1 is
 * the first protocol version; no earlier protocol was released. The connection
 * and size limits are DoS bounds from ADR-0002: 64 slots match the rootless
 * runner's file-descriptor budget, 64 KiB is the Varlink frame cap, and
 * 512 KiB lets a 1000-session response fit without unbounded allocation. */
#define SESSD_VARLINK_API_VERSION 1U
#define SESSD_MAX_CONNECTIONS 64U
#define SESSD_CLIENT_IDLE_TIMEOUT_MS 30000
#define SESSD_MAX_MESSAGE_SIZE 65536U
#define SESSD_MAX_RESPONSE_SIZE (512U * 1024U)
/* Bound a response while it is being built, before json_dumps allocates the
 * full serialization. The byte budget leaves room for the envelope keys. */
#define SESSD_MAX_RESPONSE_ROWS 5000U
#define SESSD_MAX_RESPONSE_JSON_SIZE (SESSD_MAX_RESPONSE_SIZE - 256U)
/* Replayed event timestamps are accepted within one day in the past and a
 * small clock-skew window in the future. Outside this range an event is
 * rejected as InvalidArgument rather than poisoning the history database. */
#define SESSD_VARLINK_MAX_REPLAY_AGE_US SESSD_USEC_PER_DAY
#define SESSD_VARLINK_MAX_CLOCK_SKEW_US (INT64_C(60) * SESSD_USEC_PER_SECOND)

struct sessd_live_state;
struct sessd_pid_monitor;
/**
 * struct sessd_varlink_server - opaque listener and client-slot table.
 *
 * Created by sessd_varlink_server_init() and released with
 * sessd_varlink_server_destroy(). The server owns the listener and client
 * descriptors but borrows db, session, live_state, and pid_monitor.
 */
struct sessd_varlink_server;

/**
 * struct sessd_varlink_io_ops - injectable syscall surface for tests.
 *
 * A NULL member selects the real libc syscall; in particular a NULL
 * peer_pidfd calls getsockopt(SOL_SOCKET, SO_PEERPIDFD, ...).
 */
struct sessd_varlink_io_ops {
	int (*accept)(int listener_fd);
	ssize_t (*read)(int fd, void *buffer, size_t length);
	ssize_t (*write)(int fd, const void *buffer, size_t length);
	int (*peer_pidfd)(int fd);
};

/**
 * sessd_varlink_server_init() - create the Varlink listener.
 * @param out receives the server; set to NULL on failure.
 * @param db open history database, borrowed for the server lifetime.
 * @param session session state machine, borrowed for the server lifetime.
 * @param live_state live-state view, borrowed for the server lifetime.
 * @param pid_monitor pidfd monitor used to bind confirmed sessions to a peer
 *                    pidfd; borrowed for the server lifetime, may be NULL.
 * @param socket_path UNIX socket path; the parent directory must exist or be
 *                    a single level that can be created.
 * @param idle_timeout_ms client idle limit; production uses the constant.
 *
 * The server owns the listener and client slots, but not db, session,
 * live_state, or pid_monitor. The socket is unlinked by destroy().
 *
 * @return 0 on success, -EINVAL for invalid arguments, another negative
 *         errno on socket or allocation failure.
 */
int sessd_varlink_server_init(struct sessd_varlink_server **out, struct sessd_db *db,
                              struct sessd_session_manager *session,
                              struct sessd_live_state      *live_state,
                              struct sessd_pid_monitor *pid_monitor, const char *socket_path,
                              int idle_timeout_ms);

/**
 * sessd_varlink_server_init_with_ops() - init with injectable I/O for tests.
 * @param out receives the server; set to NULL on failure.
 * @param db open history database, borrowed for the server lifetime.
 * @param session session state machine, borrowed for the server lifetime.
 * @param live_state live-state view, borrowed for the server lifetime.
 * @param pid_monitor pidfd monitor used to bind confirmed sessions; borrowed,
 *                    may be NULL.
 * @param socket_path UNIX socket path.
 * @param idle_timeout_ms client idle limit.
 * @param ops optional accept/read/write/peer_pidfd overrides; NULL members
 *            select libc.
 *
 * All other parameters and ownership rules match
 * sessd_varlink_server_init(). Tests use this to drive a client without a real
 * socket peer. The caller releases the server with
 * sessd_varlink_server_destroy().
 *
 * @return 0 on success, -EINVAL for invalid arguments, another negative errno
 *         on socket or allocation failure.
 */
int sessd_varlink_server_init_with_ops(struct sessd_varlink_server **out, struct sessd_db *db,
                                       struct sessd_session_manager *session,
                                       struct sessd_live_state      *live_state,
                                       struct sessd_pid_monitor     *pid_monitor,
                                       const char *socket_path, int idle_timeout_ms,
                                       const struct sessd_varlink_io_ops *ops);

/**
 * sessd_varlink_server_drain() - stop accepting and finish in-flight clients.
 * @param server initialized server.
 * @param timeout_ms maximum time to spend draining.
 *
 * The listener is shut down first, then pending reads and queued responses are
 * processed until no client has work or the timeout expires. The socket file is
 * still unlinked by sessd_varlink_server_destroy().
 *
 * @return 0 on success, -EINVAL for invalid arguments, another negative
 *         errno on a poll failure.
 */
int sessd_varlink_server_drain(struct sessd_varlink_server *server, int timeout_ms);

/**
 * sessd_varlink_server_destroy() - close clients, listener, and unlink socket.
 * @param server server to destroy; NULL is a no-op.
 */
void sessd_varlink_server_destroy(struct sessd_varlink_server *server);

/**
 * sessd_varlink_server_listener_fd() - listener descriptor.
 * @param server initialized server.
 * @return the descriptor, or -1 for NULL or a closed listener.
 */
int sessd_varlink_server_listener_fd(const struct sessd_varlink_server *server);

/**
 * sessd_varlink_server_max_clients() - compile-time client slot count.
 * @return SESSD_MAX_CONNECTIONS.
 */
size_t sessd_varlink_server_max_clients(void);

/**
 * sessd_varlink_server_client_fd() - fd for a stable client slot.
 * @param server initialized server.
 * @param index slot index below SESSD_MAX_CONNECTIONS.
 * @return the descriptor, or -1 for an invalid/free slot.
 */
int sessd_varlink_server_client_fd(const struct sessd_varlink_server *server, size_t index);

/**
 * sessd_varlink_server_client_pidfd() - peer pidfd for a stable client slot.
 * @param server initialized server.
 * @param index slot index below SESSD_MAX_CONNECTIONS.
 *
 * The descriptor is obtained with SO_PEERPIDFD immediately after accept(2)
 * and is owned by the server; it becomes readable when the peer process exits.
 *
 * @return the peer pidfd, or -1 for an invalid/free slot or when the kernel
 *         did not provide one.
 */
int sessd_varlink_server_client_pidfd(const struct sessd_varlink_server *server, size_t index);

/**
 * sessd_varlink_server_accept_all() - accept until EAGAIN.
 *
 * @param server initialized server.
 *
 * @return 0 on success, -EINVAL for a NULL server, another negative errno on
 *         a listener failure.
 */
int sessd_varlink_server_accept_all(struct sessd_varlink_server *server);

/**
 * sessd_varlink_server_client_events() - poll events wanted by one client.
 *
 * @param server initialized server.
 * @param index client slot index.
 *
 * Returns POLLIN for a live slot, plus POLLOUT when a response is still
 * queued. Returns 0 for an invalid or free slot.
 *
 * @return the poll mask, or 0 for an invalid/free slot.
 */
int sessd_varlink_server_client_events(const struct sessd_varlink_server *server, size_t index);

/**
 * sessd_varlink_server_next_timeout_ms() - milliseconds until the next idle
 * expiry.
 * @param server initialized server.
 * @param now_ms CLOCK_MONOTONIC milliseconds.
 *
 * @return the wait in milliseconds, or -1 when no client is connected or idle
 *         expiry is disabled.
 */
int sessd_varlink_server_next_timeout_ms(const struct sessd_varlink_server *server, int64_t now_ms);

/**
 * sessd_varlink_server_handle_client() - process one client's poll events.
 * @param server initialized server.
 * @param index client slot index.
 * @param revents poll(2) revents mask.
 *
 * @return 0 on success, -EINVAL for an invalid server or slot index,
 *         another negative errno on an unrecoverable client error.
 */
int sessd_varlink_server_handle_client(struct sessd_varlink_server *server, size_t index,
                                       short revents);

/**
 * sessd_varlink_server_expire_idle() - close clients past the idle timeout.
 * @param server initialized server; NULL is a no-op.
 */
void sessd_varlink_server_expire_idle(struct sessd_varlink_server *server);

/**
 * sessd_varlink_server_poll() - poll listener and clients for tests/tools.
 *
 * @param server initialized server.
 * @param timeout_ms poll(2) timeout.
 *
 * The daemon uses the fd accessors directly so it can include the signal pipe
 * in the same poll set.
 *
 * @return 0 on success, -EINVAL for a NULL server, another negative errno on
 *         a poll failure.
 */
int sessd_varlink_server_poll(struct sessd_varlink_server *server, int timeout_ms);

#endif /* SESSD_VARLINK_H */
