/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_PAM_SESSD_H
#define SESSD_PAM_SESSD_H

#include <jansson.h>
#include <stdint.h>
#include <sys/types.h>

#include "sessd/common.h"

/* PAM must never hang a login, so 500 ms bound the whole Varlink call. The API
 * version is the module/daemon handshake, independent of package SemVer. */
#define SESSD_PAM_DEFAULT_SOCKET_PATH "/run/sessd/io.sessd"
#define SESSD_PAM_DEFAULT_SPOOL_DIR "/var/lib/sessd/spool"
#define SESSD_PAM_TIMEOUT_MS 500
#define SESSD_PAM_REQUIRED_API_VERSION 1

/**
 * struct sessd_pam_config - parsed PAM module options.
 *
 * socket_path and spool_dir are borrowed NUL-terminated strings (defaults are
 * applied by the module). timeout_ms is the total Varlink deadline; 0 selects
 * SESSD_PAM_TIMEOUT_MS.
 */
struct sessd_pam_config {
	const char *socket_path;
	const char *spool_dir;
	int         timeout_ms;
};

/**
 * struct sessd_pam_identity - identity captured from the PAM handle.
 *
 * All strings are borrowed for the call and may be NULL/empty when the PAM
 * item is absent. user and tty are the login identity; host is PAM_RHOST,
 * source_ip is its normalized IP literal when host is an IP. service is the
 * PAM service name. ruser is logged only and is not persisted. container is
 * the resolved container ID/name, or NULL/empty on a host. pid is the PID in
 * the initial PID namespace when it is known; a container session sets it to 0
 * because a private PID namespace exposes only container-local PIDs.
 * pid_start_ticks identify the session leader (0 when unknown); boot_id is the
 * current boot.
 */
struct sessd_pam_identity {
	const char *user;
	const char *tty;
	const char *host;
	const char *service;
	const char *source_ip;
	const char *ruser;
	const char *container;
	pid_t       pid;
	int64_t     pid_start_ticks;
	const char *boot_id;
};

/**
 * struct sessd_pam_session_data - state kept between open and close.
 *
 * Stored per PAM handle with pam_set_data(). All fields are fixed
 * NUL-terminated buffers owned by the struct. session_id/event_id are the
 * daemon UUIDs; user/tty/service are the lookup attributes used when the
 * session id is unavailable at logout.
 */
struct sessd_pam_session_data {
	char session_id[SESSD_UUID_STR_LEN];
	char event_id[SESSD_UUID_STR_LEN];
	char user[SESSD_MAX_USER_LEN];
	char tty[SESSD_MAX_TTY_LEN];
	char service[SESSD_MAX_SERVICE_LEN];
};

/**
 * struct sessd_pam_client_ops - injectable Varlink transport for tests.
 * @param call performs one Varlink method call. Returns 0 on transport success and
 *        stores the parsed response object in `response_out`. The caller owns
 *        the returned object.
 */
struct sessd_pam_client_ops {
	int (*call)(void *ctx, const char *method, json_t *parameters, json_t **response_out);
};

/**
 * sessd_pam_session_open() - record an atomic confirmed login.
 *
 * The event is written to the spool before the call and removed only after
 * success or a permanent error. Transport and version-skew failures leave the
 * event in the spool. Daemon unavailability does not fail the PAM session; PAM
 * converts that outcome to PAM_SUCCESS.
 *
 * @param config parsed PAM options.
 * @param identity captured PAM identity; user must be non-empty.
 * @param ops transport operations.
 * @param ops_ctx opaque context for `ops`.
 * @param out receives the session data; event_id is always set on success.
 *
 * @return 0 on a completed attempt (including an unavailable daemon),
 *         -EINVAL on invalid arguments or a field that does not fit,
 *         -EIO when the system clock or UUID generator fails.
 */
int sessd_pam_session_open(const struct sessd_pam_config     *config,
                           const struct sessd_pam_identity   *identity,
                           const struct sessd_pam_client_ops *ops, void *ops_ctx,
                           struct sessd_pam_session_data *out);

/**
 * sessd_pam_record_failure() - record one failed authentication attempt.
 *
 * The event is spooled before the Varlink call. A transport or version-skew
 * failure leaves it for replay; a permanent error removes it. Daemon
 * unavailability does not fail the PAM authentication stack.
 *
 * @param config parsed PAM options.
 * @param identity captured PAM identity; user must be non-empty.
 * @param ops transport operations.
 * @param ops_ctx opaque context for `ops`.
 *
 * @return 0 on a completed attempt (including an unavailable daemon),
 *         -EINVAL on invalid arguments or a field that does not fit,
 *         -EIO when the system clock or UUID generator fails.
 */
int sessd_pam_record_failure(const struct sessd_pam_config     *config,
                             const struct sessd_pam_identity   *identity,
                             const struct sessd_pam_client_ops *ops, void *ops_ctx);

/**
 * sessd_pam_session_close() - record a logout with attribute fallback.
 * @param config parsed PAM options.
 * @param identity captured PAM identity.
 * @param ops transport operations.
 * @param ops_ctx opaque context for `ops`.
 * @param session may carry an empty session_id; user/tty/service are then used.
 *
 * @return 0 on a completed attempt (including an unavailable daemon),
 *         -EINVAL on invalid arguments or a field that does not fit,
 *         -EIO when the system clock or UUID generator fails.
 */
int sessd_pam_session_close(const struct sessd_pam_config       *config,
                            const struct sessd_pam_session_data *session,
                            const struct sessd_pam_identity     *identity,
                            const struct sessd_pam_client_ops *ops, void *ops_ctx);

/**
 * sessd_pam_replay() - replay the spool through the client.
 *
 * @param config parsed PAM options.
 * @param ops transport operations.
 * @param ops_ctx opaque context for `ops`.
 *
 * Returns 0 when a replay pass completed (including a transient stop), or
 * -EINVAL on invalid arguments. Each spool event is bounded by one client
 * call; a pass may process many events and is bounded by the spool file cap,
 * not by a single call.
 *
 * @return 0 on a completed pass, -EINVAL for invalid arguments.
 */
int sessd_pam_replay(const struct sessd_pam_config *config, const struct sessd_pam_client_ops *ops,
                     void *ops_ctx);

#endif /* SESSD_PAM_SESSD_H */
