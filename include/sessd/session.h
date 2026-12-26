/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_SESSION_H
#define SESSD_SESSION_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

#include "sessd/common.h"
#include "sessd/db.h"

/* PENDING is a direct-client window, not a PAM delay; 60 seconds matches the
 * documented default and keeps abandoned 2PC rows short-lived. Retention is
 * one year so the read model keeps a useful annual history by default. */
#define SESSD_SESSION_DEFAULT_TIMEOUT_US INT64_C(60000000)
#define SESSD_SESSION_DEFAULT_RETENTION_DAYS 365U
/* Upper bound for the configured retention window: 100 years, which keeps the
 * day-to-microsecond conversion well inside int64_t. */
#define SESSD_SESSION_MAX_RETENTION_DAYS 36500U

/**
 * struct sessd_session_manager - session state machine and DB health cache.
 *
 * Caller-owned (normally a stack object in main()) and initialized by
 * sessd_session_init(). db is borrowed and must outlive the manager.
 * pending_timeout_us is the PENDING expiration window.
 *
 * db_ok/db_degraded/db_degraded_reason/db_health_checked_ms cache the last
 * health decision. db_degraded and its first reason are sticky until a manual
 * restart; later failures only set db_ok=false and never overwrite the reason.
 * db_ok is refreshed at most every 5 seconds. The fields are plain values because the
 * daemon is single-threaded (ADR-0005); a future writer thread must
 * synchronize them.
 */
struct sessd_session_manager {
	struct sessd_db *db;
	int64_t          pending_timeout_us;
	unsigned int     retention_days;
	/* Cached database health. Startup and daily maintenance refresh db_ok;
	 * db_degraded is sticky until a manual restart after recovery. */
	bool                          db_ok;
	bool                          db_degraded;
	enum sessd_db_degraded_reason db_degraded_reason;
	int64_t                       db_health_checked_ms;
};

/**
 * struct sessd_login_request - login fields supplied by a client.
 *
 * All strings are borrowed for the call. event_id and user are required and
 * must be non-empty; tty, host, service, source_ip, and container are optional
 * and may be NULL. peer_pidfd is the kernel peer pidfd bound to a live login,
 * or -1 when no peer identity is available. pid_log is an informational host
 * PID for the audit row and is never used for identity or session closure.
 */
struct sessd_login_request {
	const char *event_id;
	const char *user;
	const char *tty;
	const char *host;
	const char *service;
	const char *source_ip;
	const char *container;
	int         peer_pidfd;
	pid_t       pid_log;
	const char *boot_id_log;
};

/**
 * struct sessd_login_response - result of a login call.
 *
 * Owned by the caller and filled by the session API. session_id is a
 * NUL-terminated UUID. status is the event state after the call. existing is
 * true when event_id was already registered and the original session was
 * returned instead of creating a duplicate.
 */
struct sessd_login_response {
	char                    session_id[SESSD_UUID_STR_LEN];
	enum sessd_event_status status;
	/* True when event_id was already registered and the same session is
	 * returned (idempotent retry). */
	bool existing;
};

/**
 * sessd_session_configure_db_health() - run the startup health policy.
 *
 * Startup needs a fast answer, so the bounded quick_check(1) runs first with a
 * 50 ms budget. Only when the previous shutdown was not clean do we pay for a
 * full quick_check with a 5 s budget; that case is rare enough to afford it. A
 * timeout only warns, because a slow check proves nothing, while real
 * corruption enters the sticky degraded state. This is the testable startup
 * path used by main().
 *
 * @param manager initialized session manager.
 * @param db open database handle.
 * @param was_clean true when the clean_shutdown marker was present.
 */
void sessd_session_configure_db_health(struct sessd_session_manager *manager, struct sessd_db *db,
                                       bool was_clean);

/**
 * sessd_session_note_quick_check_result() - apply a read-path health check.
 *
 * Startup, maintenance, and Status share the same degradation policy. Once
 * db_degraded is set, the first reason wins: later failures never overwrite
 * it, and only a manual restart with a healthy file clears the state.
 * - 0: db_ok=true; the reason is cleared only when not already degraded.
 * - 1: corruption.
 * - -ETIMEDOUT: warn and keep the current state (a slow check proves nothing).
 * - -ENOSPC, -EROFS, -EBUSY, or another -errno: disk_full, readonly, busy,
 *   or io_error respectively.
 *
 * The caller owns db_health_checked_ms and any success logging.
 *
 * @param manager initialized session manager.
 * @param rc quick_check result: 0, 1, or a negative errno.
 * @param where short label ("startup", "maintenance", "Status") used in logs.
 */
void sessd_session_note_quick_check_result(struct sessd_session_manager *manager, int rc,
                                           const char *where);

/**
 * sessd_session_init() - initialize the session state machine.
 * @param manager caller-owned manager.
 * @param db open database handle.
 * @param pending_timeout_us PENDING expiration window; must be positive.
 *
 * @return 0 on success, -EINVAL for invalid arguments.
 */
int sessd_session_init(struct sessd_session_manager *manager, struct sessd_db *db,
                       int64_t pending_timeout_us);

/**
 * sessd_session_set_retention_days() - update the maintenance retention.
 * @param manager initialized session manager.
 * @param days positive number of days in the range 1..36500; zero is ignored
 *        and larger values are clamped to SESSD_SESSION_MAX_RETENTION_DAYS.
 */
void sessd_session_set_retention_days(struct sessd_session_manager *manager, unsigned int days);

/**
 * sessd_session_retention_window_us() - saturating retention window.
 * @param manager initialized session manager; NULL returns 0.
 *
 * Converts retention_days to microseconds without overflow. A zero or
 * out-of-range days value falls back/clamps to the supported range.
 *
 * @return the retention window in microseconds, at most INT64_MAX.
 */
int64_t sessd_session_retention_window_us(const struct sessd_session_manager *manager);

/**
 * sessd_session_note_db_failure() - apply the sticky degraded policy to a write
 * error.
 * @param manager initialized session manager; NULL is a no-op returning rc.
 * @param rc result of a database write; only -EIO enters degraded mode.
 *
 * Exposed so maintenance and other DB writers share the same health decision
 * as the session write paths. The reason is taken from
 * sessd_db_take_last_error() and falls back to io_error.
 *
 * @return @p rc unchanged.
 */
int sessd_session_note_db_failure(struct sessd_session_manager *manager, int rc);

/**
 * sessd_session_login() - register a login as PENDING or return an existing
 * event by event_id.
 *
 * The client-generated event_id is the idempotency key, so a retried request
 * (PAM can call us again after a timeout) returns the original session_id
 * instead of creating a duplicate row. Without this a single login could show
 * up two times in the history.
 *
 * @param manager initialized session manager.
 * @param request login fields borrowed for the call.
 * @param response receives the session id, status, and existing flag.
 *
 * @return 0 on success, -EINVAL for invalid arguments, another negative errno
 *         on a database failure.
 */
int sessd_session_login(struct sessd_session_manager     *manager,
                        const struct sessd_login_request *request,
                        struct sessd_login_response      *response);

/**
 * sessd_session_login_confirmed() - insert a CONFIRMED login atomically.
 *
 * This is the PAM path: open_session is the confirmation point, so there is no
 * PENDING window. Idempotent by event_id, like sessd_session_login().
 *
 * @param manager initialized session manager.
 * @param request login fields borrowed for the call.
 * @param response receives the session id, status, and existing flag.
 *
 * @return 0 on success, -EINVAL for invalid arguments, another negative errno
 *         on a database failure.
 */
int sessd_session_login_confirmed(struct sessd_session_manager     *manager,
                                  const struct sessd_login_request *request,
                                  struct sessd_login_response      *response);

/**
 * sessd_session_login_confirmed_at() - replay a confirmed login with its
 * original timestamp.
 *
 * Spool replay must preserve the login time; using the replay time would make
 * a later logout timestamp look older than the login and be rejected.
 *
 * @param manager initialized session manager.
 * @param request login fields borrowed for the call.
 * @param timestamp_us original login time in microseconds.
 * @param response receives the session id, status, and existing flag.
 *
 * @return 0 on success, -EINVAL on invalid fields or a timestamp outside
 *         the supported microseconds range, another negative errno on a
 *         database failure.
 */
int sessd_session_login_confirmed_at(struct sessd_session_manager     *manager,
                                     const struct sessd_login_request *request,
                                     int64_t timestamp_us, struct sessd_login_response *response);

/**
 * sessd_session_login_failed() - record one failed authentication attempt.
 *
 * The event is inserted as FAILED/CLOSED with logout_us equal to the attempt
 * time. event_id is idempotent: a repeated call returns the original session.
 * timestamp_us 0 selects the current time; future timestamps beyond a small
 * clock-skew window are rejected.
 *
 * @param manager initialized session manager.
 * @param request failure fields borrowed for the call.
 * @param timestamp_us attempt time, or 0 for the current time.
 * @param response receives the session id, status, and existing flag.
 *
 * @return 0 on success, -EINVAL for invalid arguments or a future timestamp,
 *         another negative errno on a database failure.
 */
int sessd_session_login_failed(struct sessd_session_manager     *manager,
                               const struct sessd_login_request *request, int64_t timestamp_us,
                               struct sessd_login_response *response);

/**
 * sessd_session_confirm() - promote a PENDING session to CONFIRMED.
 *
 * Confirming an already CONFIRMED session is idempotent.
 *
 * @param manager initialized session manager.
 * @param session_id session to confirm.
 *
 * @return 0 on success, -EINVAL for invalid arguments, -ENOENT when the
 *         session is absent or aborted, another negative errno on a database
 *         failure.
 */
int sessd_session_confirm(struct sessd_session_manager *manager, const char *session_id);

/**
 * sessd_session_logout() - close a CONFIRMED session.
 * @param manager initialized session manager.
 * @param session_id session to close.
 * @param logout_us explicit logout time, or 0 to use the current clock.
 *
 * Closing an already CLOSED session is idempotent.
 *
 * @return 0 on success, -EINVAL for invalid arguments or a logout time
 *         outside the allowed clock-skew window, -ENOENT when the session
 *         cannot be closed, another negative errno on a database failure.
 */
int sessd_session_logout(struct sessd_session_manager *manager, const char *session_id,
                         int64_t logout_us);

/**
 * sessd_session_abort_expired() - abort PENDING sessions older than the
 * configured timeout.
 * @param manager initialized session manager.
 * @param now_us current time, or 0 to read the clock.
 * @param out_aborted optional count of aborted rows.
 *
 * @return 0 on success, negative errno on failure.
 */
int sessd_session_abort_expired(struct sessd_session_manager *manager, int64_t now_us,
                                int64_t *out_aborted);

#endif /* SESSD_SESSION_H */
