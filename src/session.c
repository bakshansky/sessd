/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "sessd/session.h"

#include <errno.h>
#include <string.h>

#include "sessd/common.h"
#include "sessd/db.h"
#include "sessd/log.h"
#include "sessd/util_string.h"
#include "sessd/util_time.h"
#include "sessd/util_uuid.h"

/**
 * current_time_us() - resolve an explicit or current timestamp.
 *
 * Callers pass 0 to mean "use the clock now"; a negative value is not a
 * valid timestamp and is left to the caller to reject.
 */
static int
current_time_us(int64_t requested_us, int64_t *out_us)
{
	if (out_us == NULL) {
		return -EINVAL;
	}
	if (requested_us != 0) {
		*out_us = requested_us;
		return 0;
	}
	return sessd_time_now_us(out_us);
}

void
sessd_session_note_quick_check_result(struct sessd_session_manager *manager, int rc,
                                      const char *where)
{
	const char *label = where == NULL ? "quick_check" : where;

	if (manager == NULL) {
		return;
	}
	if (rc == 0) {
		manager->db_ok = true;
		/* A clean check alone does not undo degraded mode; the first reason
		 * stays sticky until full recovery clears db_degraded. */
		if (!manager->db_degraded) {
			manager->db_degraded_reason = SESSD_DB_DEGRADED_NONE;
		}
		return;
	}
	if (rc == -ETIMEDOUT) {
		sessd_log_warn("%s: database quick_check timed out\n", label);
		return;
	}
	manager->db_ok = false;
	if (manager->db_degraded && manager->db_degraded_reason != SESSD_DB_DEGRADED_NONE) {
		/* First failure reason stays sticky until full recovery. */
		return;
	}
	manager->db_degraded = true;
	switch (rc) {
	case 1:
		manager->db_degraded_reason = SESSD_DB_DEGRADED_CORRUPTION;
		sessd_log_error("%s: database corruption detected\n", label);
		break;
	case -ENOSPC:
		manager->db_degraded_reason = SESSD_DB_DEGRADED_DISK_FULL;
		sessd_log_error("%s: database quick_check failed: %s\n", label, strerror(ENOSPC));
		break;
	case -EROFS:
		manager->db_degraded_reason = SESSD_DB_DEGRADED_READONLY;
		sessd_log_error("%s: database quick_check failed: %s\n", label, strerror(EROFS));
		break;
	case -EBUSY:
		manager->db_degraded_reason = SESSD_DB_DEGRADED_BUSY;
		sessd_log_error("%s: database quick_check failed: %s\n", label, strerror(EBUSY));
		break;
	default:
		manager->db_degraded_reason = SESSD_DB_DEGRADED_IO_ERROR;
		sessd_log_error("%s: database quick_check failed: %s\n", label, strerror(-rc));
		break;
	}
}

void
sessd_session_set_retention_days(struct sessd_session_manager *manager, unsigned int days)
{
	if (manager == NULL || days == 0U) {
		return;
	}
	/* 100 years is already far beyond any real history. Clamping keeps the
	 * day-to-microsecond window comfortably inside int64_t, and prevents a
	 * typo like 10^10 days from turning every session into "expired". */
	manager->retention_days =
		days > SESSD_SESSION_MAX_RETENTION_DAYS ? SESSD_SESSION_MAX_RETENTION_DAYS : days;
}

int64_t
sessd_session_retention_window_us(const struct sessd_session_manager *manager)
{
	uint64_t days;
	uint64_t window_us;

	if (manager == NULL) {
		return 0;
	}
	days = manager->retention_days;
	if (days == 0U) {
		days = SESSD_SESSION_DEFAULT_RETENTION_DAYS;
	}
	if (days > SESSD_SESSION_MAX_RETENTION_DAYS) {
		days = SESSD_SESSION_MAX_RETENTION_DAYS;
	}
	/* Saturate instead of wrapping if a caller ever writes the field
	 * directly. The setter above makes this unreachable today, but the field
	 * lives in a struct that tests also build by hand, so the guard stays. */
	if (days > (uint64_t)INT64_MAX / (uint64_t)SESSD_USEC_PER_DAY) {
		return INT64_MAX;
	}
	window_us = days * (uint64_t)SESSD_USEC_PER_DAY;
	return window_us > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)window_us;
}

void
sessd_session_configure_db_health(struct sessd_session_manager *manager, struct sessd_db *db,
                                  bool was_clean)
{
	char    message[256];
	int     check;
	int64_t now_ms = 0;

	check = sessd_db_quick_check_limited(db, 1, 50, message, sizeof(message));
	if (check != 1 && !was_clean) {
		check = sessd_db_quick_check_limited(db, 0, 5000, message, sizeof(message));
	}
	sessd_session_note_quick_check_result(manager, check,
	                                      was_clean ? "startup" : "startup (full)");
	if (check == 0) {
		sessd_log_info("database quick_check ok%s\n", was_clean ? "" : " (full)");
	}
	{
		int64_t aborted = 0;

		if (sessd_session_abort_expired(manager, 0, &aborted) == 0 && aborted > 0) {
			sessd_log_info("recovered %lld expired pending session(s)\n",
			               (long long)aborted);
		}
	}
	if (sessd_time_now_ms(&now_ms) == 0) {
		manager->db_health_checked_ms = now_ms;
	}
}

int
sessd_session_init(struct sessd_session_manager *manager, struct sessd_db *db,
                   int64_t pending_timeout_us)
{
	if (manager == NULL || db == NULL || pending_timeout_us <= 0) {
		return -EINVAL;
	}

	manager->db = db;
	manager->pending_timeout_us = pending_timeout_us;
	manager->retention_days = SESSD_SESSION_DEFAULT_RETENTION_DAYS;
	manager->db_ok = true;
	manager->db_degraded = false;
	manager->db_degraded_reason = SESSD_DB_DEGRADED_NONE;
	manager->db_health_checked_ms = 0;
	return 0;
}

static int
db_write_guard(const struct sessd_session_manager *manager)
{
	if (!manager->db_degraded) {
		return 0;
	}
	sessd_log_security(LOG_ERR, "write rejected: db_degraded=%s\n",
	                   sessd_db_degraded_reason_name(manager->db_degraded_reason));
	return -EIO;
}

/**
 * note_db_error() - turn a write failure into a health decision.
 *
 * Any write returning -EIO enters the sticky degraded state: disk-full, I/O,
 * read-only, and busy-after-retry are operational failures, not corruption,
 * and would otherwise be lost. The bounded quick_check still runs so that a
 * positive corruption result is reported as the more specific reason. The
 * reason is taken from sessd_db_take_last_error(), falling back to io_error.
 *
 * Once degraded, the first reason stays sticky until full recovery clears
 * db_degraded; repeated failures only refresh db_ok and drain last_error.
 */
static int
note_db_error(struct sessd_session_manager *manager, int rc)
{
	enum sessd_db_degraded_reason reason;
	char                          message[256];
	int                           check;

	if (rc != -EIO) {
		return rc;
	}
	reason = sessd_db_take_last_error(manager->db);
	check = sessd_db_quick_check_limited(manager->db, 1, 50, message, sizeof(message));
	if (manager->db_degraded && manager->db_degraded_reason != SESSD_DB_DEGRADED_NONE) {
		manager->db_ok = false;
		return rc;
	}
	if (check == 1) {
		reason = SESSD_DB_DEGRADED_CORRUPTION;
		sessd_log_error("database corruption after write: %s\n", message);
	} else if (check == -ETIMEDOUT) {
		sessd_log_warn("database quick_check timed out after write error\n");
	}
	if (reason == SESSD_DB_DEGRADED_NONE) {
		reason = SESSD_DB_DEGRADED_IO_ERROR;
	}
	manager->db_ok = false;
	manager->db_degraded = true;
	manager->db_degraded_reason = reason;
	sessd_log_error("database degraded after write: %s\n",
	                sessd_db_degraded_reason_name(reason));
	return rc;
}

static int
login_with_status(struct sessd_session_manager *manager, const struct sessd_login_request *request,
                  struct sessd_login_response *response, enum sessd_event_status initial_status,
                  int64_t timestamp_us, bool explicit_timestamp)
{
	struct sessd_event_lookup_t lookup;
	struct sessd_event_t        event = { 0 };
	int64_t                     now_us = 0;
	int                         rc;

	if (manager == NULL || manager->db == NULL || request == NULL || response == NULL ||
	    request->event_id == NULL || request->user == NULL || request->event_id[0] == '\0') {
		return -EINVAL;
	}
	rc = db_write_guard(manager);
	if (rc != 0) {
		return rc;
	}

	rc = sessd_db_event_find_by_event_id(manager->db, request->event_id, &lookup);
	if (rc == 0) {
		if (sessd_strlcpy(response->session_id, sizeof(response->session_id),
		                  lookup.session_id) != 0) {
			return -EINVAL;
		}
		response->status = lookup.status;
		response->existing = true;
		return 0;
	}
	if (rc != -ENOENT) {
		return rc;
	}

	if (explicit_timestamp) {
		now_us = timestamp_us;
	} else {
		rc = sessd_time_now_us(&now_us);
		if (rc != 0) {
			return rc;
		}
	}

	rc = sessd_uuid_v7(response->session_id);
	if (rc != 0) {
		return rc;
	}

	event.event_id = request->event_id;
	event.session_id = response->session_id;
	event.timestamp_us = now_us;
	event.type = SESSD_EVENT_LOGIN;
	event.status = initial_status;
	event.user = request->user;
	event.tty = request->tty;
	event.host = request->host;
	event.service = request->service;
	event.source_ip = request->source_ip;
	event.container = request->container;
	event.pid = request->pid;
	event.pid_start_ticks = request->pid_start_ticks;
	event.boot_id = request->boot_id;
	event.logout_us = 0;

	rc = sessd_db_event_insert(manager->db, &event, NULL);
	if (rc == -EEXIST) {
		/* Another client won the race for this event_id. Return its session
		 * instead of reporting an error: PAM treats this as success anyway,
		 * and the login is already recorded. */
		rc = sessd_db_event_find_by_event_id(manager->db, request->event_id, &lookup);
		if (rc != 0) {
			return rc;
		}
		if (sessd_strlcpy(response->session_id, sizeof(response->session_id),
		                  lookup.session_id) != 0) {
			return -EINVAL;
		}
		response->status = lookup.status;
		response->existing = true;
		return 0;
	}
	if (rc != 0) {
		return note_db_error(manager, rc);
	}

	response->status = initial_status;
	response->existing = false;
	return 0;
}

int
sessd_session_login(struct sessd_session_manager     *manager,
                    const struct sessd_login_request *request,
                    struct sessd_login_response      *response)
{
	return login_with_status(manager, request, response, SESSD_EVENT_PENDING, 0, false);
}

int
sessd_session_login_confirmed(struct sessd_session_manager     *manager,
                              const struct sessd_login_request *request,
                              struct sessd_login_response      *response)
{
	return login_with_status(manager, request, response, SESSD_EVENT_CONFIRMED, 0, false);
}

int
sessd_session_login_confirmed_at(struct sessd_session_manager     *manager,
                                 const struct sessd_login_request *request, int64_t timestamp_us,
                                 struct sessd_login_response *response)
{
	if (timestamp_us < 0 || timestamp_us > INT64_MAX / 2) {
		return -EINVAL;
	}
	return login_with_status(manager, request, response, SESSD_EVENT_CONFIRMED, timestamp_us,
	                         true);
}

int
sessd_session_login_failed(struct sessd_session_manager     *manager,
                           const struct sessd_login_request *request, int64_t timestamp_us,
                           struct sessd_login_response *response)
{
	struct sessd_event_lookup_t lookup;
	struct sessd_event_t        event = { 0 };
	int64_t                     now_us = 0;
	int64_t                     resolved_us;
	int                         rc;

	if (manager == NULL || manager->db == NULL || request == NULL || response == NULL ||
	    request->event_id == NULL || request->user == NULL || request->event_id[0] == '\0' ||
	    request->user[0] == '\0') {
		return -EINVAL;
	}
	rc = db_write_guard(manager);
	if (rc != 0) {
		return rc;
	}
	rc = sessd_db_event_find_by_event_id(manager->db, request->event_id, &lookup);
	if (rc == 0) {
		if (sessd_strlcpy(response->session_id, sizeof(response->session_id),
		                  lookup.session_id) != 0) {
			return -EINVAL;
		}
		response->status = lookup.status;
		response->existing = true;
		return 0;
	}
	if (rc != -ENOENT) {
		return rc;
	}
	rc = sessd_time_now_us(&now_us);
	if (rc != 0) {
		return rc;
	}
	resolved_us = timestamp_us == 0 ? now_us : timestamp_us;
	if (resolved_us <= 0 || resolved_us > now_us + INT64_C(60000000)) {
		return -EINVAL;
	}
	rc = sessd_uuid_v7(response->session_id);
	if (rc != 0) {
		return rc;
	}

	event.event_id = request->event_id;
	event.session_id = response->session_id;
	event.timestamp_us = resolved_us;
	event.type = SESSD_EVENT_FAILED;
	event.status = SESSD_EVENT_CLOSED;
	event.user = request->user;
	event.tty = request->tty;
	event.host = request->host;
	event.service = request->service;
	event.source_ip = request->source_ip;
	event.container = request->container;
	event.pid = request->pid;
	event.pid_start_ticks = request->pid_start_ticks;
	event.boot_id = request->boot_id;
	event.logout_us = resolved_us;

	rc = sessd_db_event_insert(manager->db, &event, NULL);
	if (rc == -EEXIST) {
		rc = sessd_db_event_find_by_event_id(manager->db, request->event_id, &lookup);
		if (rc != 0) {
			return rc;
		}
		if (sessd_strlcpy(response->session_id, sizeof(response->session_id),
		                  lookup.session_id) != 0) {
			return -EINVAL;
		}
		response->status = lookup.status;
		response->existing = true;
		return 0;
	}
	if (rc != 0) {
		return note_db_error(manager, rc);
	}
	response->status = SESSD_EVENT_CLOSED;
	response->existing = false;
	return 0;
}

int
sessd_session_confirm(struct sessd_session_manager *manager, const char *session_id)
{
	struct sessd_event_lookup_t lookup;
	int                         rc;

	if (manager == NULL || manager->db == NULL || session_id == NULL) {
		return -EINVAL;
	}
	rc = db_write_guard(manager);
	if (rc != 0) {
		return rc;
	}

	rc = sessd_db_event_confirm(manager->db, session_id);
	if (rc == 0) {
		return 0;
	}
	if (rc != -ENOENT) {
		return note_db_error(manager, rc);
	}

	rc = sessd_db_event_find_by_session_id(manager->db, session_id, &lookup);
	if (rc == 0 && lookup.status == SESSD_EVENT_CONFIRMED) {
		return 0;
	}
	return rc == 0 ? -ENOENT : rc;
}

int
sessd_session_logout(struct sessd_session_manager *manager, const char *session_id,
                     int64_t logout_us)
{
	struct sessd_event_lookup_t lookup;
	int64_t                     resolved_us = 0;
	int                         rc;

	if (manager == NULL || manager->db == NULL || session_id == NULL) {
		return -EINVAL;
	}
	rc = db_write_guard(manager);
	if (rc != 0) {
		return rc;
	}

	rc = current_time_us(logout_us, &resolved_us);
	if (rc != 0) {
		return rc;
	}
	if (logout_us != 0) {
		int64_t now_us = 0;
		int64_t login_us = 0;

		rc = sessd_time_now_us(&now_us);
		if (rc != 0) {
			return rc;
		}
		if (resolved_us > now_us + INT64_C(60000000)) {
			return -EINVAL;
		}
		rc = sessd_db_session_login_time(manager->db, session_id, &login_us);
		if (rc == 0 && resolved_us < login_us) {
			return -EINVAL;
		}
		if (rc != 0 && rc != -ENOENT) {
			return rc;
		}
	}

	rc = sessd_db_event_close(manager->db, session_id, resolved_us);
	if (rc == 0) {
		return 0;
	}
	if (rc != -ENOENT) {
		return note_db_error(manager, rc);
	}

	rc = sessd_db_event_find_by_session_id(manager->db, session_id, &lookup);
	if (rc == 0 && lookup.status == SESSD_EVENT_CLOSED) {
		return 0;
	}
	return rc == 0 ? -ENOENT : rc;
}

int
sessd_session_abort_expired(struct sessd_session_manager *manager, int64_t now_us,
                            int64_t *out_aborted)
{
	int64_t resolved_us = 0;
	int64_t cutoff_us;
	int     rc;

	if (manager == NULL || manager->db == NULL) {
		return -EINVAL;
	}
	if (manager->db_degraded) {
		if (out_aborted != NULL) {
			*out_aborted = 0;
		}
		return 0;
	}

	rc = current_time_us(now_us, &resolved_us);
	if (rc != 0) {
		return rc;
	}

	cutoff_us = resolved_us - manager->pending_timeout_us;
	if (cutoff_us < 0) {
		cutoff_us = 0;
	}
	rc = sessd_db_event_abort_expired(manager->db, cutoff_us, out_aborted);
	return note_db_error(manager, rc);
}

int
sessd_session_note_db_failure(struct sessd_session_manager *manager, int rc)
{
	if (manager == NULL || manager->db == NULL) {
		return rc;
	}
	return note_db_error(manager, rc);
}
