/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "sessd/maintenance.h"

#include <errno.h>
#include <string.h>

#include "sessd/db.h"
#include "sessd/log.h"
#include "sessd/session.h"
#include "sessd/util_time.h"

static int64_t
retention_window_us(const struct sessd_session_manager *session)
{
	return (int64_t)session->retention_days * SESSD_USEC_PER_DAY;
}

/**
 * abort_expired_now() - internal PENDING expiry shared by both entry points.
 *
 * Deliberately calls the narrow DB UPDATE directly rather than the session
 * state machine: the latter refuses every write while db_degraded is set, but
 * a 60-second PENDING window must not stretch to the daily maintenance pass
 * just because a prior unrelated write degraded the database. Errors from
 * this small update are reported to the caller and never change the sticky
 * degraded decision.
 */
static int
abort_expired_now(struct sessd_session_manager *session, int64_t now_us, int64_t *out_aborted)
{
	int64_t resolved_us = now_us;
	int64_t cutoff_us;
	int     rc;

	if (session == NULL || session->db == NULL) {
		return -EINVAL;
	}
	if (out_aborted != NULL) {
		*out_aborted = 0;
	}
	if (resolved_us == 0) {
		rc = sessd_time_now_us(&resolved_us);
		if (rc != 0) {
			return rc;
		}
	}
	cutoff_us = resolved_us - session->pending_timeout_us;
	if (cutoff_us < 0) {
		cutoff_us = 0;
	}
	return sessd_db_event_abort_expired(session->db, cutoff_us, out_aborted);
}

int
sessd_maintenance_abort_expired(struct sessd_session_manager *session, int64_t now_us,
                                int64_t *out_aborted)
{
	return abort_expired_now(session, now_us, out_aborted);
}

int
sessd_maintenance_run(struct sessd_db *db, struct sessd_session_manager *session,
                      const char *boot_id, int64_t now_us, struct sessd_maintenance_result *out)
{
	int64_t resolved_us = now_us;
	int     rc;

	if (db == NULL || session == NULL || out == NULL) {
		return -EINVAL;
	}
	*out = (struct sessd_maintenance_result){ 0 };

	if (resolved_us == 0) {
		rc = sessd_time_now_us(&resolved_us);
		if (rc != 0) {
			return rc;
		}
	}

	{
		char    message[256];
		int64_t now_ms = 0;
		int     check = sessd_db_quick_check_limited(db, 1, 50, message, sizeof(message));

		sessd_session_note_quick_check_result(session, check, "maintenance");
		if (sessd_time_now_ms(&now_ms) == 0) {
			session->db_health_checked_ms = now_ms;
		}
	}
	if (session->db_degraded) {
		/* Recovery is manual: do not run recovery/prune writes on a degraded
		 * database, even if a later quick_check happens to look clean. A clean
		 * check only means SQLite can read the pages we touched this time; it
		 * is not proof that the earlier write failure has really gone away. */
		return 0;
	}

	rc = abort_expired_now(session, resolved_us, &out->aborted);
	if (rc != 0) {
		return rc;
	}
	rc = sessd_db_session_close_boot_mismatch(db, boot_id, &out->recovered);
	if (rc != 0) {
		return rc;
	}
	return sessd_db_prune_before(db, resolved_us - retention_window_us(session), &out->pruned);
}
