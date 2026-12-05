/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_MAINTENANCE_H
#define SESSD_MAINTENANCE_H

#include <stdint.h>

#include "sessd/db.h"
#include "sessd/session.h"

/* Maintenance starts one minute after startup so boot work settles, then
 * runs once per day. PENDING sessions expire on a separate, shorter timer:
 * their 60-second window must not be stretched to the daily maintenance
 * interval (see SESSD_SESSION_DEFAULT_TIMEOUT_US, also 60 seconds). The
 * default retention is SESSD_SESSION_DEFAULT_RETENTION_DAYS from session.h;
 * do not duplicate the constant here. */
#define SESSD_MAINTENANCE_FIRST_DELAY_SEC 60
#define SESSD_MAINTENANCE_INTERVAL_SEC 86400
#define SESSD_MAINTENANCE_ABORT_SEC 60

/**
 * struct sessd_maintenance_result - per-action counts from one pass.
 *
 * aborted is the number of expired PENDING sessions, pruned the number of
 * deleted history rows (at most SESSD_DB_PRUNE_BATCH), and recovered the
 * number of sessions closed because their boot id no longer matches.
 */
struct sessd_maintenance_result {
	int64_t aborted;
	int64_t pruned;
	int64_t recovered;
};

/**
 * sessd_maintenance_run() - abort expired PENDING, prune old rows, recover
 * sessions from previous boots.
 * @param db open database.
 * @param session session state machine.
 * @param boot_id current boot id; empty skips boot recovery.
 * @param now_us current CLOCK_REALTIME microseconds, or 0 to read the clock.
 * @param out receives per-action counts; never NULL.
 *
 * Pruning deletes at most one SESSD_DB_PRUNE_BATCH per run. The caller repeats
 * the maintenance timer daily; the retention window is the session manager's
 * configured `retention_days` (one year by default).
 *
 * Full maintenance is intentionally skipped on a degraded database, this is not bug.
 * sessd_maintenance_abort_expired() is not: a degraded DB must not leave
 * abandoned PENDING rows around for a day.
 *
 * @return 0 on success, negative errno on the first failure.
 */
int sessd_maintenance_run(struct sessd_db *db, struct sessd_session_manager *session,
                          const char *boot_id, int64_t now_us,
                          struct sessd_maintenance_result *out);

/**
 * sessd_maintenance_abort_expired() - abort PENDING sessions on a short timer.
 * @param session session state machine (PENDING timeout comes from here).
 * @param now_us CLOCK_REALTIME microseconds, or 0 to read the clock.
 * @param out_aborted receives the number of aborted rows; may be NULL.
 *
 * Unlike sessd_maintenance_run(), this is deliberately not skipped when the
 * database is degraded: expiring a 60-second PENDING row is independent of
 * the daily prune/recovery writes. It does not quick-check, prune, or touch
 * boot recovery.
 *
 * @return 0 on success, negative errno on failure.
 */
int sessd_maintenance_abort_expired(struct sessd_session_manager *session, int64_t now_us,
                                    int64_t *out_aborted);

#endif /* SESSD_MAINTENANCE_H */
