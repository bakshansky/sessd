/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_SPOOL_REPLAY_H
#define SESSD_SPOOL_REPLAY_H

#include "sessd/db.h"
#include "sessd/session.h"

struct sessd_shadow;

/**
 * sessd_daemon_spool_replay() - apply PAM spool events at daemon startup.
 *
 * Must run after the database and session manager are initialized and before
 * the Varlink listener starts. Files are applied in UUIDv7 order; success and
 * permanent failures delete them, transient failures keep them for a later
 * pass. A missing spool directory is not an error.
 *
 * @param db open database.
 * @param session initialized session manager.
 * @param shadow optional legacy writer, or NULL.
 * @param spool_dir spool directory path.
 *
 * @return 0 on success (including a missing spool directory), -EINVAL for
 *         invalid arguments, another negative errno on a setup failure.
 */
int sessd_daemon_spool_replay(struct sessd_db *db, struct sessd_session_manager *session,
                              struct sessd_shadow *shadow, const char *spool_dir);

#endif /* SESSD_SPOOL_REPLAY_H */
