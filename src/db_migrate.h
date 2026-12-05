/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_DB_MIGRATE_H
#define SESSD_DB_MIGRATE_H

#include <sqlite3.h>

/**
 * sessd_db_migrate() - bring a database to SESSD_DB_SCHEMA_VERSION.
 *
 * Migration is transactional, so a mid-way failure rolls back to the old
 * schema instead of leaving a half-upgraded database behind. A database newer
 * than this build is rejected rather than modified, because an older binary
 * can not safely rewrite tables it does not understand.
 *
 * @return 0 on success, -ENOTSUP for a newer schema, negative errno on SQL
 * failure.
 */
int sessd_db_migrate(sqlite3 *handle);

#endif /* SESSD_DB_MIGRATE_H */
