/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_DB_INTERNAL_H
#define SESSD_DB_INTERNAL_H

#include <sqlite3.h>

#include "sessd/db.h"

/**
 * sessd_db_raw_handle() - expose the SQLite handle for fault-injection tests.
 *
 * Production code must use the public DB API, otherwise a test-only PRAGMA
 * could leak into the daemon. This internal seam lets unit tests set
 * connection-local PRAGMAs (busy timeout, max_page_count) and hold locks that
 * exercise SQLITE_BUSY, SQLITE_FULL and corruption paths, which are hard to
 * trigger through the public API alone.
 *
 * @param db open database handle; NULL returns NULL.
 * @return the borrowed SQLite handle, or NULL for a NULL database.
 */
sqlite3 *sessd_db_raw_handle(struct sessd_db *db);

#endif /* SESSD_DB_INTERNAL_H */
