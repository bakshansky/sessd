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

/**
 * sessd_db_grow_array_for_test() - exercise grow_array() overflow checks.
 *
 * Normal SQL queries are bounded by SESSD_DB_MAX_UNBOUNDED_ROWS, so the
 * SIZE_MAX arithmetic guards cannot be reached through the public DB API.
 * This internal seam lets unit tests pass hostile sizes directly.
 *
 * @param array        pointer to the dynamic array (may be NULL).
 * @param capacity     pointer to its current capacity (must not be NULL).
 * @param needed       required element count.
 * @param element_size size of one element in bytes.
 * @return 0 on success, -ENOMEM when the size arithmetic overflows or
 *         allocation fails.
 */
int sessd_db_grow_array_for_test(void **array, size_t *capacity, size_t needed,
                                 size_t element_size);

#endif /* SESSD_DB_INTERNAL_H */
