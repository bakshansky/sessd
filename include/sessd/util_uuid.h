/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_UTIL_UUID_H
#define SESSD_UTIL_UUID_H

#include "sessd/common.h"

/**
 * sessd_uuid_v7() - generate a time-ordered UUIDv7 string.
 * @param out buffer of at least SESSD_UUID_STR_LEN bytes.
 *
 * UUIDv7 uses the current millisecond timestamp, a process-local counter, and
 * 62 random bits. The counter makes IDs generated in the same millisecond
 * lexicographically ordered; concurrent PAM invocations therefore cannot
 * duplicate an ID or invert event order. The output is lowercase canonical
 * form with dashes.
 *
 * @return 0 on success, -EINVAL for a NULL output, -errno when the clock or
 *         kernel randomness source fails.
 */
int sessd_uuid_v7(char out[SESSD_UUID_STR_LEN]);

/**
 * sessd_uuid_v5() - generate a deterministic UUIDv5 in SESSD_NAMESPACE_SESSD.
 * @param name namespace name (for example "user:login_us:tty:pid").
 * @param out buffer of at least SESSD_UUID_STR_LEN bytes.
 *
 * Imports use this so they stay idempotent: re-running the same input yields
 * the same event id instead of duplicating every row. A random UUIDv7 would
 * make a re-import create a whole second history.
 *
 * @return 0 on success, negative errno on failure.
 */
int sessd_uuid_v5(const char *name, char out[SESSD_UUID_STR_LEN]);

#endif /* SESSD_UTIL_UUID_H */
