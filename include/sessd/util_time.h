/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_UTIL_TIME_H
#define SESSD_UTIL_TIME_H

#include <stdint.h>

/**
 * sessd_time_now_us() - read CLOCK_REALTIME as microseconds since epoch.
 * @param out receives the timestamp.
 *
 * Persisted history uses realtime, not a monotonic clock, because timestamps
 * must survive reboot and be comparable with wtmp/lastlog imports. The
 * microsecond unit is the project-wide storage unit.
 *
 * @return 0 on success, -EINVAL for a NULL output, -errno from the clock.
 */
int sessd_time_now_us(int64_t *out);

/**
 * sessd_time_now_ms() - read CLOCK_MONOTONIC as milliseconds.
 * @param out receives the monotonic timestamp.
 *
 * Deadlines and idle timeouts use the monotonic clock so a wall-clock jump
 * cannot extend or expire a connection unexpectedly. The value is only
 * meaningful within one boot, then it lose all meaning after a reboot.
 *
 * @return 0 on success, -EINVAL for a NULL output, -errno from the clock.
 */
int sessd_time_now_ms(int64_t *out);

#endif /* SESSD_UTIL_TIME_H */
