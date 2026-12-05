/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "sessd/util_time.h"

#include <errno.h>
#include <stddef.h>
#include <time.h>

int
sessd_time_now_us(int64_t *out)
{
	struct timespec timestamp;

	if (out == NULL) {
		return -EINVAL;
	}
	if (clock_gettime(CLOCK_REALTIME, &timestamp) != 0) {
		return -errno;
	}

	/* Wall-clock time is intentional here: these timestamps are stored in
	 * the database and shown to users. NTP steps are acceptable, because a
	 * login record must describe when it happened, not how long ago. */
	*out = (int64_t)timestamp.tv_sec * INT64_C(1000000) + (int64_t)(timestamp.tv_nsec / 1000L);
	return 0;
}

int
sessd_time_now_ms(int64_t *out)
{
	struct timespec timestamp;

	if (out == NULL) {
		return -EINVAL;
	}
	if (clock_gettime(CLOCK_MONOTONIC, &timestamp) != 0) {
		return -errno;
	}

	/* Monotonic time drives timeouts only. A wall-clock jump backwards would
	 * stall every deadline in the daemon until the clock caught up. */
	*out = (int64_t)timestamp.tv_sec * INT64_C(1000) + (int64_t)(timestamp.tv_nsec / 1000000L);
	return 0;
}
