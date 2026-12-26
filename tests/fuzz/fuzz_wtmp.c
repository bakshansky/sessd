/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

#include "sessd/util_wtmp.h"

#include "fuzz_common.h"

#define FUZZ_MAX_INPUT ((size_t)1024U * 1024U)

/**
 * ignore_warning() - exercise warning formatting without logging.
 *
 * The callback receives borrowed strings that are valid only for the call, so
 * we format them right here instead of stashing a pointer. This drive the
 * diagnostic path (including the snprintf edge cases) while keeping syslog and
 * any host log pipe out of the fuzz loop; a fuzzer that logs would flood the
 * journal and the interesting crash would be lost in the noise.
 */
static void
ignore_warning(void *userdata, const struct sessd_wtmp_warning *warning)
{
	char message[256];

	(void)userdata;
	sessd_wtmp_warning_format(warning, message, sizeof(message));
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct sessd_wtmp_session      *sessions = NULL;
	struct sessd_wtmp_failure      *failures = NULL;
	struct sessd_wtmp_stats         stats = { 0 };
	struct sessd_wtmp_failure_stats failure_stats = { 0 };
	size_t                          count = 0;
	char                            path[64];
	int                             fd;

	if (size > FUZZ_MAX_INPUT) {
		return 0;
	}
	fd = fuzz_memfd_open(data, size, path, sizeof(path));
	if (fd < 0) {
		return 0;
	}

	if (sessd_wtmp_read_file(path, ignore_warning, NULL, &sessions, &count, &stats) == 0) {
		sessd_wtmp_sessions_free(sessions);
	}
	count = 0;
	if (sessd_wtmp_read_btmp_file(path, ignore_warning, NULL, &failures, &count,
	                              &failure_stats) == 0) {
		sessd_wtmp_failures_free(failures);
	}

	fuzz_memfd_close(fd, path);
	return 0;
}
