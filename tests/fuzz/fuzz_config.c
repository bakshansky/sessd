/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include <stdint.h>
#include <unistd.h>

#include "sessd/config.h"

#include "fuzz_common.h"

#define FUZZ_MAX_INPUT ((size_t)1024U * 1024U)

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct sessd_config config;
	char                path[64];
	int                 fd;
	int                 rc;

	/* Keep the corpus bounded: an unbounded INI line only hits the parser's
	 * size guard again and again, not new syntax paths. Worse, a huge input
	 * slow down the whole corpus run without finding anything new. */
	if (size > FUZZ_MAX_INPUT) {
		return 0;
	}
	fd = fuzz_memfd_open(data, size, path, sizeof(path));
	if (fd < 0) {
		return 0;
	}

	rc = sessd_config_load(path, &config);
	/* On failure the parser still fills error_code. Calling the formatter is
	 * the point: it turns a raw enum into text and so fuzz the switch that
	 * maps unknown codes to the generic description. Skip this on success:
	 * then error_code is a sentinel and the formatter is never reached by
	 * the daemon either. */
	if (rc != 0) {
		(void)sessd_config_error_string(config.error_code);
	}

	(void)fuzz_memfd_close(fd, path);
	return 0;
}
