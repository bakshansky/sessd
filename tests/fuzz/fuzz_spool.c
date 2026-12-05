/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "sessd/spool.h"

#include "fuzz_common.h"

#define FUZZ_MAX_INPUT ((size_t)1024U * 1024U)

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct sessd_spool_event event;
	char                    *text;
	int                      rc;

	if (size > FUZZ_MAX_INPUT) {
		return 0;
	}
	text = malloc(size + 1U);
	if (text == NULL) {
		return 0;
	}
	if (size > 0U) {
		memcpy(text, data, size);
	}
	text[size] = '\0';

	rc = sessd_spool_parse_event(text, &event);
	if (rc == 0) {
		int64_t timestamp_us = 0;

		(void)sessd_spool_event_time_us(event.event_id, &timestamp_us);
	}
	free(text);
	return 0;
}
