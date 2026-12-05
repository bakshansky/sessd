/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "tool_common.h"

#include <stdarg.h>
#include <stdio.h>

void
sessd_tool_printf(FILE *stream, const char *format, ...)
{
	va_list args;

	va_start(args, format);
	if (vfprintf(stream, format, args) < 0) {
		/* A closed stream is not recoverable from admin tool; ignore failure on purpose. */
	}
	va_end(args);
}

void
sessd_tool_outf(const char *format, ...)
{
	va_list args;

	va_start(args, format);
	if (vfprintf(stdout, format, args) < 0) {
		/* Broken pipe (piped to head) is normal here, so swallow the error instead of dying. */
	}
	va_end(args);
}

void
sessd_tool_errf(const char *format, ...)
{
	va_list args;

	va_start(args, format);
	if (vfprintf(stderr, format, args) < 0) {
		/* Nothing left to report to when stderr itself is gone; just carry on. */
	}
	va_end(args);
}
