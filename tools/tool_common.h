/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_TOOL_COMMON_H
#define SESSD_TOOL_COMMON_H

#include <stddef.h>
#include <stdio.h>

/**
 * sessd_tool_printf() - printf to an arbitrary stream, ignoring write errors.
 *
 * Used by admin tools. A closed pipe cannot be recovered from, and failing
 * just because stdout or stderr went away would make a successful import look
 * broken; so write errors are dropped on purpose.
 */
void sessd_tool_printf(FILE *stream, const char *format, ...);
/**
 * sessd_tool_outf() - printf to stdout, ignoring write errors.
 *
 * Thin wrapper over sessd_tool_printf() for the usual output stream; the same
 * "do not fail on a closed pipe" rule applies.
 */
void sessd_tool_outf(const char *format, ...);
/**
 * sessd_tool_errf() - printf to stderr, ignoring write errors.
 *
 * Reporting a warning must never mask the real exit status of the tool,
 * especially when the warning itself is the last thing before exit.
 */
void sessd_tool_errf(const char *format, ...);

#endif /* SESSD_TOOL_COMMON_H */
