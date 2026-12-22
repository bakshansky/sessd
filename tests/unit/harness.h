/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_TEST_HARNESS_H
#define SESSD_TEST_HARNESS_H

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>
#include <unistd.h>

#include "sessd/common.h"

typedef int (*sessd_test_fn)(void);

/* Counted per test case so a case that returns 0 without ever asserting
 * cannot be reported as a passing test. An explicit skip via TEST_SKIP_IF
 * counts as a deliberate outcome (not a forgotten assertion). */
static _Atomic size_t harness_assert_count;

struct sessd_test_case {
	const char   *name;
	sessd_test_fn function;
};

/**
 * harness_write_failure() - write one assertion diagnostic to stderr.
 *
 * Tests use write(2) instead of fprintf(2) so the diagnostic cannot be
 * confused with the daemon logging path and does not trip the
 * fprintf/Annex-K analyzer false positive.
 */
static inline void
harness_write_failure(const char *file, int line, const char *detail)
{
	char    message[512];
	int     written;
	size_t  length;
	ssize_t ignored;

	written = snprintf(message, sizeof(message), "assertion failed at %s:%d: %s\n", file, line,
	                   detail);
	if (written < 0) {
		return;
	}
	length = (size_t)written;
	if (length >= sizeof(message)) {
		length = sizeof(message) - 1U;
	}
	ignored = write(STDERR_FILENO, message, length);
	if (ignored < 0) {
		/* Diagnostics are best-effort; the test result is already failing. */
	}
}

/**
 * harness_write_eq_failure() - report an integer equality failure with expression text.
 *
 * Kept apart from harness_write_failure() because the formatted "a == b" line is
 * what makes a TAP log useful: a bare "0 != 1" tell the reader nothing about which
 * field went wrong, and rerunning under a debugger is not always an option.
 */
static inline void
harness_write_eq_failure(const char *file, int line, const char *actual_expression,
                         const char *expected_expression, int64_t actual, int64_t expected)
{
	char detail[256];
	int  written;

	written = snprintf(detail, sizeof(detail), "%s == %s (%lld != %lld)", actual_expression,
	                   expected_expression, (long long)actual, (long long)expected);
	if (written < 0) {
		detail[0] = '\0';
	}
	harness_write_failure(file, line, detail);
}

/**
 * sessd_test_run() - run test cases and emit TAP output.
 *
 * Returns 0 when every case passes, 1 otherwise. The TAP plan is printed
 * before the cases so a partial run is still valid TAP.
 */
static inline int
sessd_test_run(const struct sessd_test_case *cases, size_t count)
{
	size_t index = 0;
	int    failed = count == 0U;

	printf("1..%zu\n", count);
	for (index = 0; index < count; ++index) {
		int rc;

		atomic_store(&harness_assert_count, 0U);
		rc = cases[index].function();
		if (rc != 0) {
			printf("not ok %zu - %s\n", index + 1U, cases[index].name);
			failed = 1;
		} else if (atomic_load(&harness_assert_count) == 0U) {
			/* A case that never asserted cannot be a passing test. */
			printf("ok %zu - %s\n", index + 1U, cases[index].name);
			failed = 1;
		} else {
			printf("ok %zu - %s\n", index + 1U, cases[index].name);
		}
	}
	return failed;
}

#define ASSERT_TRUE(condition)                                                                     \
	do {                                                                                       \
		atomic_fetch_add(&harness_assert_count, 1U);                                       \
		if (!(condition)) {                                                                \
			harness_write_failure(__FILE__, __LINE__, #condition);                     \
			return 1;                                                                  \
		}                                                                                  \
	} while (0)

#define ASSERT_EQ_INT(actual, expected)                                                            \
	do {                                                                                       \
		int64_t actual_value = (int64_t)(actual);                                          \
		int64_t expected_value = (int64_t)(expected);                                      \
		atomic_fetch_add(&harness_assert_count, 1U);                                       \
		if (actual_value != expected_value) {                                              \
			harness_write_eq_failure(__FILE__, __LINE__, #actual, #expected,           \
			                         actual_value, expected_value);                    \
			return 1;                                                                  \
		}                                                                                  \
	} while (0)

#define TEST_SKIP()                                                                                \
	do {                                                                                       \
		atomic_fetch_add(&harness_assert_count, 1U);                                       \
		return 0;                                                                          \
	} while (0)

#define TEST_SKIP_IF(condition)                                                                    \
	do {                                                                                       \
		if (condition) {                                                                   \
			TEST_SKIP();                                                               \
		}                                                                                  \
	} while (0)

#define RUN_TEST(test_function) { #test_function, test_function }

#define TEST_MAIN(cases)                                                                           \
	int main(void)                                                                             \
	{                                                                                          \
		return sessd_test_run(cases, SESSD_ARRAY_SIZE(cases));                             \
	}

#endif /* SESSD_TEST_HARNESS_H */
