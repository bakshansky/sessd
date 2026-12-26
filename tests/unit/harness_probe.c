/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * Probe binary for the harness self-test. One process per mode because the
 * modes include an _exit() bypass and cross-case state leakage that cannot be
 * contained in a single in-process run.
 */

#include "harness.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int
fail_once(void)
{
	ASSERT_TRUE(0);
	/* Must not be reached: the first failed assertion returns from the case. */
	ASSERT_TRUE(0);
	return 0;
}

static int
no_assert(void)
{
	/* No assertion at all: a harness must not report this as a pass. */
	return 0;
}

static int
mixed_one(void)
{
	int value = 1;

	ASSERT_TRUE(value == 1);
	return 0;
}

static int
mixed_two(void)
{
	int first = 1;
	int second = 2;

	ASSERT_TRUE(first == 1);
	ASSERT_TRUE(second == 2);
	return 0;
}

static int
mixed_three(void)
{
	int first = 1;
	int second = 2;
	int third = 3;

	ASSERT_TRUE(first == 1);
	ASSERT_TRUE(second == 2);
	ASSERT_TRUE(third == 3);
	return 0;
}

static int poisoned_global;

static int
poison_set(void)
{
	poisoned_global = 1;
	ASSERT_TRUE(0);
	return 0;
}

static int
poison_check(void)
{
	ASSERT_TRUE(poisoned_global == 0);
	return 0;
}

static int
crash_first(void)
{
	ASSERT_TRUE(1);
	return 0;
}

static int
crash_second(void)
{
	/*
	 * Leave stdout in a deliberately partial state. The plan is flushed so
	 * the truncated TAP stream is observable instead of vanishing in the
	 * stdio buffer when _exit() skips all exit handlers. Asserting the flush
	 * succeeded guards that precondition without adding a TAP result line:
	 * the case still terminates via _exit(3) with the plan already emitted.
	 */
	ASSERT_TRUE(fflush(stdout) == 0);
	_exit(3);
}

static int
trunc_high(void)
{
	/* The 64-bit value truncates to zero when cast to int. */
	ASSERT_EQ_INT((int64_t)0x100000000LL, 0);
	return 0;
}

static const struct sessd_test_case fail_once_cases[] = {
	RUN_TEST(fail_once),
};

static const struct sessd_test_case no_assert_cases[] = {
	RUN_TEST(no_assert),
};

static const struct sessd_test_case zero_cases[1] = {
	{ NULL, NULL },
};

static const struct sessd_test_case mixed_cases[] = {
	RUN_TEST(mixed_one),
	RUN_TEST(mixed_two),
	RUN_TEST(mixed_three),
};

static const struct sessd_test_case poison_cases[] = {
	RUN_TEST(poison_set),
	RUN_TEST(poison_check),
};

static const struct sessd_test_case crash_cases[] = {
	RUN_TEST(crash_first),
	RUN_TEST(crash_second),
	RUN_TEST(mixed_three),
};

static const struct sessd_test_case trunc_high_cases[] = {
	RUN_TEST(trunc_high),
};

int
main(int argc, char **argv)
{
	const char *mode;

	if (argc < 2) {
		(void)fprintf(stderr, "usage: %s <mode>\n", argv[0]);
		return 2;
	}
	mode = argv[1];

	if (strcmp(mode, "fail-once") == 0) {
		return sessd_test_run(fail_once_cases, SESSD_ARRAY_SIZE(fail_once_cases));
	}
	if (strcmp(mode, "no-assert") == 0) {
		return sessd_test_run(no_assert_cases, SESSD_ARRAY_SIZE(no_assert_cases));
	}
	if (strcmp(mode, "zero-cases") == 0) {
		return sessd_test_run(zero_cases, 0);
	}
	if (strcmp(mode, "mixed") == 0) {
		return sessd_test_run(mixed_cases, SESSD_ARRAY_SIZE(mixed_cases));
	}
	if (strcmp(mode, "poison") == 0) {
		return sessd_test_run(poison_cases, SESSD_ARRAY_SIZE(poison_cases));
	}
	if (strcmp(mode, "crash") == 0) {
		return sessd_test_run(crash_cases, SESSD_ARRAY_SIZE(crash_cases));
	}
	if (strcmp(mode, "trunc-high") == 0) {
		return sessd_test_run(trunc_high_cases, SESSD_ARRAY_SIZE(trunc_high_cases));
	}

	(void)fprintf(stderr, "unknown mode: %s\n", mode);
	return 2;
}
