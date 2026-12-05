/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef SESSD_UUID_TEST_COUNT
#	define SESSD_UUID_TEST_COUNT 10000U
#endif

static bool g_force_negative_clock;

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int __wrap_clock_gettime(clockid_t clock_id, struct timespec *timestamp);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __real_ prefix.
int __real_clock_gettime(clockid_t clock_id, struct timespec *timestamp);

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int
__wrap_clock_gettime(clockid_t clock_id, struct timespec *timestamp)
{
	if (g_force_negative_clock && clock_id == CLOCK_REALTIME) {
		timestamp->tv_sec = -1;
		timestamp->tv_nsec = 0;
		return 0;
	}
	return __real_clock_gettime(clock_id, timestamp);
}

#include "sessd/util_string.h"
#include "sessd/util_time.h"
#include "sessd/util_uuid.h"

static int
test_uuid_shape(void)
{
	char uuid[SESSD_UUID_STR_LEN];

	ASSERT_EQ_INT(sessd_uuid_v7(uuid), 0);
	ASSERT_TRUE(strlen(uuid) == 36U);
	ASSERT_TRUE(uuid[8] == '-');
	ASSERT_TRUE(uuid[13] == '-');
	ASSERT_TRUE(uuid[18] == '-');
	ASSERT_TRUE(uuid[23] == '-');
	ASSERT_TRUE(uuid[14] == '7');
	ASSERT_TRUE(uuid[19] == '8' || uuid[19] == '9' || uuid[19] == 'a' || uuid[19] == 'b');
	return 0;
}

static int
test_uuid_v5(void)
{
	char first[SESSD_UUID_STR_LEN];
	char second[SESSD_UUID_STR_LEN];

	ASSERT_EQ_INT(sessd_uuid_v5("test", first), 0);
	ASSERT_TRUE(strcmp(first, "1138440f-2f34-52e8-a61a-e6a9cc749afc") == 0);
	ASSERT_EQ_INT(sessd_uuid_v5("test", second), 0);
	ASSERT_TRUE(strcmp(first, second) == 0);
	ASSERT_EQ_INT(sessd_uuid_v5("alice:1700000000000000:pts/0:100", second), 0);
	ASSERT_TRUE(strcmp(second, "50f80a54-ca5f-5455-b053-97a09e21a52d") == 0);
	ASSERT_EQ_INT(sessd_uuid_v5(NULL, first), -EINVAL);
	ASSERT_EQ_INT(sessd_uuid_v5("test", NULL), -EINVAL);
	return 0;
}

static int
compare_uuid(const void *left, const void *right)
{
	return strcmp((const char *)left, (const char *)right);
}

static int
test_uuid_unique(void)
{
	size_t count = (size_t)SESSD_UUID_TEST_COUNT;
	char  *uuids;
	size_t index;

	uuids = malloc(count * SESSD_UUID_STR_LEN);
	ASSERT_TRUE(uuids != NULL);
	for (index = 0; index < count; ++index) {
		ASSERT_EQ_INT(sessd_uuid_v7(uuids + index * SESSD_UUID_STR_LEN), 0);
	}
	qsort(uuids, count, SESSD_UUID_STR_LEN, compare_uuid);
	for (index = 1U; index < count; ++index) {
		ASSERT_TRUE(strcmp(uuids + (index - 1U) * SESSD_UUID_STR_LEN,
		                   uuids + index * SESSD_UUID_STR_LEN) != 0);
	}
	free(uuids);
	return 0;
}

static int
test_uuid_monotonic(void)
{
	char previous[SESSD_UUID_STR_LEN];
	char current[SESSD_UUID_STR_LEN];
	int  index;

	ASSERT_EQ_INT(sessd_uuid_v7(previous), 0);
	for (index = 0; index < 1000; ++index) {
		size_t copy_index;

		ASSERT_EQ_INT(sessd_uuid_v7(current), 0);
		ASSERT_TRUE(strcmp(current, previous) > 0);
		for (copy_index = 0; copy_index < sizeof(previous); ++copy_index) {
			previous[copy_index] = current[copy_index];
		}
	}
	return 0;
}

struct uuid_thread_arg {
	char  *buffer;
	size_t count;
	int    rc;
};

static void *
uuid_thread(void *opaque)
{
	struct uuid_thread_arg *arg = opaque;
	size_t                  index;

	for (index = 0; index < arg->count; ++index) {
		arg->rc = sessd_uuid_v7(arg->buffer + index * SESSD_UUID_STR_LEN);
		if (arg->rc != 0) {
			return NULL;
		}
	}
	for (index = 1U; index < arg->count; ++index) {
		if (strcmp(arg->buffer + (index - 1U) * SESSD_UUID_STR_LEN,
		           arg->buffer + index * SESSD_UUID_STR_LEN) >= 0) {
			arg->rc = -1;
			return NULL;
		}
	}
	return NULL;
}

static int
test_uuid_threads(void)
{
	enum { THREAD_COUNT = 2, PER_THREAD = 10000 };
	struct uuid_thread_arg args[THREAD_COUNT];
	pthread_t              threads[THREAD_COUNT];
	char                  *all;
	size_t                 index;

	all = malloc((size_t)THREAD_COUNT * PER_THREAD * SESSD_UUID_STR_LEN);
	ASSERT_TRUE(all != NULL);
	for (index = 0; index < THREAD_COUNT; ++index) {
		args[index].buffer = all + index * PER_THREAD * SESSD_UUID_STR_LEN;
		args[index].count = PER_THREAD;
		args[index].rc = 0;
		ASSERT_EQ_INT(pthread_create(&threads[index], NULL, uuid_thread, &args[index]), 0);
	}
	for (index = 0; index < THREAD_COUNT; ++index) {
		ASSERT_EQ_INT(pthread_join(threads[index], NULL), 0);
		ASSERT_EQ_INT(args[index].rc, 0);
	}
	qsort(all, (size_t)THREAD_COUNT * PER_THREAD, SESSD_UUID_STR_LEN, compare_uuid);
	for (index = 1U; index < (size_t)THREAD_COUNT * PER_THREAD; ++index) {
		ASSERT_TRUE(strcmp(all + (index - 1U) * SESSD_UUID_STR_LEN,
		                   all + index * SESSD_UUID_STR_LEN) != 0);
	}
	free(all);
	return 0;
}

static int
test_time_now(void)
{
	int64_t first = 0;
	int64_t second = 0;

	ASSERT_EQ_INT(sessd_time_now_us(&first), 0);
	ASSERT_TRUE(first > 0);
	ASSERT_EQ_INT(sessd_time_now_us(&second), 0);
	ASSERT_TRUE(second >= first);
	ASSERT_EQ_INT(sessd_time_now_us(NULL), -EINVAL);
	return 0;
}

static int
test_strlcpy(void)
{
	char buffer[8];

	memset(buffer, 'x', sizeof(buffer));
	ASSERT_EQ_INT(sessd_strlcpy(buffer, sizeof(buffer), ""), 0);
	ASSERT_TRUE(strcmp(buffer, "") == 0);
	ASSERT_EQ_INT(sessd_strlcpy(buffer, sizeof(buffer), "1234567"), 0);
	ASSERT_TRUE(strcmp(buffer, "1234567") == 0);

	memset(buffer, 'x', sizeof(buffer));
	ASSERT_EQ_INT(sessd_strlcpy(buffer, sizeof(buffer), "12345678"), -EINVAL);
	ASSERT_TRUE(buffer[0] == 'x');
	ASSERT_EQ_INT(sessd_strlcpy(NULL, sizeof(buffer), "x"), -EINVAL);
	ASSERT_EQ_INT(sessd_strlcpy(buffer, sizeof(buffer), NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_strlcpy(buffer, 0, "x"), -EINVAL);
	return 0;
}

static int
test_copy_fixed(void)
{
	char buffer[8];

	memset(buffer, 'x', sizeof(buffer));
	ASSERT_EQ_INT(sessd_copy_fixed(buffer, sizeof(buffer), ""), 0);
	ASSERT_TRUE(buffer[0] == '\0');
	ASSERT_EQ_INT(sessd_copy_fixed(buffer, sizeof(buffer), "1234567"), 0);
	ASSERT_TRUE(strcmp(buffer, "1234567") == 0);
	ASSERT_EQ_INT(sessd_copy_fixed(buffer, sizeof(buffer), "12345678"), 0);
	ASSERT_TRUE(strcmp(buffer, "1234567") == 0);
	ASSERT_EQ_INT(sessd_copy_fixed(NULL, sizeof(buffer), "x"), -EINVAL);
	ASSERT_EQ_INT(sessd_copy_fixed(buffer, sizeof(buffer), NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_copy_fixed(buffer, 0, "x"), -EINVAL);
	return 0;
}

static int
test_strdup_or_null(void)
{
	char *copy = sessd_strdup_or_null("value");

	ASSERT_TRUE(copy != NULL);
	ASSERT_TRUE(strcmp(copy, "value") == 0);
	free(copy);
	ASSERT_TRUE(sessd_strdup_or_null(NULL) == NULL);
	return 0;
}

static int
test_copy_slice(void)
{
	char        buffer[8];
	const char *source = "abc";

	memset(buffer, 'x', sizeof(buffer));
	ASSERT_TRUE(sessd_copy_slice(buffer, sizeof(buffer), source, 3U));
	ASSERT_TRUE(strcmp(buffer, "abc") == 0);

	memset(buffer, 'x', sizeof(buffer));
	ASSERT_TRUE(sessd_copy_slice(buffer, sizeof(buffer), NULL, 0U));
	ASSERT_TRUE(buffer[0] == '\0');

	memset(buffer, 'x', sizeof(buffer));
	ASSERT_TRUE(!sessd_copy_slice(buffer, sizeof(buffer), NULL, 1U));
	ASSERT_TRUE(buffer[0] == '\0');
	ASSERT_TRUE(!sessd_copy_slice(NULL, sizeof(buffer), source, 3U));
	ASSERT_TRUE(!sessd_copy_slice(buffer, 0U, source, 3U));
	ASSERT_TRUE(!sessd_copy_slice(buffer, 3U, source, 3U));
	ASSERT_TRUE(buffer[0] == '\0');

	memset(buffer, 'x', sizeof(buffer));
	ASSERT_TRUE(!sessd_copy_slice(buffer, sizeof(buffer), buffer + 1, 3U));
	ASSERT_TRUE(buffer[0] == '\0');

	memset(buffer, 'x', sizeof(buffer));
	ASSERT_TRUE(!sessd_copy_slice(buffer + 2, sizeof(buffer) - 2U, buffer, 3U));
	ASSERT_TRUE(buffer[2] == '\0');
	return 0;
}

static int
test_uuid_negative_clock(void)
{
	char uuid[SESSD_UUID_STR_LEN];

	g_force_negative_clock = true;
	ASSERT_EQ_INT(sessd_uuid_v7(uuid), -EINVAL);
	g_force_negative_clock = false;
	ASSERT_EQ_INT(sessd_uuid_v7(uuid), 0);
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_uuid_shape),
	RUN_TEST(test_uuid_unique),
	RUN_TEST(test_uuid_monotonic),
	RUN_TEST(test_uuid_threads),
	RUN_TEST(test_uuid_v5),
	RUN_TEST(test_time_now),
	RUN_TEST(test_strlcpy),
	RUN_TEST(test_copy_fixed),
	RUN_TEST(test_copy_slice),
	RUN_TEST(test_strdup_or_null),
	RUN_TEST(test_uuid_negative_clock),
};

TEST_MAIN(cases)
