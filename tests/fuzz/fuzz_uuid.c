/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "sessd/common.h"
#include "sessd/util_uuid.h"

#include "fuzz_common.h"

/* SHA-1 processes 64-byte blocks; these lengths land just below and just above
 * the 56-byte length field boundary in sha1_final(), and across a full block. */
#define FUZZ_NAME_MAX 48U
#define FUZZ_MAX_INPUT 64U

/** check_uuid_shape() - validate the canonical form shared by v5 and v7. */
static void
check_uuid_shape(const char *text)
{
	static const char hex[] = "0123456789abcdef";

	FUZZ_CHECK(text[36] == '\0');
	FUZZ_CHECK(text[8] == '-' && text[13] == '-' && text[18] == '-' && text[23] == '-');
	for (size_t index = 0; index < 36U; ++index) {
		if (index == 8U || index == 13U || index == 18U || index == 23U) {
			continue;
		}
		FUZZ_CHECK(strchr(hex, text[index]) != NULL);
	}
}

/**
 * check_contract() - pin the fixed behaviours the harness promises.
 *
 * These vectors are fuzz-independent, so a regression in the version nibble,
 * variant bits, monotonicity, NULL handling, or SHA-1 boundary lengths fails
 * on the very first input rather than waiting for a lucky fuzz case.
 */
static void
check_contract(void)
{
	char first[SESSD_UUID_STR_LEN];
	char second[SESSD_UUID_STR_LEN];
	char name[FUZZ_NAME_MAX + 1U];
	char guard[SESSD_UUID_STR_LEN];
	int  rc;

	/* v7: canonical lowercase shape, version 7, variant 8/9/a/b, and strict
	 * lexicographic monotonicity over consecutive calls. */
	rc = sessd_uuid_v7(first);
	FUZZ_CHECK(rc == 0);
	check_uuid_shape(first);
	FUZZ_CHECK(first[14] == '7');
	FUZZ_CHECK(first[19] == '8' || first[19] == '9' || first[19] == 'a' || first[19] == 'b');
	for (size_t index = 0; index < 100U; ++index) {
		rc = sessd_uuid_v7(second);
		FUZZ_CHECK(rc == 0);
		check_uuid_shape(second);
		FUZZ_CHECK(strcmp(second, first) > 0);
		memcpy(first, second, sizeof(first));
	}

	/* v5: deterministic for the same name, version 5, variant 8/9/a/b. */
	rc = sessd_uuid_v5("test", first);
	FUZZ_CHECK(rc == 0);
	check_uuid_shape(first);
	FUZZ_CHECK(first[14] == '5');
	FUZZ_CHECK(first[19] == '8' || first[19] == '9' || first[19] == 'a' || first[19] == 'b');
	rc = sessd_uuid_v5("test", second);
	FUZZ_CHECK(rc == 0);
	FUZZ_CHECK(strcmp(first, second) == 0);

	/* NULL is refused and the output buffer is left untouched on error. */
	FUZZ_CHECK(sessd_uuid_v7(NULL) == -EINVAL);
	FUZZ_CHECK(sessd_uuid_v5(NULL, first) == -EINVAL);
	FUZZ_CHECK(sessd_uuid_v5("test", NULL) == -EINVAL);
	memset(guard, 0x5a, sizeof(guard));
	memcpy(first, guard, sizeof(first));
	FUZZ_CHECK(sessd_uuid_v5(NULL, first) == -EINVAL);
	FUZZ_CHECK(memcmp(first, guard, sizeof(guard)) == 0);

	/* SHA-1 padding boundaries: 39, 40, 47, and 48 bytes. Every length must
	 * produce a valid v5 UUID and stay deterministic across a repeat call. */
	for (size_t length = 0; length < FUZZ_NAME_MAX; ++length) {
		name[length] = 'x';
	}
	name[FUZZ_NAME_MAX] = '\0';
	for (size_t index = 0; index < 4U; ++index) {
		static const size_t lengths[4] = { 39U, 40U, 47U, 48U };

		name[lengths[index]] = '\0';
		rc = sessd_uuid_v5(name, first);
		FUZZ_CHECK(rc == 0);
		check_uuid_shape(first);
		rc = sessd_uuid_v5(name, second);
		FUZZ_CHECK(rc == 0);
		FUZZ_CHECK(strcmp(first, second) == 0);
		name[lengths[index]] = 'x';
	}
}

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;
	check_contract();
	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char   name[FUZZ_MAX_INPUT + 1U];
	char   expected[SESSD_UUID_STR_LEN];
	char   actual[SESSD_UUID_STR_LEN];
	size_t length;

	if (size > FUZZ_MAX_INPUT) {
		return 0;
	}
	/* memcpy, not strcpy: the input is raw bytes and may contain NULs; the
	 * shortest such prefix is the name the production strlen() would see. */
	memcpy(name, data, size);
	name[size] = '\0';
	length = strnlen(name, sizeof(name));

	/* v5 determinism over the fuzzed name. */
	if (sessd_uuid_v5(name, expected) == 0) {
		check_uuid_shape(expected);
		FUZZ_CHECK(expected[14] == '5');
		FUZZ_CHECK(expected[19] == '8' || expected[19] == '9' || expected[19] == 'a' ||
		           expected[19] == 'b');
		FUZZ_CHECK(sessd_uuid_v5(name, actual) == 0);
		FUZZ_CHECK(strcmp(expected, actual) == 0);
		if (length == 39U || length == 40U || length == 47U || length == 48U) {
			FUZZ_CHECK(strlen(expected) == 36U);
		}
	}

	/* v7: canonical shape and monotonicity; the mode byte selects which
	 * generator receives the fuzzed name (v5 ignores it for v7). */
	if (size > 0 && (data[0] & 1U) != 0U) {
		FUZZ_CHECK(sessd_uuid_v7(expected) == 0);
		check_uuid_shape(expected);
		FUZZ_CHECK(expected[14] == '7');
		FUZZ_CHECK(expected[19] == '8' || expected[19] == '9' || expected[19] == 'a' ||
		           expected[19] == 'b');
		FUZZ_CHECK(sessd_uuid_v7(actual) == 0);
		FUZZ_CHECK(strcmp(actual, expected) > 0);
	} else {
		FUZZ_CHECK(sessd_uuid_v5(name, expected) == 0);
		check_uuid_shape(expected);
	}
	return 0;
}
