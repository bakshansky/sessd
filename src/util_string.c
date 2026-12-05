/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "sessd/util_string.h"

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int
sessd_strlcpy(char *dst, size_t dst_size, const char *src)
{
	size_t length;

	if (dst == NULL || src == NULL || dst_size == 0U) {
		return -EINVAL;
	}
	length = strlen(src);
	if (length >= dst_size) {
		return -EINVAL;
	}
	for (size_t index = 0; index <= length; ++index) {
		dst[index] = src[index];
	}
	return 0;
}

int
sessd_copy_fixed(char *dst, size_t dst_size, const char *src)
{
	size_t length;

	if (dst == NULL || src == NULL || dst_size == 0U) {
		return -EINVAL;
	}
	for (size_t index = 0; index < dst_size; ++index) {
		dst[index] = '\0';
	}
	length = strlen(src);
	if (length >= dst_size) {
		length = dst_size - 1U;
	}
	for (size_t index = 0; index < length; ++index) {
		dst[index] = src[index];
	}
	return 0;
}

void
sessd_copy_truncate(char *dst, size_t dst_size, const char *src)
{
	size_t length;

	if (dst == NULL || dst_size == 0U) {
		return;
	}
	if (src == NULL) {
		dst[0] = '\0';
		return;
	}
	length = strnlen(src, dst_size);
	if (length >= dst_size) {
		length = dst_size - 1U;
	}
	for (size_t index = 0; index < length; ++index) {
		dst[index] = src[index];
	}
	dst[length] = '\0';
}

void
sessd_sanitize_text(char *text)
{
	if (text == NULL) {
		return;
	}
	for (char *cursor = text; *cursor != '\0'; ++cursor) {
		unsigned char character = (unsigned char)*cursor;

		if (character < 0x20U || character == 0x7FU) {
			*cursor = '?';
		}
	}
}

/**
 * ranges_overlap() - detect overlapping half-open byte ranges.
 *
 * Addresses are compared as integers because relational comparison of
 * pointers into unrelated objects is undefined in C. The caller bounds the
 * sizes, so the subtraction cannot underflow; memmove() would hide the bug but
 * this copy path wants to reject aliasing outright.
 */
static bool
ranges_overlap(uintptr_t first, size_t first_size, uintptr_t second, size_t second_size)
{
	if (first_size == 0U || second_size == 0U) {
		return false;
	}
	if (first <= second) {
		return second - first < first_size;
	}
	return first - second < second_size;
}

bool
sessd_copy_slice(char *restrict dst, size_t dst_size, const char *restrict src, size_t src_size)
{
	if (dst == NULL || dst_size == 0U) {
		return false;
	}
	if (src_size == 0U) {
		dst[0] = '\0';
		return true;
	}
	if (src == NULL || src_size >= dst_size) {
		dst[0] = '\0';
		return false;
	}
	if (ranges_overlap((uintptr_t)dst, src_size + 1U, (uintptr_t)src, src_size)) {
		dst[0] = '\0';
		return false;
	}
	memcpy(dst, src, src_size);
	dst[src_size] = '\0';
	return true;
}

char *
sessd_strdup_or_null(const char *src)
{
	size_t length;
	char  *copy;

	if (src == NULL) {
		return NULL;
	}
	length = strlen(src);
	copy = malloc(length + 1U);
	if (copy == NULL) {
		return NULL;
	}
	for (size_t index = 0; index <= length; ++index) {
		copy[index] = src[index];
	}
	return copy;
}
