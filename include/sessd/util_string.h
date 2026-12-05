/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_UTIL_STRING_H
#define SESSD_UTIL_STRING_H

#include <stdbool.h>
#include <stddef.h>

/**
 * sessd_strlcpy() - bounded copy that rejects truncation.
 *
 * Copies @p src into @p dst and always NUL-terminates on success. On any
 * error the destination is left untouched.
 *
 * @param dst destination buffer.
 * @param dst_size destination capacity; must be > 0.
 * @param src NUL-terminated source.
 *
 * @return 0 on success, -EINVAL when a pointer is NULL, dst_size is 0, or
 *         strlen(src) does not fit in dst_size.
 *
 * Internal formats use this function: a value that does not fit is a bug or a
 * malformed input, not something to hide by truncation.
 */
int sessd_strlcpy(char *dst, size_t dst_size, const char *src);

/**
 * sessd_copy_fixed() - truncate and NUL-pad a legacy fixed-width field.
 *
 * Legacy wtmp/btmp has fixed ut_line[32], ut_user[32], and ut_host[256].
 * Input from PAM may exceed those widths. Truncation is a format limitation,
 * not a sessd bug: a truncated record is STILL WRITTEN (the event exists, the
 * hostname is partial, and a WARN is logged). Truncate + WARN is better than
 * dropping the login event entirely.
 *
 * One of five copy helpers here; pick by contract: sessd_strlcpy() rejects
 * truncation and leaves the destination untouched on error; sessd_copy_fixed()
 * truncates + NUL-pads for legacy records; sessd_copy_truncate() truncates a
 * display string without padding and treats NULL as ""; sessd_copy_slice()
 * copies a non-NUL-terminated (pointer, length) slice with an explicit
 * capacity/overlap check; sessd_strdup_or_null() heap-duplicates an optional
 * string. Internal formats MUST use sessd_strlcpy().
 *
 * @param dst fixed-width destination, zero-filled by this call.
 * @param dst_size width of the legacy field; must be > 0.
 * @param src NUL-terminated source.
 *
 * @return 0 on success (including truncation), -EINVAL for NULL pointers or
 *         dst_size 0.
 */
int sessd_copy_fixed(char *dst, size_t dst_size, const char *src);

/**
 * sessd_copy_truncate() - bounded NUL-terminated copy for display strings.
 *
 * Unlike sessd_strlcpy(), a value that does not fit is truncated instead of
 * rejected. Unlike sessd_copy_fixed(), the destination is not zero-padded:
 * this is for NUL-terminated fields, not legacy fixed-width records. A NULL
 * source becomes an empty string. A NULL destination or zero size is a no-op.
 *
 * @param dst destination buffer.
 * @param dst_size destination capacity; may be 0.
 * @param src NUL-terminated source, or NULL.
 */
void sessd_copy_truncate(char *dst, size_t dst_size, const char *src);

/**
 * sessd_sanitize_text() - replace terminal/log control characters in place.
 *
 * C0 characters (0x00-0x1F) and DEL (0x7F) are replaced with '?'. The string
 * length is unchanged, so callers can sanitize a borrowed value in a fixed
 * buffer without reallocating. UTF-8 bytes >= 0x80 are preserved.
 *
 * @param text NUL-terminated mutable string, or NULL.
 */
void sessd_sanitize_text(char *text);

/**
 * sessd_copy_slice() - copy a non-NUL-terminated byte slice into a cstring.
 *
 * This is the one bounded slice copy used by parsers that receive a pointer
 * and length instead of a NUL-terminated string (cgroup paths, mountinfo
 * fields, and similar borrowed buffers). It exists so every caller applies
 * the same capacity check and NUL termination rule.
 *
 * Contract:
 * - @p dst and @p src are restrict-qualified and must not overlap. The
 *   implementation still detects overlap through integer addresses and
 *   returns false instead of invoking memcpy() on overlapping ranges.
 * - A zero-length slice is valid even when @p src is NULL; it writes an empty
 *   string and returns true.
 * - A NULL @p src with a non-zero slice, insufficient capacity, or overlap
 *   clears the destination (when possible) and returns false.
 * - On success the destination holds exactly @p src_size bytes plus a NUL.
 *
 * @param dst destination buffer; must be writable for @p dst_size bytes.
 * @param dst_size destination capacity; must be > 0.
 * @param src source bytes, or NULL only when @p src_size is 0.
 * @param src_size number of source bytes to copy.
 *
 * @return true when the slice fit and was copied, false for invalid
 *         arguments, insufficient capacity, or overlapping ranges.
 */
bool sessd_copy_slice(char *restrict dst, size_t dst_size, const char *restrict src,
                      size_t src_size);

/**
 * sessd_strdup_or_null() - duplicate a string, preserving NULL.
 *
 * @param src optional string.
 * @return a malloc'ed copy owned by the caller, or NULL when @p src is NULL
 *         or allocation fails.
 */
char *sessd_strdup_or_null(const char *src);

#endif /* SESSD_UTIL_STRING_H */
