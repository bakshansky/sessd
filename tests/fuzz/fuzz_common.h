/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_FUZZ_COMMON_H
#define SESSD_FUZZ_COMMON_H

#include <errno.h>
#include <fcntl.h>
#include <linux/memfd.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/*
 * unistd.h declares syscall(2) only when _DEFAULT_SOURCE or _GNU_SOURCE is
 * set. The harness is built without those feature macros so clang-tidy sees
 * the same translation unit as the normal build; declare the stable libc
 * entry point explicitly instead of defining a reserved feature macro.
 */
extern long syscall(long number, ...);

/* libFuzzer entry points are defined by each harness and called by the
 * runtime; declare them so -Wmissing-prototypes stays clean. Without the
 * prototype the harness itself fails the same warnings-as-errors build as
 * production code, which is the point: a fuzz target that cannot build
 * under the strict flags will not catch anything in the nightly run. */

/*
 * Harnesses assert parser/runtime invariants with abort(); libFuzzer treats
 * the abort as a crash. FUZZ_CHECK provides that behaviour for all harnesses.
 */
#define FUZZ_CHECK(condition)                                                                      \
	do {                                                                                       \
		if (!(condition)) {                                                                \
			abort();                                                                   \
		}                                                                                  \
	} while (0)

#define FUZZ_FD_PATH_PREFIX "/proc/self/fd/"
#define FUZZ_TMP_DIR_TEMPLATE "/sessd-fuzz-XXXXXX"
#define FUZZ_TMP_FILE_TEMPLATE "input-XXXXXX"
#define FUZZ_TMP_PATH_MAX 4096U

/*
 * Some CI runners block memfd_create(2) or /proc/self/fd/N access under
 * seccomp or ASan. Keep the directory across calls so a fallback does not
 * create and remove a directory for every fuzz input.
 */
static char fuzz_tmp_dir[sizeof("/tmp") + sizeof(FUZZ_TMP_DIR_TEMPLATE)] = "";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerInitialize(int *argc, char ***argv);

/** fuzz_tmp_dir_get() - return a private temporary directory for fallback files. */
static inline const char *
fuzz_tmp_dir_get(void)
{
	const char *base;
	int         length;

	if (fuzz_tmp_dir[0] != '\0') {
		return fuzz_tmp_dir;
	}
	base = getenv("TMPDIR");
	if (base == NULL || base[0] == '\0') {
		base = "/tmp";
	}
	length = snprintf(fuzz_tmp_dir, sizeof(fuzz_tmp_dir), "%s%s", base, FUZZ_TMP_DIR_TEMPLATE);
	if (length < 0 || (size_t)length >= sizeof(fuzz_tmp_dir) || mkdtemp(fuzz_tmp_dir) == NULL) {
		fuzz_tmp_dir[0] = '\0';
		return NULL;
	}
	return fuzz_tmp_dir;
}

/**
 * fuzz_memfd_open() - put fuzz input into a file backed by a path.
 *
 * The production parsers accept a path, not a FILE pointer. A memfd keeps the
 * fuzzing loop off the filesystem and gives the parser a real file descriptor
 * through /proc/self/fd/N, so the parser cannot tell it from a path to an
 * on-disk file. When memfd_create(2) or /proc/self/fd/N is unavailable, fall
 * back to a named temporary file in a private directory under TMPDIR (or /tmp).
 * Callers must pair the returned descriptor with fuzz_memfd_close() so both
 * kinds of backing file are cleaned up.
 *
 * @param data fuzz input.
 * @param size input size.
 * @param path receives the path to the materialized input.
 * @param path_size capacity of @p path.
 *
 * @return the descriptor, or -1 when the input cannot be materialized.
 */
static inline int
fuzz_memfd_open(const uint8_t *data, size_t size, char *path, size_t path_size)
{
	char        fallback_path[FUZZ_TMP_PATH_MAX];
	const char *dir;
	int         fd;
	int         length;
	int         saved_errno;
	size_t      written = 0;

	if (path_size == 0U) {
		return -1;
	}
	fd = (int)syscall(SYS_memfd_create, "sessd-fuzz", MFD_CLOEXEC);
	if (fd >= 0) {
		while (written < size) {
			ssize_t count = write(fd, data + written, size - written);

			if (count < 0) {
				(void)close(fd);
				return -1;
			}
			written += (size_t)count;
		}
		if (lseek(fd, 0, SEEK_SET) < 0) {
			(void)close(fd);
			return -1;
		}
		length = snprintf(path, path_size, FUZZ_FD_PATH_PREFIX "%d", fd);
		if (length >= 0 && (size_t)length < path_size && access(path, R_OK) == 0) {
			return fd;
		}
		(void)close(fd);
	}

	dir = fuzz_tmp_dir_get();
	if (dir == NULL) {
		return -1;
	}
	length = snprintf(fallback_path, sizeof(fallback_path), "%s/%s", dir,
	                  FUZZ_TMP_FILE_TEMPLATE);
	if (length < 0 || (size_t)length >= sizeof(fallback_path) || (size_t)length >= path_size) {
		return -1;
	}
	fd = mkstemp(fallback_path);
	if (fd < 0) {
		return -1;
	}
	written = 0;
	while (written < size) {
		ssize_t count = write(fd, data + written, size - written);

		if (count < 0) {
			saved_errno = errno;
			(void)close(fd);
			(void)unlink(fallback_path);
			errno = saved_errno;
			return -1;
		}
		written += (size_t)count;
	}
	if (lseek(fd, 0, SEEK_SET) < 0) {
		saved_errno = errno;
		(void)close(fd);
		(void)unlink(fallback_path);
		errno = saved_errno;
		return -1;
	}
	memcpy(path, fallback_path, (size_t)length + 1U);
	return fd;
}

/** fuzz_memfd_close() - release a descriptor returned by fuzz_memfd_open(). */
static inline void
fuzz_memfd_close(int fd, const char *path)
{
	if (fd >= 0) {
		(void)close(fd);
	}
	if (path != NULL &&
	    strncmp(path, FUZZ_FD_PATH_PREFIX, sizeof(FUZZ_FD_PATH_PREFIX) - 1U) != 0) {
		(void)unlink(path);
	}
}

#endif /* SESSD_FUZZ_COMMON_H */
