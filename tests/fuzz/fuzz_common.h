/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_FUZZ_COMMON_H
#define SESSD_FUZZ_COMMON_H

#include <linux/memfd.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerInitialize(int *argc, char ***argv);

/**
 * fuzz_memfd_open() - put fuzz input into an anonymous memfd.
 *
 * The production parsers accept a path, not a FILE pointer. A memfd keeps the
 * fuzzing loop off the filesystem and gives the parser a real file descriptor
 * through /proc/self/fd/N, so the parser cannot tell it from a path to an on-disk
 * file. A temporary file would need a unique name and cleanup on every input;
 * the caller only closes the returned descriptor.
 *
 * @param data fuzz input.
 * @param size input size.
 * @param path receives the /proc/self/fd/N path.
 * @param path_size capacity of @p path.
 *
 * @return the memfd, or -1 when the input cannot be materialized.
 */
static inline int
fuzz_memfd_open(const uint8_t *data, size_t size, char *path, size_t path_size)
{
	size_t written = 0;
	int    fd;
	int    length;

	fd = (int)syscall(SYS_memfd_create, "sessd-fuzz", MFD_CLOEXEC);
	if (fd < 0) {
		return -1;
	}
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
	length = snprintf(path, path_size, "/proc/self/fd/%d", fd);
	if (length < 0 || (size_t)length >= path_size) {
		(void)close(fd);
		return -1;
	}
	return fd;
}

#endif /* SESSD_FUZZ_COMMON_H */
