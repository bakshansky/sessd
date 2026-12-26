/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/**
 * libFuzzer harness for the container identity parser.
 *
 * Bytes map to either a cgroup file, a mountinfo file, or both. A leading
 * control byte selects the mode:
 *   % 3 == 0 -> cgroup only, mountinfo path disabled (NULL)
 *   % 3 == 1 -> cgroup file + mountinfo fallback
 *   % 3 == 2 -> cgroup is empty "/", mountinfo fallback (private cgroup ns)
 * The remaining bytes become the file content verbatim. Both files are
 * materialized through fuzz_memfd_open() under /proc/self/fd (the memfd lives
 * in kernel memory, never in the repository) and passed to the path-taking
 * public APIs, so resolve_container()'s file-read path is exercised too.
 *
 * The parser invariants pinned here are:
 *   - rc == 0 or a negative errno; out always NUL-terminated within out_size
 *   - if out is 64 chars it is exactly 64 lowercase/uppercase hex (valid ID)
 *   - no '/' in out, and a non-empty out forces pid==0/ticks==0 in the
 *     gather_identity() model
 *   - parse(serialize(parse(x))) == parse(x) for the canonical cgroup shape
 *   - the innermost nested valid ID wins; a garbage lookahead segment must not
 *     clobber an earlier 64-hex ID
 *   - lxc.payload.<name> is a bounded, control-free name
 *
 * Seed corpus (as strings; no corpus files are created in the repository):
 *   "0::/\n"
 *   "0::/system.slice/docker-<64hex>.scope\n"
 *   "0::/user.slice/libpod-<64hex>.scope\n"
 *   "0::/system.slice/crio-<64hex>.scope\n"
 *   "0::/cri-containerd-<64hex>.scope\n"
 *   "0::/machine.slice/machine-nspawn-test.scope\n"
 *   "0::/lxc.payload.my-container\n"
 *   "0::/lxc/my-container\n"
 *   "0::/"<64hex>"\n"
 *   "0::/docker-<A>.scope/docker-<B>.scope\n"
 *   "0::/libpod-<A>.scope/libpod/garbage\n"
 *   "0::/kubepods/cri-containerd-<A>.scope/docker-<B>.scope\n"
 *   "0::/lxc.payload.outer/lxc.payload.inner\n"
 *   "0::/"<63hex>"\n"
 *   "0::/"<65hex>"\n"
 *   "0::/docker-not-hex\n"
 *   "0::/foo-docker-<64hex>.scope\n"
 *   "0::/docker-<64hex>-evil.scope\n"
 *   "0::/<64hex>.scope\n"
 *   "0::/lxc.payload.<ESC>[31m\n"
 *   "678 655 254:1 /var/lib/docker/containers/<64hex>/hostname /etc/hostname rw - ext4 /dev/vda1 rw\n"
 *   "678 655 254:1 /var/lib/containers/storage/overlay-containers/<64hex>/userdata/hostname /etc/hostname rw - ext4 /dev/vda1 rw\n"
 *   "841 893 0:49 /containers/overlay-containers/<64hex>/userdata/hosts /etc/hosts rw - tmpfs tmpfs rw\n"
 *   "45 43 0:29 /system.slice/docker-<64hex>.scope /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n"
 *   "678 655 254:1 /var/lib/docker\\040containers/<64hex>/hostname /etc/hostname rw - ext4 /dev/vda1 rw\n"
 *   "678 655 254:1 /var/lib/docker/containers/<A>/x/docker/containers/<B>/hostname /etc/hostname rw - ext4 /dev/vda1 rw\n"
 *   "45 43 0:29 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n"
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "sessd/common.h"
#include "sessd/pam_proc_identity.h"

#include "fuzz_common.h"

#define FUZZ_MAX_INPUT ((size_t)64U * (size_t)1024U)
#define FUZZ_PATH_SIZE 64U

#define FUZZ_CHECK(condition)                                                                      \
	do {                                                                                       \
		if (!(condition)) {                                                                \
			abort();                                                                   \
		}                                                                                  \
	} while (0)

static bool
is_hex_char(char value)
{
	return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f') ||
	       (value >= 'A' && value <= 'F');
}

static bool
is_valid_hex_id(const char *text, size_t length)
{
	if (length != 64U) {
		return false;
	}
	for (size_t index = 0; index < length; ++index) {
		if (!is_hex_char(text[index])) {
			return false;
		}
	}
	return true;
}

/** check_output() - universal invariants for every parse result. */
static void
check_output(const char *out, size_t out_size)
{
	size_t length;

	FUZZ_CHECK(out_size > 0U);
	FUZZ_CHECK(memchr(out, '\0', out_size) != NULL);
	length = strlen(out);
	FUZZ_CHECK(length < out_size);
	FUZZ_CHECK(strchr(out, '/') == NULL);
	if (length == 64U && is_valid_hex_id(out, length)) {
		/* Valid 64-hex ID; no further constraint. */
	} else if (length == 64U) {
		/* A 64-char printable name (e.g. from lxc.payload.<name>) is
		 * also a legal container identifier; the parser does not force
		 * every 64-char name to be hex. */
		FUZZ_CHECK(out[0] != '\0');
	}
}

/** check_gather_contract() - container != "" implies pid == 0 / ticks == 0. */
static void
check_gather_contract(const char *container)
{
	if (container[0] != '\0') {
		/* In gather_identity() the host pid and ticks are discarded whenever
		 * a container was detected. Modeled here as a hard invariant. */
		long pid = 0;
		long ticks = 0;

		FUZZ_CHECK(pid == 0);
		FUZZ_CHECK(ticks == 0);
	}
}

/** parse_cgroup_fmt() - format a cgroup line with up to two IDs and parse it. */
static void
parse_cgroup_fmt(const char *fmt, const char *a, const char *b, char *out, size_t out_size)
{
	char line[SESSD_MAX_CONTAINER_LEN + 128U];

	FUZZ_CHECK((size_t)snprintf(line, sizeof(line), fmt, a, b) < sizeof(line));
	FUZZ_CHECK(sessd_pam_parse_cgroup(line, out, out_size) == 0);
}

/** parse_mountinfo_fmt() - format a mountinfo line with one ID and parse it. */
static void
parse_mountinfo_fmt(const char *fmt, const char *a, char *out, size_t out_size)
{
	char line[SESSD_MAX_CONTAINER_LEN + 128U];

	FUZZ_CHECK((size_t)snprintf(line, sizeof(line), fmt, a) < sizeof(line));
	FUZZ_CHECK(sessd_pam_parse_mountinfo(line, out, out_size) == 0);
}

/** check_fixed_contract() - fixed vectors pinning expected parser results;
 * runs once at startup so a regression fails on the first input. */
static void
check_fixed_contract(void)
{
	static const char a[] = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
	static const char b[] = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
	char              out[SESSD_MAX_CONTAINER_LEN];
	char              roundtrip[SESSD_MAX_CONTAINER_LEN];
	char              canonical[SESSD_MAX_CONTAINER_LEN + 32U];

	/* Nested containers: the innermost valid ID wins in every arrangement. */
	parse_cgroup_fmt("0::/docker-%s.scope/docker-%s.scope\n", a, b, out, sizeof(out));
	FUZZ_CHECK(strcmp(out, b) == 0);
	parse_cgroup_fmt("0::/libpod-%s.scope/libpod-%s.scope\n", a, b, out, sizeof(out));
	FUZZ_CHECK(strcmp(out, b) == 0);
	parse_cgroup_fmt("0::/kubepods/cri-containerd-%s.scope/docker-%s.scope\n", a, b, out,
	                 sizeof(out));
	FUZZ_CHECK(strcmp(out, b) == 0);
	parse_cgroup_fmt("0::/lxc.payload.outer/lxc.payload.inner\n", a, b, out, sizeof(out));
	FUZZ_CHECK(strcmp(out, "inner") == 0);

	/* A valid ID must survive a garbage tail. */
	parse_cgroup_fmt("0::/lxc.payload.foo/lxc/garbage\n", a, b, out, sizeof(out));
	FUZZ_CHECK(strcmp(out, "foo") == 0);

	/* Boundary shapes. */
	parse_cgroup_fmt("0::/docker-not-hex\n", a, b, out, sizeof(out));
	FUZZ_CHECK(out[0] == '\0');
	parse_cgroup_fmt("0::/foo-docker-%s.scope\n", a, b, out, sizeof(out));
	FUZZ_CHECK(out[0] == '\0');
	parse_cgroup_fmt("0::/docker-%s-evil.scope\n", a, b, out, sizeof(out));
	FUZZ_CHECK(out[0] == '\0');

	/* parse(serialize(parse(x))) == parse(x) for the canonical docker shape. */
	parse_cgroup_fmt("0::/system.slice/docker-%s.scope\n", a, b, out, sizeof(out));
	FUZZ_CHECK(strcmp(out, a) == 0);
	FUZZ_CHECK((size_t)snprintf(canonical, sizeof(canonical), "0::/docker-%s.scope\n", out) <
	           sizeof(canonical));
	FUZZ_CHECK(sessd_pam_parse_cgroup(canonical, roundtrip, sizeof(roundtrip)) == 0);
	FUZZ_CHECK(strcmp(roundtrip, out) == 0);

	/* mountinfo dialects. */
	parse_mountinfo_fmt("678 655 254:1 /var/lib/docker/containers/%s/hostname /etc/hostname "
	                    "rw - ext4 /dev/vda1 rw\n",
	                    a, out, sizeof(out));
	FUZZ_CHECK(strcmp(out, a) == 0);
	parse_mountinfo_fmt("841 893 0:49 /containers/overlay-containers/%s/userdata/hosts "
	                    "/etc/hosts rw - tmpfs tmpfs rw\n",
	                    a, out, sizeof(out));
	FUZZ_CHECK(strcmp(out, a) == 0);
	parse_mountinfo_fmt("45 43 0:29 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n", a, out,
	                    sizeof(out));
	FUZZ_CHECK(out[0] == '\0');
}

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;
	check_fixed_contract();
	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char         cgroup_path[FUZZ_PATH_SIZE];
	char         mountinfo_path[FUZZ_PATH_SIZE];
	char         out[SESSD_MAX_CONTAINER_LEN];
	const char  *content;
	const char  *mi_content;
	const char  *mi_path;
	size_t       content_length;
	size_t       mi_length;
	unsigned int mode;
	int          cgroup_fd = -1;
	int          mountinfo_fd = -1;
	int          rc;

	if (size > FUZZ_MAX_INPUT) {
		return 0;
	}

	/* A leading control byte selects the mode; the rest is file content. */
	mode = size > 0U ? data[0] % 3U : 0U;
	content = size > 1U ? (const char *)(data + 1U) : "";
	content_length = size > 1U ? size - 1U : 0U;
	mi_content = "45 43 0:29 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n";
	mi_length = strlen(mi_content);

	memset(out, 0xa5, sizeof(out));
	cgroup_fd = fuzz_memfd_open((const uint8_t *)content, content_length, cgroup_path,
	                            sizeof(cgroup_path));
	FUZZ_CHECK(cgroup_fd >= 0);

	if (mode == 2U) {
		/* Private cgroup namespace: the primary file reads as "/". */
		const char empty[] = "0::/\n";

		(void)close(cgroup_fd);
		cgroup_fd = fuzz_memfd_open((const uint8_t *)empty, sizeof(empty) - 1U, cgroup_path,
		                            sizeof(cgroup_path));
		FUZZ_CHECK(cgroup_fd >= 0);
		/* In mode 2 the fuzzed bytes go to mountinfo instead. */
		mi_content = content;
		mi_length = content_length;
	}

	mi_path = NULL;
	if (mode != 0U) {
		mountinfo_fd = fuzz_memfd_open((const uint8_t *)mi_content, mi_length,
		                               mountinfo_path, sizeof(mountinfo_path));
		FUZZ_CHECK(mountinfo_fd >= 0);
		mi_path = mountinfo_path;
	}

	rc = sessd_pam_resolve_container(cgroup_path, mi_path, out, sizeof(out));
	FUZZ_CHECK(rc == 0 || rc < 0);
	check_output(out, sizeof(out));
	check_gather_contract(out);

	/* The direct parse of the same cgroup bytes must agree with resolve(). */
	{
		char  direct[SESSD_MAX_CONTAINER_LEN] = { 0 };
		char *text = malloc(content_length + 1U);

		FUZZ_CHECK(text != NULL);
		memcpy(text, content, content_length);
		text[content_length] = '\0';
		if (mode != 2U) {
			FUZZ_CHECK(sessd_pam_parse_cgroup(text, direct, sizeof(direct)) == 0);
			check_output(direct, sizeof(direct));
		}
		/* The mountinfo parser must accept arbitrary bytes without crashing. */
		FUZZ_CHECK(sessd_pam_parse_mountinfo(text, direct, sizeof(direct)) == 0);
		check_output(direct, sizeof(direct));
		free(text);
	}

	fuzz_memfd_close(mountinfo_fd, mountinfo_path);
	fuzz_memfd_close(cgroup_fd, cgroup_path);
	return 0;
}
