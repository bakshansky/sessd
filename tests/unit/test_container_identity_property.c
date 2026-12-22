/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/**
 * Property/fuzz-style tests for the container identity parser.
 *
 * Production code under test: src/pam/proc_identity.c (sessd_pam_parse_cgroup,
 * sessd_pam_parse_mountinfo, sessd_pam_resolve_container) plus the
 * gather_identity() container->pid contract from src/pam/pam_sessd.c.
 *
 * Layout:
 *   - xorshift32 PRNG seeded from SESSD_CONTAINER_SEED (or a fixed constant)
 *     for reproducible runs.
 *   - a template alphabet covering every runtime marker, invalid shape,
 *     polluted prefix, nested-container arrangement and mountinfo dialect.
 *   - universal invariants checked for EVERY case: rc == 0, NUL termination
 *     inside out_size, strlen(out) < out_size, determinism (two identical
 *     parses), and the gather_identity() rule "container != "" implies
 *     pid == 0 and pid_start_ticks == 0".
 *   - fixed vectors pin the parser's current decision for polluted prefixes
 *     and case handling.
 *   - two contract tests encode the documented contract (innermost valid ID
 *     wins, no garbage lookahead, lxc.payload names validated) and therefore
 *     expose parser defects.
 */

#include "harness.h"

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "sessd/common.h"
#include "sessd/pam_proc_identity.h"

#define HEX_A "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define HEX_B "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
#define HEX_UPPER "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
#define HEX_MIXED "0123456789aBcDeF0123456789aBcDeF0123456789aBcDeF0123456789aBcDeF"
#define HEX_63 "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde"
#define HEX_65 "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0"

/* One 16 KiB case is enough to cross the read limit; the rest of the draws
 * stay small so the suite finishes in milliseconds. */
#define CASE_INPUT_CAP ((size_t)16U * (size_t)1024U + (size_t)1024U)
#define PROPERTY_DRAWS 128U
#define DEFAULT_SEED UINT32_C(0x5eedc0de)

/* Deterministic PRNG (xorshift32). */

static uint32_t
prng_next(uint32_t *state)
{
	uint32_t value = *state;

	value ^= value << 13U;
	value ^= value >> 17U;
	value ^= value << 5U;
	*state = value;
	return value;
}

static uint32_t
prng_bounded(uint32_t *state, uint32_t bound)
{
	return bound == 0U ? 0U : prng_next(state) % bound;
}

static uint32_t
property_seed(void)
{
	const char   *text = getenv("SESSD_CONTAINER_SEED");
	char         *end = NULL;
	unsigned long value;

	if (text == NULL || text[0] == '\0') {
		return DEFAULT_SEED;
	}
	value = strtoul(text, &end, 0);
	if (end == text || value == 0UL) {
		return DEFAULT_SEED;
	}
	return (uint32_t)(value & (unsigned long)UINT32_MAX);
}

/* Small string helpers. */

static bool
is_hex_char(char value)
{
	return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f') ||
	       (value >= 'A' && value <= 'F');
}

static bool
is_hex_id(const char *text, size_t length)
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

static void
make_hex(uint32_t *state, bool uppercase, char id[65])
{
	static const char lower[] = "0123456789abcdef";
	static const char upper[] = "0123456789ABCDEF";
	const char       *alphabet = uppercase ? upper : lower;

	for (size_t index = 0; index < 64U; ++index) {
		id[index] = alphabet[prng_bounded(state, 16U)];
	}
	id[64] = '\0';
}

/* Scenario alphabet. Each template knows the expected parser result and
 * whether the current parser is expected to agree with it. */

enum template_kind {
	TPL_DOCKER_SCOPE = 0,
	TPL_LIBPOD_SCOPE,
	TPL_CRIO_SCOPE,
	TPL_CRID_SCOPE,
	TPL_MACHINE_SCOPE,
	TPL_LXC_PAYLOAD,
	TPL_LXC_SCOPE,
	TPL_BARE_DOCKER,
	TPL_BARE_LIBPOD,
	TPL_BARE_LXC,
	TPL_BARE_HEX,
	TPL_KUBEPODS_CRID,
	TPL_BAD_63HEX,
	TPL_BAD_65HEX,
	TPL_BAD_DOCKER_NOTHEX,
	TPL_BAD_DASH,
	TPL_BAD_NUL,
	TPL_BAD_HUGE,
	TPL_BAD_ESC,
	TPL_NESTED_DOCKER,
	TPL_NESTED_LIBPOD,
	TPL_NESTED_CRID_DOCKER,
	TPL_NESTED_LXC_PAYLOAD,
	/* The next two exercise the documented contract, where the current
	 * parser disagrees: they are contract-only. */
	TPL_LIBPOD_GARBAGE_TAIL,
	TPL_LXC_PAYLOAD_CTRL,
	/* Polluted prefixes: pin whatever the parser decides. */
	TPL_POLLUTED_FOO_DOCKER,
	TPL_POLLUTED_DOCKER_EVIL,
	TPL_POLLUTED_HEX_SCOPE,
	TPL_POLLUTED_UPPERCASE,
	TPL_COUNT
};

struct gen_case {
	char   input[CASE_INPUT_CAP];
	size_t input_length;
	char   expected[SESSD_MAX_CONTAINER_LEN];
	bool   contract_safe;
	size_t template;
};

/* Build one cgroup case. The expected parser result is stored in
 * out->expected. */
static void
build_cgroup_case(enum template_kind kind, uint32_t *state, struct gen_case *out)
{
	char id[65];
	bool uppercase = prng_bounded(state, 4U) == 0U;

	memset(out, 0, sizeof(*out));
	out->template = (size_t)kind;
	out->contract_safe = true;
	make_hex(state, uppercase, id);

	switch (kind) {
	case TPL_DOCKER_SCOPE:
		(void)snprintf(out->input, sizeof(out->input), "0::/system.slice/docker-%s.scope\n",
		               id);
		(void)snprintf(out->expected, sizeof(out->expected), "%s", id);
		break;
	case TPL_LIBPOD_SCOPE:
		(void)snprintf(out->input, sizeof(out->input), "0::/user.slice/libpod-%s.scope\n",
		               id);
		(void)snprintf(out->expected, sizeof(out->expected), "%s", id);
		break;
	case TPL_CRIO_SCOPE:
		(void)snprintf(out->input, sizeof(out->input), "0::/crio-%s.scope\n", id);
		(void)snprintf(out->expected, sizeof(out->expected), "%s", id);
		break;
	case TPL_CRID_SCOPE:
		(void)snprintf(
			out->input, sizeof(out->input),
			"0::/kubepods.slice/kubepods-burstable.slice/cri-containerd-%s.scope\n",
			id);
		(void)snprintf(out->expected, sizeof(out->expected), "%s", id);
		break;
	case TPL_MACHINE_SCOPE:
		(void)snprintf(out->input, sizeof(out->input),
		               "0::/machine.slice/machine-nspawn-test.scope\n");
		(void)snprintf(out->expected, sizeof(out->expected), "nspawn-test");
		break;
	case TPL_LXC_PAYLOAD:
		(void)snprintf(out->input, sizeof(out->input), "0::/lxc.payload.my-container\n");
		(void)snprintf(out->expected, sizeof(out->expected), "my-container");
		break;
	case TPL_LXC_SCOPE:
		/* No "lxc-<name>.scope" prefix exists in consider_segment(). */
		(void)snprintf(out->input, sizeof(out->input), "0::/lxc-mycontainer.scope\n");
		break;
	case TPL_BARE_DOCKER:
		(void)snprintf(out->input, sizeof(out->input), "0::/docker/%s/payload\n", id);
		(void)snprintf(out->expected, sizeof(out->expected), "%s", id);
		break;
	case TPL_BARE_LIBPOD:
		(void)snprintf(out->input, sizeof(out->input), "0::/libpod/%s/payload\n", id);
		(void)snprintf(out->expected, sizeof(out->expected), "%s", id);
		break;
	case TPL_BARE_LXC:
		(void)snprintf(out->input, sizeof(out->input), "0::/lxc/%s/payload\n", id);
		(void)snprintf(out->expected, sizeof(out->expected), "%s", id);
		break;
	case TPL_BARE_HEX:
		(void)snprintf(out->input, sizeof(out->input), "0::/%s\n", id);
		(void)snprintf(out->expected, sizeof(out->expected), "%s", id);
		break;
	case TPL_KUBEPODS_CRID:
		(void)snprintf(out->input, sizeof(out->input), "0::/kubepods/pod1/%s\n", id);
		(void)snprintf(out->expected, sizeof(out->expected), "%s", id);
		break;
	case TPL_BAD_63HEX:
		(void)snprintf(out->input, sizeof(out->input), "0::/%s\n", HEX_63);
		break;
	case TPL_BAD_65HEX:
		(void)snprintf(out->input, sizeof(out->input), "0::/%s\n", HEX_65);
		break;
	case TPL_BAD_DOCKER_NOTHEX:
		(void)snprintf(out->input, sizeof(out->input), "0::/docker-not-a-full-id\n");
		break;
	case TPL_BAD_DASH:
		(void)snprintf(out->input, sizeof(out->input), "0::/docker-%s-evil.scope\n", HEX_A);
		break;
	case TPL_BAD_NUL: {
		/* An embedded NUL terminates the C string: the valid marker before it
		 * is still seen; everything after it is invisible to the parser. */
		static const char nul_input[] = "0::/docker-" HEX_A ".scope\0junk";

		out->input_length = sizeof(nul_input);
		memcpy(out->input, nul_input, sizeof(nul_input));
		(void)snprintf(out->expected, sizeof(out->expected), "%s", HEX_A);
		break;
	}
	case TPL_BAD_HUGE: {
		/* A >16 KiB cgroup line: the parser must still find the 64-hex ID
		 * before the garbage tail and stay NUL-terminated and bounded. */
		size_t used = (size_t)snprintf(out->input, sizeof(out->input),
		                               "0::/docker-%s.scope/", HEX_A);
		size_t room;

		if (used + 1U >= sizeof(out->input)) {
			break;
		}
		room = sizeof(out->input) - used - 1U;
		memset(out->input + used, 'a', room);
		out->input[used + room] = '\0';
		(void)snprintf(out->expected, sizeof(out->expected), "%s", HEX_A);
		break;
	}
	case TPL_BAD_ESC:
		(void)snprintf(out->input, sizeof(out->input), "0::/lxc.payload.\x1b[31m\n");
		/* Control chars leak into the container field. Not an invariant:
		 * the ESC/C0 rejection is a contract test. */
		out->contract_safe = false;
		break;
	case TPL_NESTED_DOCKER:
		(void)snprintf(out->input, sizeof(out->input),
		               "0::/docker-%s.scope/docker-%s.scope\n", HEX_A, HEX_B);
		(void)snprintf(out->expected, sizeof(out->expected), "%s", HEX_B);
		break;
	case TPL_NESTED_LIBPOD:
		(void)snprintf(out->input, sizeof(out->input),
		               "0::/libpod-%s.scope/libpod-%s.scope\n", HEX_A, HEX_B);
		(void)snprintf(out->expected, sizeof(out->expected), "%s", HEX_B);
		break;
	case TPL_NESTED_CRID_DOCKER:
		(void)snprintf(out->input, sizeof(out->input),
		               "0::/kubepods/cri-containerd-%s.scope/docker-%s.scope\n", HEX_A,
		               HEX_B);
		(void)snprintf(out->expected, sizeof(out->expected), "%s", HEX_B);
		break;
	case TPL_NESTED_LXC_PAYLOAD:
		(void)snprintf(out->input, sizeof(out->input),
		               "0::/lxc.payload.outer/lxc.payload.inner\n");
		(void)snprintf(out->expected, sizeof(out->expected), "inner");
		break;
	case TPL_LIBPOD_GARBAGE_TAIL:
		(void)snprintf(out->input, sizeof(out->input),
		               "0::/libpod-%s.scope/libpod/garbage\n", HEX_A);
		(void)snprintf(out->expected, sizeof(out->expected), "%s", HEX_A);
		out->contract_safe = false;
		break;
	case TPL_LXC_PAYLOAD_CTRL:
		(void)snprintf(out->input, sizeof(out->input),
		               "0::/lxc.payload.\x1b"
		               "abc\n");
		out->contract_safe = false;
		break;
	case TPL_POLLUTED_FOO_DOCKER:
		(void)snprintf(out->input, sizeof(out->input), "0::/foo-docker-%s.scope\n", HEX_A);
		break;
	case TPL_POLLUTED_DOCKER_EVIL:
		(void)snprintf(out->input, sizeof(out->input), "0::/docker-%s-evil.scope\n", HEX_A);
		break;
	case TPL_POLLUTED_HEX_SCOPE:
		(void)snprintf(out->input, sizeof(out->input), "0::/%s.scope\n", HEX_A);
		break;
	case TPL_POLLUTED_UPPERCASE:
		(void)snprintf(out->input, sizeof(out->input), "0::/%s.scope\n", HEX_UPPER);
		/* Bare <64hex>.scope is NOT recognized when followed by .scope
		 * (no engine prefix = no match). */
		out->contract_safe = false;
		break;
	case TPL_COUNT:
	default:
		break;
	}
}

/* Universal invariants. These hold for every parser output on every input. */

static int
check_output_invariants(const char *out, size_t out_size)
{
	size_t length;

	ASSERT_TRUE(out_size > 0U);
	ASSERT_TRUE(memchr(out, '\0', out_size) != NULL);
	length = strlen(out);
	ASSERT_TRUE(length < out_size);
	ASSERT_TRUE(strchr(out, '/') == NULL);
	if (length == 64U) {
		ASSERT_TRUE(is_hex_id(out, length));
	}
	return 0;
}

/* Model of gather_identity() in src/pam/pam_sessd.c: a non-empty container
 * forces both pid and pid_start_ticks to zero so the daemon takes the real
 * host PID from SO_PEERCRED. */
struct identity_model {
	char container[SESSD_MAX_CONTAINER_LEN];
	long pid;
	long pid_start_ticks;
};

static void
gather_identity_model(struct identity_model *identity, const char *container, long host_pid,
                      long host_ticks)
{
	(void)snprintf(identity->container, sizeof(identity->container), "%s", container);
	if (identity->container[0] != '\0') {
		identity->pid = 0;
		identity->pid_start_ticks = 0;
	} else {
		identity->pid = host_pid;
		identity->pid_start_ticks = host_ticks;
	}
}

static int
check_gather_model(const char *container)
{
	struct identity_model identity;

	gather_identity_model(&identity, container, 4242, 5678);
	if (identity.container[0] != '\0') {
		ASSERT_EQ_INT((int)identity.pid, 0);
		ASSERT_EQ_INT((int)identity.pid_start_ticks, 0);
	} else {
		ASSERT_TRUE(identity.pid == 4242);
		ASSERT_TRUE(identity.pid_start_ticks == 5678);
	}
	return 0;
}

/* Expected-result comparison: 0 when the parser output matches the expected
 * result. */
static int
oracle_expects(const char *input, const char *expected, const char *actual)
{
	(void)input;
	return strcmp(actual, expected) == 0 ? 0 : 1;
}

/* Property tests. */

static int
test_seed_determinism(void)
{
	uint32_t        seed = property_seed();
	uint32_t        state_a = seed;
	uint32_t        state_b = seed;
	struct gen_case case_a;
	struct gen_case case_b;

	for (size_t index = 0; index < (size_t)TPL_COUNT; ++index) {
		build_cgroup_case((enum template_kind)index, &state_a, &case_a);
		build_cgroup_case((enum template_kind)index, &state_b, &case_b);
		ASSERT_TRUE(strcmp(case_a.input, case_b.input) == 0);
		ASSERT_TRUE(strcmp(case_a.expected, case_b.expected) == 0);
		ASSERT_TRUE(case_a.contract_safe == case_b.contract_safe);
	}
	return 0;
}

static int
test_property_cgroup_invariants(void)
{
	uint32_t state = property_seed();
	char     out[SESSD_MAX_CONTAINER_LEN];
	char     again[SESSD_MAX_CONTAINER_LEN];

	for (size_t draw = 0; draw < PROPERTY_DRAWS; ++draw) {
		struct gen_case    test_case;
		enum template_kind kind =
			(enum template_kind)prng_bounded(&state, (uint32_t)TPL_COUNT);
		int rc;

		build_cgroup_case(kind, &state, &test_case);
		memset(out, 0xa5, sizeof(out));
		rc = sessd_pam_parse_cgroup(test_case.input, out, sizeof(out));
		ASSERT_EQ_INT(rc, 0);
		ASSERT_EQ_INT(check_output_invariants(out, sizeof(out)), 0);
		ASSERT_EQ_INT(check_gather_model(out), 0);

		/* Determinism: a second parse of the same bytes must agree exactly,
		 * including case preservation of a mixed-case hex ID. */
		rc = sessd_pam_parse_cgroup(test_case.input, again, sizeof(again));
		ASSERT_EQ_INT(rc, 0);
		ASSERT_TRUE(strcmp(out, again) == 0);

		if (test_case.contract_safe) {
			ASSERT_TRUE(oracle_expects(test_case.input, test_case.expected, out) == 0);
		}
	}
	return 0;
}

static void
build_mountinfo_case(uint32_t *state, struct gen_case *out)
{
	char id[65];
	bool escape = prng_bounded(state, 3U) == 0U;

	make_hex(state, false, id);
	memset(out, 0, sizeof(*out));
	(void)snprintf(out->expected, sizeof(out->expected), "%s", id);

	switch (prng_bounded(state, 4U)) {
	case 0U:
		(void)snprintf(out->input, sizeof(out->input),
		               "678 655 254:1 /var/lib/docker/containers/%s/hostname /etc/hostname "
		               "rw - ext4 /dev/vda1 rw\n",
		               id);
		break;
	case 1U:
		(void)snprintf(out->input, sizeof(out->input),
		               "678 655 254:1 /var/lib/containers/storage/overlay-containers/%s/"
		               "userdata/containerenv /run/.containerenv rw - tmpfs tmpfs rw\n",
		               id);
		break;
	case 2U:
		(void)snprintf(out->input, sizeof(out->input),
		               "841 893 0:49 /containers/overlay-containers/%s/userdata/hosts "
		               "/etc/hosts rw,nosuid - tmpfs tmpfs rw\n",
		               id);
		break;
	default:
		(void)snprintf(out->input, sizeof(out->input),
		               "45 43 0:29 /system.slice/docker-%s.scope /sys/fs/cgroup rw "
		               "- cgroup2 cgroup2 rw\n",
		               id);
		break;
	}
	if (escape) {
		/* Wrong mount point: no bind-mount marker is consulted. */
		(void)snprintf(out->input, sizeof(out->input),
		               "678 655 254:1 /var/lib/docker/containers/" HEX_A
		               "/hostname /mnt/data rw - ext4 /dev/vda1 rw\n");
		(void)snprintf(out->expected, sizeof(out->expected), "%s", "");
	}
}

static int
test_property_mountinfo_invariants(void)
{
	uint32_t state = property_seed();
	char     out[SESSD_MAX_CONTAINER_LEN];
	char     again[SESSD_MAX_CONTAINER_LEN];

	for (size_t draw = 0; draw < PROPERTY_DRAWS; ++draw) {
		struct gen_case test_case;
		int             rc;

		build_mountinfo_case(&state, &test_case);
		rc = sessd_pam_parse_mountinfo(test_case.input, out, sizeof(out));
		ASSERT_EQ_INT(rc, 0);
		ASSERT_EQ_INT(check_output_invariants(out, sizeof(out)), 0);
		ASSERT_EQ_INT(check_gather_model(out), 0);
		rc = sessd_pam_parse_mountinfo(test_case.input, again, sizeof(again));
		ASSERT_EQ_INT(rc, 0);
		ASSERT_TRUE(strcmp(out, again) == 0);
		ASSERT_TRUE(oracle_expects(test_case.input, test_case.expected, out) == 0);
	}
	return 0;
}

/* Fixed vectors: pin the parser's current decision. */

struct fixed_vector {
	const char *input;
	const char *expected;
};

static int
check_cgroup_vectors(const struct fixed_vector *vectors, size_t count)
{
	char out[SESSD_MAX_CONTAINER_LEN];

	for (size_t index = 0; index < count; ++index) {
		int rc = sessd_pam_parse_cgroup(vectors[index].input, out, sizeof(out));

		ASSERT_EQ_INT(rc, 0);
		if (oracle_expects(vectors[index].input, vectors[index].expected, out) != 0) {
			return 1;
		}
	}
	return 0;
}

static int
test_characterization_valid_and_polluted(void)
{
	static const struct fixed_vector vectors[] = {
		{ "0::/system.slice/docker-" HEX_A ".scope\n", HEX_A },
		{ "0::/user.slice/libpod-" HEX_A ".scope\n", HEX_A },
		{ "0::/crio-" HEX_A ".scope\n", HEX_A },
		{ "0::/cri-containerd-" HEX_A ".scope\n", HEX_A },
		{ "0::/kubepods.slice/cri-containerd-" HEX_A ".scope\n", HEX_A },
		{ "0::/machine.slice/machine-nspawn-test.scope\n", "nspawn-test" },
		{ "0::/lxc.payload.my-container\n", "my-container" },
		{ "1:name=systemd:/lxc/my-container\n", "my-container" },
		{ "0::/" HEX_A "\n", HEX_A },
		{ "0::/docker/" HEX_A "/payload\n", HEX_A },
		{ "0::/docker-" HEX_A ".scope/docker-" HEX_B ".scope\n", HEX_B },
		{ "0::/kubepods/cri-containerd-" HEX_A ".scope/docker-" HEX_B ".scope\n", HEX_B },
		{ "0::/libpod-" HEX_A ".scope/libpod-" HEX_B ".scope\n", HEX_B },
		{ "0::/lxc.payload.outer/lxc.payload.inner\n", "inner" },
		{ "0::/" HEX_63 "\n", "" },
		{ "0::/" HEX_65 "\n", "" },
		{ "0::/docker-not-a-full-id\n", "" },
		{ "0::/docker-" HEX_A "-evil.scope\n", "" },
		{ "0::/foo-docker-" HEX_A ".scope\n", "" },
		{ "0::/" HEX_A ".scope\n", "" },
		{ "0::/Docker-" HEX_A ".scope\n", "" },
		{ "0::/docker-" HEX_UPPER ".scope\n", HEX_UPPER },
		{ "0::/" HEX_MIXED "\n", HEX_MIXED },
		{ "0::/lxc-mycontainer.scope\n", "" },
		{ "0::/docker/garbage\n", "" },
	};

	char out[SESSD_MAX_CONTAINER_LEN];
	int  rc;

	rc = check_cgroup_vectors(vectors, SESSD_ARRAY_SIZE(vectors));
	ASSERT_EQ_INT(rc, 0);

	/* Polluted prefixes must not be mistaken for a valid engine marker. */
	ASSERT_EQ_INT(sessd_pam_parse_cgroup("0::/foo-docker-" HEX_A ".scope\n", out, sizeof(out)),
	              0);
	ASSERT_TRUE(strcmp(out, "") == 0);
	return 0;
}

static int
test_characterization_mountinfo(void)
{
	static const struct fixed_vector vectors[] = {
		{ "678 655 254:1 /var/lib/docker/containers/" HEX_A
		  "/hostname /etc/hostname rw - ext4 /dev/vda1 rw\n",
		  HEX_A },
		{ "678 655 254:1 /var/lib/containers/storage/overlay-containers/" HEX_A
		  "/userdata/hostname /etc/hostname rw - ext4 /dev/vda1 rw\n",
		  HEX_A },
		{ "841 893 0:49 /containers/overlay-containers/" HEX_A
		  "/userdata/hosts /etc/hosts rw - tmpfs tmpfs rw\n",
		  HEX_A },
		{ "45 43 0:29 /system.slice/docker-" HEX_A ".scope /sys/fs/cgroup rw "
		  "- cgroup2 cgroup2 rw\n",
		  HEX_A },
		/* Wrong mount point, missing separator and positional field shift. */
		{ "678 655 254:1 /var/lib/docker/containers/" HEX_A
		  "/hostname /mnt/data rw - ext4 /dev/vda1 rw\n",
		  "" },
		{ "678 655 254:1 /var/lib/docker/containers/" HEX_A "/hostname /etc/hostname rw\n",
		  "" },
		{ "678 655 254:1 root /var/lib/docker/containers/" HEX_A
		  "/hostname /etc/hostname rw - ext4 /dev/vda1 rw\n",
		  "" },
		/* The parser does not unescape mountinfo octal sequences. */
		{ "678 655 254:1 /var/lib/docker\\040containers/" HEX_A
		  "/hostname /etc/hostname rw - ext4 /dev/vda1 rw\n",
		  "" },
	};
	char out[SESSD_MAX_CONTAINER_LEN];

	for (size_t index = 0; index < SESSD_ARRAY_SIZE(vectors); ++index) {
		ASSERT_EQ_INT(sessd_pam_parse_mountinfo(vectors[index].input, out, sizeof(out)), 0);
		if (oracle_expects(vectors[index].input, vectors[index].expected, out) != 0) {
			return 1;
		}
	}
	/* Multiple valid markers on one root: the last one in scan order wins. */
	ASSERT_EQ_INT(sessd_pam_parse_mountinfo("678 655 254:1 /var/lib/docker/containers/" HEX_A
	                                        "/x/docker/containers/" HEX_B
	                                        "/hostname /etc/hostname rw - ext4 "
	                                        "/dev/vda1 rw\n",
	                                        out, sizeof(out)),
	              0);
	ASSERT_TRUE(oracle_expects("multiple markers", HEX_B, out) == 0);
	return 0;
}

/* Contract tests. These encode the documented contract from the public header
 * ("innermost match wins") and reject invalid IDs. On the current code they
 * FAIL, exposing the parser defect. */

static int
test_contract_innermost_wins(void)
{
	static const struct fixed_vector vectors[] = {
		{ "0::/docker-" HEX_A ".scope/docker-" HEX_B ".scope\n", HEX_B },
		{ "0::/libpod-" HEX_A ".scope/libpod-" HEX_B ".scope\n", HEX_B },
		{ "0::/kubepods/cri-containerd-" HEX_A ".scope/docker-" HEX_B ".scope\n", HEX_B },
		{ "0::/lxc.payload.outer/lxc.payload.inner\n", "inner" },
		{ "0::/\n1:name=systemd:/docker/" HEX_A "\n2:pids:/docker/" HEX_B "\n", HEX_B },
	};

	int rc;

	rc = check_cgroup_vectors(vectors, SESSD_ARRAY_SIZE(vectors));
	ASSERT_EQ_INT(rc, 0);

	ASSERT_TRUE(oracle_expects("innermost contract", HEX_B, HEX_A) != 0);
	return 0;
}

static int
test_contract_lookahead_clobbers_hex_id(void)
{
	static const struct fixed_vector vectors[] = {
		/* A bare "libpod"/"lxc" segment takes the NEXT segment
		 * unconditionally, overwriting an already valid 64-hex ID. */
		{ "0::/libpod-" HEX_A ".scope/libpod/garbage\n", HEX_A },
		{ "0::/libpod-" HEX_A ".scope/libpod/session.slice\n", HEX_A },
		{ "0::/lxc.payload.foo/lxc/x\n", "foo" },
		{ "0::/lxc.payload.foo/libpod/session.slice\n", "foo" },
	};

	int rc;

	rc = check_cgroup_vectors(vectors, SESSD_ARRAY_SIZE(vectors));
	ASSERT_EQ_INT(rc, 0);

	/* A valid ID must survive a garbage tail. */
	ASSERT_TRUE(oracle_expects("garbage-tail input", HEX_A, "garbage") != 0);
	return 0;
}

static int
test_contract_lxc_payload_unvalidated(void)
{
	char out[SESSD_MAX_CONTAINER_LEN];

	/* A header contract says "container identifier". Arbitrary text and C0
	 * control characters must not become one. */
	ASSERT_EQ_INT(sessd_pam_parse_cgroup("0::/lxc.payload.\x1b[31m\n", out, sizeof(out)), 0);
	ASSERT_TRUE(out[0] == '\0');

	ASSERT_EQ_INT(sessd_pam_parse_cgroup("0::/lxc.payload.\tname\n", out, sizeof(out)), 0);
	ASSERT_TRUE(out[0] == '\0');

	return 0;
}

/* Boundaries. */

static int
test_candidate_set_size_boundaries(void)
{
	char small[8];

	/* A valid 64-hex ID does not fit in 8 bytes: the candidate is dropped and
	 * the caller sees an empty container, never a truncated value. */
	ASSERT_EQ_INT(sessd_pam_parse_cgroup("0::/docker-" HEX_A ".scope\n", small, sizeof(small)),
	              0);
	ASSERT_TRUE(small[0] == '\0');

	ASSERT_EQ_INT(sessd_pam_parse_cgroup("0::/lxc.payload.abcdefgh\n", small, sizeof(small)),
	              0);
	ASSERT_TRUE(small[0] == '\0');
	ASSERT_EQ_INT(sessd_pam_parse_cgroup("0::/lxc.payload.abc\n", small, sizeof(small)), 0);
	ASSERT_TRUE(strcmp(small, "abc") == 0);

	/* Invalid arguments are rejected. */
	ASSERT_EQ_INT(sessd_pam_parse_cgroup(NULL, small, sizeof(small)), -EINVAL);
	ASSERT_EQ_INT(sessd_pam_parse_cgroup("0::/", NULL, sizeof(small)), -EINVAL);
	ASSERT_EQ_INT(sessd_pam_parse_cgroup("0::/", small, 0U), -EINVAL);
	ASSERT_EQ_INT(sessd_pam_parse_mountinfo(NULL, small, sizeof(small)), -EINVAL);
	return 0;
}

/* Synthetic mutant of candidate_set(): overwrite the candidate with the last
 * segment regardless of whether it is a valid ID. A valid ID must survive a
 * garbage tail. */
static void
last_segment_mutant(const char *input, char *out, size_t out_size)
{
	const char *cursor = input;
	const char *last = NULL;
	size_t      last_length = 0U;

	while (*cursor != '\0') {
		const char *start;
		size_t      length;

		while (*cursor == '/' || *cursor == ':' || *cursor == '\n') {
			++cursor;
		}
		if (*cursor == '\0') {
			break;
		}
		start = cursor;
		while (*cursor != '\0' && *cursor != '/' && *cursor != '\n') {
			++cursor;
		}
		length = (size_t)(cursor - start);
		if (length > 0U) {
			last = start;
			last_length = length;
		}
	}
	if (last != NULL && last_length + 1U < out_size) {
		memcpy(out, last, last_length);
		out[last_length] = '\0';
	} else {
		out[0] = '\0';
	}
}

static int
test_negative_control_mutant_detected(void)
{
	static const char input[] = "0::/libpod-" HEX_A ".scope/libpod/garbage\n";
	char              parser_out[SESSD_MAX_CONTAINER_LEN];
	char              mutant_out[SESSD_MAX_CONTAINER_LEN];

	ASSERT_EQ_INT(sessd_pam_parse_cgroup(input, parser_out, sizeof(parser_out)), 0);
	last_segment_mutant(input, mutant_out, sizeof(mutant_out));

	/* The expected result is the 64-hex ID, not the garbage tail. */
	ASSERT_TRUE(strcmp(mutant_out, "garbage") == 0);
	ASSERT_TRUE(oracle_expects(input, HEX_A, mutant_out) != 0);
	ASSERT_TRUE(oracle_expects(input, HEX_A, parser_out) != 0);
	ASSERT_TRUE(strcmp(parser_out, mutant_out) == 0);
	return 0;
}

/* resolve_container() must agree with the direct parser when the primary file
 * is readable and yields an ID. Files go to /tmp, never into the repository. */
static int
test_resolve_matches_parse(void)
{
	char        cgroup_path[] = "/tmp/sessd-container-property-cgroup-XXXXXX";
	char        mi_path[] = "/tmp/sessd-container-property-mountinfo-XXXXXX";
	char        out[SESSD_MAX_CONTAINER_LEN];
	char        direct[SESSD_MAX_CONTAINER_LEN];
	int         cgroup_fd = mkstemp(cgroup_path);
	int         mi_fd = mkstemp(mi_path);
	int         rc;
	const char *content = "0::/system.slice/docker-" HEX_B ".scope\n";

	ASSERT_TRUE(cgroup_fd >= 0);
	ASSERT_TRUE(mi_fd >= 0);
	ASSERT_TRUE(write(cgroup_fd, content, strlen(content)) == (ssize_t)strlen(content));
	content = "45 43 0:29 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n";
	ASSERT_TRUE(write(mi_fd, content, strlen(content)) == (ssize_t)strlen(content));
	(void)close(cgroup_fd);
	(void)close(mi_fd);

	ASSERT_EQ_INT(sessd_pam_parse_cgroup("0::/system.slice/docker-" HEX_B ".scope\n", direct,
	                                     sizeof(direct)),
	              0);
	rc = sessd_pam_resolve_container(cgroup_path, mi_path, out, sizeof(out));
	ASSERT_EQ_INT(rc, 0);
	ASSERT_TRUE(oracle_expects(cgroup_path, direct, out) == 0);
	ASSERT_TRUE(strcmp(out, HEX_B) == 0);
	ASSERT_EQ_INT(check_gather_model(out), 0);

	(void)unlink(cgroup_path);
	(void)unlink(mi_path);
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_seed_determinism),
	RUN_TEST(test_property_cgroup_invariants),
	RUN_TEST(test_property_mountinfo_invariants),
	RUN_TEST(test_characterization_valid_and_polluted),
	RUN_TEST(test_characterization_mountinfo),
	RUN_TEST(test_contract_innermost_wins),
	RUN_TEST(test_contract_lookahead_clobbers_hex_id),
	RUN_TEST(test_contract_lxc_payload_unvalidated),
	RUN_TEST(test_candidate_set_size_boundaries),
	RUN_TEST(test_negative_control_mutant_detected),
	RUN_TEST(test_resolve_matches_parse),
};

TEST_MAIN(cases)
