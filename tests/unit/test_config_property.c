/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include "sessd/common.h"
#include "sessd/config.h"

/*
 * Generative/contract tests for the INI config parser. Every case drives the
 * public sessd_config_load() entry point only; the temporary files are created
 * with the same write_config_bytes() pattern as tests/unit/test_config.c.
 *
 * The domain below is seed-deterministic (xorshift64*, the same generator shape
 * as prop.h) so a failing iteration is replayable from its seed. Nothing here
 * touches the daemon, the database, or any other translation unit.
 */

struct cfg_rng {
	uint64_t state;
};

static void
cfg_rng_init(struct cfg_rng *rng, uint64_t seed)
{
	rng->state = seed == 0U ? UINT64_C(0x9e3779b97f4a7c15) : seed;
}

static uint64_t
cfg_rng_u64(struct cfg_rng *rng)
{
	uint64_t value = rng->state;

	value ^= value >> 12U;
	value ^= value << 25U;
	value ^= value >> 27U;
	rng->state = value;
	return value * UINT64_C(2685821657736338717);
}

static uint32_t
cfg_rng_u32(struct cfg_rng *rng)
{
	return (uint32_t)(cfg_rng_u64(rng) >> 32U);
}

/* Inclusive range. Callers only use small spans, so the narrowing is safe. */
static uint32_t
cfg_rng_range(struct cfg_rng *rng, uint32_t low, uint32_t high)
{
	if (high <= low) {
		return low;
	}
	return low + (uint32_t)(cfg_rng_u32(rng) % (high - low + 1U));
}

static const struct cfg_level {
	const char *name;
	int         level;
} cfg_levels[] = {
	{ "error", LOG_ERR },
	{ "warn", LOG_WARNING },
	{ "info", LOG_INFO },
	{ "debug", LOG_DEBUG },
};

static const struct cfg_state {
	const char                *name;
	enum sessd_live_state_mode mode;
} cfg_states[] = {
	{ "auto", SESSD_LIVE_STATE_AUTO },
	{ "enabled", SESSD_LIVE_STATE_SYSTEMD },
	{ "disabled", SESSD_LIVE_STATE_STANDALONE },
};

static const struct cfg_bool {
	const char *name;
	bool        value;
} cfg_bools[] = {
	{ "true", true },   { "yes", true }, { "1", true },
	{ "false", false }, { "no", false }, { "0", false },
};

static const struct {
	const char *section;
	const char *key_prefix;
} cfg_path_keys[] = {
	{ "general", "db_path = " },
	{ "general", "socket_path = " },
	{ "shadow", "wtmp_path = " },
	{ "shadow", "btmp_path = " },
};

/* Mirrors write_config_bytes() from test_config.c: a fixed-length write so an
 * embedded NUL is preserved byte-for-byte on disk. */
static int
write_config_bytes(char *path, const char *bytes, size_t length)
{
	FILE *file;
	int   fd;

	fd = mkstemp(path);
	if (fd < 0) {
		return -errno;
	}
	file = fdopen(fd, "wb");
	if (file == NULL) {
		int rc = -errno;

		(void)close(fd);
		return rc;
	}
	if (fwrite(bytes, 1U, length, file) != length || fclose(file) != 0) {
		(void)unlink(path);
		return -EIO;
	}
	return 0;
}

static int
load_bytes(const void *bytes, size_t length, struct sessd_config *out)
{
	char path[] = "/tmp/sessd-config-prop-bin-XXXXXX";
	int  rc;

	rc = write_config_bytes(path, (const char *)bytes, length);
	if (rc != 0) {
		return rc;
	}
	rc = sessd_config_load(path, out);
	(void)unlink(path);
	return rc;
}

static int
load_text(const char *text, struct sessd_config *out)
{
	return load_bytes(text, strlen(text), out);
}

/* Nine persisted value fields: the four path buffers, log level, retention,
 * live state and the two boolean writer flags. */
static bool
config_values_equal(const struct sessd_config *left, const struct sessd_config *right)
{
	return strcmp(left->db_path, right->db_path) == 0 &&
	       strcmp(left->socket_path, right->socket_path) == 0 &&
	       left->log_level == right->log_level &&
	       left->prune_after_days == right->prune_after_days &&
	       left->live_state == right->live_state && left->shadow_wtmp == right->shadow_wtmp &&
	       left->shadow_btmp == right->shadow_btmp &&
	       strcmp(left->shadow_wtmp_path, right->shadow_wtmp_path) == 0 &&
	       strcmp(left->shadow_btmp_path, right->shadow_btmp_path) == 0;
}

static bool
config_persisted_equal(const struct sessd_config *left, const struct sessd_config *right)
{
	return config_values_equal(left, right) && left->ignored_keys == right->ignored_keys;
}

static bool
config_all_but_loaded_equal(const struct sessd_config *left, const struct sessd_config *right)
{
	return config_persisted_equal(left, right) && left->error_line == right->error_line &&
	       left->error_code == right->error_code;
}

static bool
config_full_equal(const struct sessd_config *left, const struct sessd_config *right)
{
	return config_all_but_loaded_equal(left, right) && left->loaded_file == right->loaded_file;
}

static int
fail_here(const char *file, int line, const char *detail)
{
	harness_write_failure(file, line, detail);
	return 1;
}

/*
 * T1 - NUL-sentinel differential.
 *
 * A NUL inside the fixed fgets() line buffer must be reported as an embedded
 * NUL (INVALID_SYNTAX) with defaults intact, never as a silently truncated
 * prefix. The exact 8192-byte, newline-free layout is the 8192-byte boundary case:
 * fgets() writes its own terminator inside the sentinel scan window, which is
 * what distinguishes "bad NUL" from a legitimately short line.
 */
static int
check_nul_sentinel(size_t nul_position, size_t expected_line)
{
	static const char   prefix[] = "[general]\n";
	static const char   pair[] = "db_path=/tmp/ok";
	unsigned char       buffer[SESSD_CONFIG_MAX_LINE_LEN];
	struct sessd_config config;
	int                 rc;

	memset(buffer, '\x01', sizeof(buffer));
	memcpy(buffer, prefix, sizeof(prefix) - 1U);
	memcpy(buffer + sizeof(prefix) - 1U, pair, sizeof(pair) - 1U);
	buffer[nul_position] = '\x00';

	rc = load_bytes(buffer, sizeof(buffer), &config);
	ASSERT_EQ_INT(rc, -EINVAL);
	ASSERT_EQ_INT((int)config.error_code, (int)CONFIG_ERR_INVALID_SYNTAX);
	ASSERT_EQ_INT((int)config.error_line, (int)expected_line);
	ASSERT_TRUE(config.loaded_file == false);
	ASSERT_TRUE(strcmp(config.db_path, SESSD_CONFIG_DEFAULT_DB_PATH) == 0);
	ASSERT_EQ_INT((int)config.ignored_keys, 0);
	return 0;
}

static int
test_t1_nul_sentinel_differential(void)
{
	/* NUL immediately after "db_path=/tmp/ok" (offset 25), then 0x01
	 * padding to exactly SESSD_CONFIG_MAX_LINE_LEN bytes, no trailing LF. */
	ASSERT_EQ_INT(check_nul_sentinel(25U, 2U), 0);
	ASSERT_EQ_INT(check_nul_sentinel(1U, 1U), 0);  /* inside "[general]" */
	ASSERT_EQ_INT(check_nul_sentinel(15U, 2U), 0); /* inside the key/value */
	ASSERT_EQ_INT(check_nul_sentinel(100U, 2U), 0);
	return 0;
}

/* Append a printf-style fragment with an explicit capacity, refusing to run
 * past the buffer instead of truncating silently. */
static int
append_fragment(char *buffer, size_t size, size_t *offset, const char *format, ...)
{
	va_list arguments;
	int     written;

	va_start(arguments, format);
	written = vsnprintf(buffer + *offset, size - *offset, format, arguments);
	va_end(arguments);
	if (written < 0 || (size_t)written >= size - *offset) {
		return -1;
	}
	*offset += (size_t)written;
	return 0;
}

/* Randomly uppercase a token to exercise the parser's case-insensitive keys,
 * section names and value spellings without changing the path payloads. */
static void
maybe_upper(struct cfg_rng *rng, char *destination, size_t size, const char *source)
{
	bool   upper = (cfg_rng_u32(rng) & 1U) != 0U;
	size_t index = 0;

	while (source[index] != '\0' && index + 1U < size) {
		char character = source[index];

		if (upper && character >= 'a' && character <= 'z') {
			character = (char)(character - (char)('a' - 'A'));
		}
		destination[index] = character;
		++index;
	}
	destination[index] = '\0';
}

static void
domain_fill_path(struct cfg_rng *rng, char *destination, size_t size)
{
	static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz0123456789/";
	uint32_t          length = cfg_rng_range(rng, 1U, 4095U);
	uint32_t          index;

	(void)size;
	destination[0] = '/';
	for (index = 1U; index < length; ++index) {
		destination[index] = alphabet[cfg_rng_u32(rng) % (sizeof(alphabet) - 1U)];
	}
	destination[length] = '\0';
}

struct domain_plan {
	struct sessd_config expected;
	uint32_t            level_index;
	uint32_t            state_index;
	uint32_t            wtmp_index;
	uint32_t            btmp_index;
};

static void
domain_make(struct cfg_rng *rng, struct domain_plan *plan)
{
	memset(&plan->expected, 0, sizeof(plan->expected));
	domain_fill_path(rng, plan->expected.db_path, sizeof(plan->expected.db_path));
	domain_fill_path(rng, plan->expected.socket_path, sizeof(plan->expected.socket_path));
	domain_fill_path(rng, plan->expected.shadow_wtmp_path,
	                 sizeof(plan->expected.shadow_wtmp_path));
	domain_fill_path(rng, plan->expected.shadow_btmp_path,
	                 sizeof(plan->expected.shadow_btmp_path));

	plan->level_index = (uint32_t)(cfg_rng_u32(rng) % SESSD_ARRAY_SIZE(cfg_levels));
	plan->expected.log_level = cfg_levels[plan->level_index].level;

	plan->expected.prune_after_days = cfg_rng_range(rng, 1U, 36500U);

	plan->state_index = (uint32_t)(cfg_rng_u32(rng) % SESSD_ARRAY_SIZE(cfg_states));
	plan->expected.live_state = cfg_states[plan->state_index].mode;

	plan->wtmp_index = (uint32_t)(cfg_rng_u32(rng) % SESSD_ARRAY_SIZE(cfg_bools));
	plan->expected.shadow_wtmp = cfg_bools[plan->wtmp_index].value;
	plan->btmp_index = (uint32_t)(cfg_rng_u32(rng) % SESSD_ARRAY_SIZE(cfg_bools));
	plan->expected.shadow_btmp = cfg_bools[plan->btmp_index].value;
}

static bool
domain_serialize(struct cfg_rng *rng, const struct domain_plan *plan, char *buffer, size_t size)
{
	size_t offset = 0;
	char   token[64];

	buffer[0] = '\0';
#define APPEND(...)                                                                                \
	do {                                                                                       \
		if (append_fragment(buffer, size, &offset, __VA_ARGS__) != 0) {                    \
			return false;                                                              \
		}                                                                                  \
	} while (0)

	maybe_upper(rng, token, sizeof(token), "general");
	APPEND("[%s]\n", token);

	maybe_upper(rng, token, sizeof(token), "db_path");
	APPEND("%s = %s\n", token, plan->expected.db_path);
	maybe_upper(rng, token, sizeof(token), "socket_path");
	APPEND("%s = %s\n", token, plan->expected.socket_path);
	maybe_upper(rng, token, sizeof(token), "log_level");
	APPEND("%s = %s\n", token, cfg_levels[plan->level_index].name);
	maybe_upper(rng, token, sizeof(token), "prune_after_days");
	APPEND("%s = %u\n", token, plan->expected.prune_after_days);
	maybe_upper(rng, token, sizeof(token), "live_state");
	APPEND("%s = %s\n", token, cfg_states[plan->state_index].name);

	maybe_upper(rng, token, sizeof(token), "shadow");
	APPEND("[%s]\n", token);
	maybe_upper(rng, token, sizeof(token), "wtmp");
	APPEND("%s = %s\n", token, cfg_bools[plan->wtmp_index].name);
	maybe_upper(rng, token, sizeof(token), "btmp");
	APPEND("%s = %s\n", token, cfg_bools[plan->btmp_index].name);
	maybe_upper(rng, token, sizeof(token), "wtmp_path");
	APPEND("%s = %s\n", token, plan->expected.shadow_wtmp_path);
	maybe_upper(rng, token, sizeof(token), "btmp_path");
	APPEND("%s = %s\n", token, plan->expected.shadow_btmp_path);

#undef APPEND
	return true;
}

/*
 * T2 - serialize -> load round-trip.
 *
 * Ten domain dimensions (four paths, log level, retention days, live state,
 * two booleans, and the ignored_keys==0 invariant) drawn from a PRNG, 1000
 * iterations. Serializing with randomized key/value case also checks that the
 * case-insensitive comparison does not perturb the resolved values.
 */
static int
test_t2_serialize_load_roundtrip(void)
{
	const size_t        buffer_size = 4U * SESSD_MAX_PATH_LEN + 1024U;
	struct cfg_rng      rng;
	struct domain_plan  plan;
	struct sessd_config loaded;
	char               *content;
	char                detail[128];
	size_t              iteration;

	content = malloc(buffer_size);
	ASSERT_TRUE(content != NULL);
	cfg_rng_init(&rng, UINT64_C(0x9e3779b97f4a7c15));

	for (iteration = 0; iteration < 1000U; ++iteration) {
		char path[] = "/tmp/sessd-config-prop-rt-XXXXXX";
		int  rc;

		domain_make(&rng, &plan);
		if (!domain_serialize(&rng, &plan, content, buffer_size)) {
			return fail_here(__FILE__, __LINE__, "T2: serialization overflow");
		}
		if (write_config_bytes(path, content, strlen(content)) != 0) {
			return fail_here(__FILE__, __LINE__, "T2: cannot write file");
		}
		rc = sessd_config_load(path, &loaded);
		(void)unlink(path);

		if (rc != 0) {
			(void)snprintf(detail, sizeof(detail), "T2 iteration %zu: load rc=%d",
			               iteration, rc);
			return fail_here(__FILE__, __LINE__, detail);
		}
		if (!config_values_equal(&loaded, &plan.expected)) {
			(void)snprintf(detail, sizeof(detail), "T2 iteration %zu: value mismatch",
			               iteration);
			return fail_here(__FILE__, __LINE__, detail);
		}
		if (loaded.ignored_keys != 0U || !loaded.loaded_file ||
		    loaded.error_code != CONFIG_OK || loaded.error_line != 0U) {
			(void)snprintf(detail, sizeof(detail),
			               "T2 iteration %zu: metadata mismatch", iteration);
			return fail_here(__FILE__, __LINE__, detail);
		}
	}
	free(content);
	return 0;
}

/*
 * T3 - unknown-key metamorphism: appending unknown keys must not change any
 * resolved value, and must raise ignored_keys by exactly one per unknown key
 * line (section headers and comments do not count).
 */
static int
test_t3_unknown_key_metamorphism(void)
{
	static const char        base[] = "[general]\n"
					  "db_path = /tmp/base.db\n"
					  "socket_path = /tmp/base.sock\n"
					  "log_level = warn\n"
					  "prune_after_days = 100\n"
					  "live_state = enabled\n"
					  "[shadow]\n"
					  "wtmp = true\n"
					  "btmp = false\n"
					  "wtmp_path = /tmp/base.wtmp\n"
					  "btmp_path = /tmp/base.btmp\n";
	static const char *const sections[] = { "general", "shadow", "misc", "another_section" };
	static const size_t      unknown_count = 8U;
	struct cfg_rng           rng;
	struct sessd_config      plain, extended;
	char                     content[2048];
	char                     detail[128];
	size_t                   iteration;

	cfg_rng_init(&rng, UINT64_C(0xdeadcafe12345678));
	for (iteration = 0; iteration < 64U; ++iteration) {
		size_t offset = strlen(base);
		size_t index;
		int    rc;

		memcpy(content, base, offset);
		content[offset] = '\0';

		for (index = 0; index < unknown_count; ++index) {
			const char *section =
				sections[cfg_rng_u32(&rng) % SESSD_ARRAY_SIZE(sections)];

			if (append_fragment(content, sizeof(content), &offset, "[%s]\n", section) !=
			            0 ||
			    append_fragment(content, sizeof(content), &offset,
			                    "zz_unknown_%u_%u = opaque\n", (unsigned int)index,
			                    (unsigned int)(cfg_rng_u32(&rng) % 1000U)) != 0) {
				return fail_here(__FILE__, __LINE__, "T3: buffer overflow");
			}
		}

		if (load_text(base, &plain) != 0 || load_text(content, &extended) != 0) {
			return fail_here(__FILE__, __LINE__, "T3: load failed");
		}
		rc = 0;
		if (!config_values_equal(&plain, &extended) || plain.ignored_keys != 0U ||
		    extended.ignored_keys != unknown_count || plain.error_code != CONFIG_OK ||
		    extended.error_code != CONFIG_OK || plain.error_line != extended.error_line ||
		    !extended.loaded_file) {
			rc = 1;
		}
		/* The metamorphic invariant must hold on every randomized round. */
		ASSERT_EQ_INT(rc, 0);
		if (rc != 0) {
			(void)snprintf(
				detail, sizeof(detail),
				"T3 iteration %zu: values differ or ignored_keys=%zu (want %zu)",
				iteration, extended.ignored_keys, unknown_count);
			return fail_here(__FILE__, __LINE__, detail);
		}
	}
	return 0;
}

/*
 * T4 - defaults completeness: inputs that assign no key must produce exactly
 * the struct returned by load(NULL), except for loaded_file (true for a file).
 */
static int
test_t4_defaults_completeness(void)
{
	static const char *const cases[] = {
		"",
		"# only a comment\n# and another\n",
		"[general]\r\n# crlf comment\r\n\r\n[shadow]\r\n",
		"[general]\n[shadow]\n[another_empty_section]\n\n# tail\n",
	};
	struct sessd_config defaults, loaded;
	size_t              index;

	ASSERT_EQ_INT(sessd_config_load(NULL, &defaults), 0);
	for (index = 0U; index < SESSD_ARRAY_SIZE(cases); ++index) {
		if (load_text(cases[index], &loaded) != 0) {
			return fail_here(__FILE__, __LINE__, "T4: load failed");
		}
		if (!config_all_but_loaded_equal(&loaded, &defaults) || !loaded.loaded_file) {
			return fail_here(__FILE__, __LINE__, "T4: not equal to defaults");
		}
	}
	return 0;
}

static const char *
cfg_path_field(const struct sessd_config *config, size_t key_index)
{
	switch (key_index) {
	case 0:
		return config->db_path;
	case 1:
		return config->socket_path;
	case 2:
		return config->shadow_wtmp_path;
	default:
		return config->shadow_btmp_path;
	}
}

/* term: 0 = trailing LF, 1 = no terminator, 2 = embedded NUL plus data. */
static void
build_path_case(char *buffer, size_t size, size_t *length, size_t key_index, size_t value_length,
                int term)
{
	size_t offset = 0;
	size_t index;

	offset += (size_t)snprintf(buffer + offset, size - offset, "[%s]\n%s",
	                           cfg_path_keys[key_index].section,
	                           cfg_path_keys[key_index].key_prefix);
	for (index = 0U; index < value_length; ++index) {
		buffer[offset++] = 'a';
	}
	if (term == 0) {
		buffer[offset++] = '\n';
	} else if (term == 2) {
		buffer[offset++] = '\0';
		for (index = 0U; index < 16U; ++index) {
			buffer[offset++] = 'b';
		}
		buffer[offset++] = '\n';
	}
	buffer[offset] = '\0';
	*length = offset;
}

/*
 * T5 - path boundaries: L in {1, 4095, 4096, 8180, 8181, 8192} crossed with
 * the four path keys and {LF, none, embedded NUL}. Values up to 4095 round-trip
 * exactly; longer values are rejected with defaults intact; any embedded NUL
 * is rejected and leaves the field at its default.
 */
static int
test_t5_path_boundaries(void)
{
	static const size_t lengths[] = { 1U, 4095U, 4096U, 8180U, 8181U, 8192U };
	const size_t        buffer_size = 4U * SESSD_MAX_PATH_LEN + 1024U;
	struct sessd_config defaults, loaded;
	char               *content;
	char                expected[SESSD_MAX_PATH_LEN];
	char                detail[160];
	size_t              key_index, length_index;
	int                 term;

	content = malloc(buffer_size);
	ASSERT_TRUE(content != NULL);
	ASSERT_EQ_INT(sessd_config_load(NULL, &defaults), 0);

	for (key_index = 0U; key_index < SESSD_ARRAY_SIZE(cfg_path_keys); ++key_index) {
		for (length_index = 0U; length_index < SESSD_ARRAY_SIZE(lengths); ++length_index) {
			for (term = 0; term < 3; ++term) {
				size_t value_length = lengths[length_index];
				size_t length;
				int    rc;

				build_path_case(content, buffer_size, &length, key_index,
				                value_length, term);
				rc = load_bytes(content, length, &loaded);
				(void)snprintf(detail, sizeof(detail),
				               "T5 key=%zu L=%zu term=%d rc=%d", key_index,
				               value_length, term, rc);

				if (term == 2) {
					if (rc != -EINVAL || loaded.loaded_file ||
					    loaded.error_code == CONFIG_OK ||
					    strcmp(cfg_path_field(&loaded, key_index),
					           cfg_path_field(&defaults, key_index)) != 0) {
						return fail_here(__FILE__, __LINE__, detail);
					}
				} else if (value_length <= 4095U) {
					memset(expected, 'a', value_length);
					expected[value_length] = '\0';
					if (rc != 0 || !loaded.loaded_file ||
					    loaded.ignored_keys != 0U ||
					    strcmp(cfg_path_field(&loaded, key_index), expected) !=
					            0) {
						return fail_here(__FILE__, __LINE__, detail);
					}
				} else {
					if (rc != -EINVAL || loaded.loaded_file ||
					    strcmp(cfg_path_field(&loaded, key_index),
					           cfg_path_field(&defaults, key_index)) != 0) {
						return fail_here(__FILE__, __LINE__, detail);
					}
					/* 4096 is still within the line buffer, so it reaches
					 * the value-length check and is PATH_TOO_LONG. */
					if (value_length == 4096U &&
					    loaded.error_code != CONFIG_ERR_PATH_TOO_LONG) {
						return fail_here(__FILE__, __LINE__, detail);
					}
				}
			}
		}
	}
	free(content);
	return 0;
}

/* T6a - CRLF line endings resolve identically to LF. */
static int
test_t6_lf_crlf_equivalence(void)
{
	static const char   lf[] = "# lead\n[general]\n\ndb_path = /tmp/c.db\n"
				   "# mid\nlog_level = WARN\n[shadow]\nwtmp = yes\n";
	char                crlf[256];
	struct sessd_config lf_config, crlf_config;
	size_t              input, output = 0U;

	for (input = 0U; lf[input] != '\0'; ++input) {
		if (lf[input] == '\n') {
			crlf[output++] = '\r';
		}
		crlf[output++] = lf[input];
	}
	crlf[output] = '\0';

	ASSERT_EQ_INT(load_text(lf, &lf_config), 0);
	ASSERT_EQ_INT(load_text(crlf, &crlf_config), 0);
	ASSERT_TRUE(config_full_equal(&lf_config, &crlf_config));
	return 0;
}

/* T6b - permutations of independent keys in one section are equivalent. */
static int
test_t6_permutation_invariance(void)
{
	static const char *const lines[] = {
		"db_path = /tmp/perm.db", "socket_path = /tmp/perm.sock", "log_level = debug",
		"prune_after_days = 42",  "live_state = enabled",
	};
	struct cfg_rng      rng;
	struct sessd_config base_config, shuffled_config;
	char                base[512], shuffled[512];
	size_t              order[SESSD_ARRAY_SIZE(lines)];
	size_t              permutation, index, other, offset;

	cfg_rng_init(&rng, UINT64_C(0x1234abcd5678ef90));
	offset = (size_t)snprintf(base, sizeof(base), "[general]\n");
	for (index = 0U; index < SESSD_ARRAY_SIZE(lines); ++index) {
		offset += (size_t)snprintf(base + offset, sizeof(base) - offset, "%s\n",
		                           lines[index]);
	}
	ASSERT_EQ_INT(load_text(base, &base_config), 0);

	for (permutation = 0U; permutation < 16U; ++permutation) {
		for (index = 0U; index < SESSD_ARRAY_SIZE(order); ++index) {
			order[index] = index;
		}
		for (index = SESSD_ARRAY_SIZE(order); index > 1U; --index) {
			other = (size_t)(cfg_rng_u32(&rng) % (uint32_t)index);
			{
				size_t swap = order[index - 1U];

				order[index - 1U] = order[other];
				order[other] = swap;
			}
		}
		offset = (size_t)snprintf(shuffled, sizeof(shuffled), "[general]\n");
		for (index = 0U; index < SESSD_ARRAY_SIZE(order); ++index) {
			offset += (size_t)snprintf(shuffled + offset, sizeof(shuffled) - offset,
			                           "%s\n", lines[order[index]]);
		}
		ASSERT_EQ_INT(load_text(shuffled, &shuffled_config), 0);
		ASSERT_TRUE(config_full_equal(&base_config, &shuffled_config));
	}
	return 0;
}

/* T6c - duplicate keys resolve to the last occurrence. */
static int
test_t6_duplicate_last_wins(void)
{
	static const char   text[] = "[general]\n"
				     "db_path = /tmp/first.db\n"
				     "log_level = error\n"
				     "db_path = /tmp/second.db\n"
				     "log_level = debug\n"
				     "prune_after_days = 1\n"
				     "prune_after_days = 999\n";
	struct sessd_config config;

	ASSERT_EQ_INT(load_text(text, &config), 0);
	ASSERT_TRUE(strcmp(config.db_path, "/tmp/second.db") == 0);
	ASSERT_EQ_INT(config.log_level, LOG_DEBUG);
	ASSERT_EQ_INT((int)config.prune_after_days, 999);
	ASSERT_EQ_INT((int)config.ignored_keys, 0);
	return 0;
}

/* T6d - error_line counts prefixed comment/blank lines with a fixed delta. */
static int
test_t6_error_line_delta(void)
{
	static const size_t prefixes[] = { 0U, 1U, 3U, 7U };
	struct sessd_config config;
	char                text[256];
	size_t              case_index, line, offset;

	for (case_index = 0U; case_index < SESSD_ARRAY_SIZE(prefixes); ++case_index) {
		offset = 0U;
		for (line = 0U; line < prefixes[case_index]; ++line) {
			offset += (size_t)snprintf(text + offset, sizeof(text) - offset,
			                           "# prefix\n");
		}
		offset += (size_t)snprintf(text + offset, sizeof(text) - offset,
		                           "[general]\nnot-a-key\n");

		ASSERT_EQ_INT(load_text(text, &config), -EINVAL);
		ASSERT_EQ_INT((int)config.error_code, (int)CONFIG_ERR_INVALID_SYNTAX);
		ASSERT_EQ_INT((int)config.error_line, (int)(2U + prefixes[case_index]));
		ASSERT_TRUE(config.loaded_file == false);
	}
	return 0;
}

/*
 * T7 - struct reuse atomicity: load(A) -> load(B) -> load(B-broken) -> load(A).
 *
 * sessd_config_load() starts by zeroing and re-defaulting out, so no value
 * from the previous load(A) may survive a later load. The parser applies keys
 * in one pass and stops at the first error, so a broken B' may leave the prefix
 * of B it already applied; the contract checked here is that nothing A-only
 * leaks through and that error_line/error_code/loaded_file describe B', not A.
 * A final load(A) must reproduce the first snapshot exactly.
 */
static int
test_t7_struct_reuse_atomicity(void)
{
	static const char   a_text[] = "[general]\n"
				       "db_path = /tmp/A.db\n"
				       "socket_path = /tmp/A.sock\n"
				       "log_level = debug\n"
				       "prune_after_days = 11\n"
				       "live_state = enabled\n"
				       "[shadow]\n"
				       "wtmp = true\n"
				       "btmp = true\n"
				       "wtmp_path = /tmp/A.wtmp\n"
				       "btmp_path = /tmp/A.btmp\n";
	static const char   b_text[] = "[general]\n"
				       "db_path = /tmp/B.db\n"
				       "socket_path = /tmp/B.sock\n"
				       "log_level = error\n"
				       "prune_after_days = 22\n"
				       "live_state = disabled\n"
				       "[shadow]\n"
				       "wtmp = false\n"
				       "btmp = false\n"
				       "wtmp_path = /tmp/B.wtmp\n"
				       "btmp_path = /tmp/B.btmp\n";
	static const char   b_bad_text[] = "[general]\n"
					   "db_path = /tmp/B.db\n"
					   "log_level = error\n"
					   "not-a-key\n";
	struct sessd_config config, a_snapshot, defaults;

	ASSERT_EQ_INT(sessd_config_load(NULL, &defaults), 0);

	ASSERT_EQ_INT(load_text(a_text, &config), 0);
	a_snapshot = config;

	ASSERT_EQ_INT(load_text(b_text, &config), 0);
	ASSERT_TRUE(strcmp(config.db_path, "/tmp/B.db") == 0);

	ASSERT_EQ_INT(load_text(b_bad_text, &config), -EINVAL);
	ASSERT_EQ_INT((int)config.error_code, (int)CONFIG_ERR_INVALID_SYNTAX);
	ASSERT_EQ_INT((int)config.error_line, 4);
	ASSERT_TRUE(config.loaded_file == false);
	/* No A-only value survives the failed load: the first two lines of B'
	 * overwrote db_path/log_level, and every other field was reset to the
	 * default (prune_after_days and live_state are no longer A's values). */
	ASSERT_TRUE(strcmp(config.db_path, "/tmp/B.db") == 0);
	ASSERT_EQ_INT(config.log_level, LOG_ERR);
	ASSERT_EQ_INT((int)config.prune_after_days, (int)SESSD_CONFIG_DEFAULT_PRUNE_AFTER_DAYS);
	ASSERT_EQ_INT(config.live_state, defaults.live_state);
	ASSERT_TRUE(strcmp(config.socket_path, defaults.socket_path) == 0);
	ASSERT_TRUE(strcmp(config.shadow_wtmp_path, defaults.shadow_wtmp_path) == 0);
	ASSERT_TRUE(strcmp(config.shadow_btmp_path, defaults.shadow_btmp_path) == 0);
	ASSERT_TRUE(config.shadow_wtmp == defaults.shadow_wtmp);
	ASSERT_TRUE(config.shadow_btmp == defaults.shadow_btmp);

	ASSERT_EQ_INT(load_text(a_text, &config), 0);
	ASSERT_TRUE(config_full_equal(&config, &a_snapshot));
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_t1_nul_sentinel_differential), RUN_TEST(test_t2_serialize_load_roundtrip),
	RUN_TEST(test_t3_unknown_key_metamorphism),  RUN_TEST(test_t4_defaults_completeness),
	RUN_TEST(test_t5_path_boundaries),           RUN_TEST(test_t6_lf_crlf_equivalence),
	RUN_TEST(test_t6_permutation_invariance),    RUN_TEST(test_t6_duplicate_last_wins),
	RUN_TEST(test_t6_error_line_delta),          RUN_TEST(test_t7_struct_reuse_atomicity),
};

TEST_MAIN(cases)
