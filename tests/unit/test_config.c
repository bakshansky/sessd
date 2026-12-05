/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <errno.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include "sessd/common.h"
#include "sessd/config.h"

static int
write_config_file(char *path, const char *content)
{
	FILE *file;
	int   fd;

	fd = mkstemp(path);
	if (fd < 0) {
		return -errno;
	}
	file = fdopen(fd, "w");
	if (file == NULL) {
		int rc = -errno;

		(void)close(fd);
		return rc;
	}
	if (fputs(content, file) == EOF) {
		(void)fclose(file);
		(void)unlink(path);
		return -EIO;
	}
	if (fclose(file) != 0) {
		(void)unlink(path);
		return -EIO;
	}
	return 0;
}

static int
write_long_config(char *path, size_t length)
{
	FILE  *file;
	size_t index;
	int    fd;

	fd = mkstemp(path);
	if (fd < 0) {
		return -errno;
	}
	file = fdopen(fd, "w");
	if (file == NULL) {
		int rc = -errno;

		(void)close(fd);
		return rc;
	}
	if (fputs("[general]\ndb_path = ", file) == EOF) {
		(void)fclose(file);
		(void)unlink(path);
		return -EIO;
	}
	for (index = 0; index < length; ++index) {
		if (fputc('a', file) == EOF) {
			(void)fclose(file);
			(void)unlink(path);
			return -EIO;
		}
	}
	if (fputs("\n", file) == EOF || fclose(file) != 0) {
		(void)unlink(path);
		return -EIO;
	}
	return 0;
}

static int
write_long_value(char *path, const char *section, const char *key, size_t length)
{
	FILE  *file;
	size_t index;
	int    fd;

	fd = mkstemp(path);
	if (fd < 0) {
		return -errno;
	}
	file = fdopen(fd, "w");
	if (file == NULL) {
		int rc = -errno;

		(void)close(fd);
		return rc;
	}
	if (fprintf(file, "[%s]\n%s = ", section, key) < 0) {
		(void)fclose(file);
		(void)unlink(path);
		return -EIO;
	}
	for (index = 0; index < length; ++index) {
		if (fputc('a', file) == EOF) {
			(void)fclose(file);
			(void)unlink(path);
			return -EIO;
		}
	}
	if (fputs("\n", file) == EOF || fclose(file) != 0) {
		(void)unlink(path);
		return -EIO;
	}
	return 0;
}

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

/* An embedded NUL must be rejected instead of silently parsing a
 * truncated prefix of the line. */
static int
test_nul_byte_rejected(void)
{
	static const char   content[] = "[general]\ndb_path = /tmp/ok\0db_path = /tmp/hidden\n";
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-nul-XXXXXX";
	int                 rc;

	ASSERT_EQ_INT(write_config_bytes(path, content, sizeof(content) - 1U), 0);
	rc = sessd_config_load(path, &config);
	ASSERT_EQ_INT(rc, -EINVAL);
	ASSERT_EQ_INT((int)config.error_code, (int)CONFIG_ERR_INVALID_SYNTAX);
	ASSERT_TRUE(config.error_line == 2U);
	ASSERT_TRUE(config.loaded_file == false);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

/* A NUL in the very first line must also be rejected. */
static int
test_nul_byte_first_line_rejected(void)
{
	static const char   content[] = "[general]\0db_path = /tmp/hidden\n";
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-nul-first-XXXXXX";
	int                 rc;

	ASSERT_EQ_INT(write_config_bytes(path, content, sizeof(content) - 1U), 0);
	rc = sessd_config_load(path, &config);
	ASSERT_EQ_INT(rc, -EINVAL);
	ASSERT_EQ_INT((int)config.error_code, (int)CONFIG_ERR_INVALID_SYNTAX);
	ASSERT_TRUE(config.error_line == 1U);
	ASSERT_TRUE(config.loaded_file == false);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

/* A trailing NUL on the last line is still an embedded NUL. */
static int
test_nul_byte_last_line_rejected(void)
{
	static const char   content[] = "[general]\ndb_path = /tmp/ok\n\0";
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-nul-last-XXXXXX";
	int                 rc;

	ASSERT_EQ_INT(write_config_bytes(path, content, sizeof(content) - 1U), 0);
	rc = sessd_config_load(path, &config);
	ASSERT_EQ_INT(rc, -EINVAL);
	ASSERT_EQ_INT((int)config.error_code, (int)CONFIG_ERR_INVALID_SYNTAX);
	ASSERT_TRUE(config.loaded_file == false);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

/* A failed fopen() is not required to set errno; a zero errno must
 * still map to -EIO rather than a spurious success. */
static int
test_fopen_error_with_zero_errno(void)
{
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-noent-XXXXXX";
	char                nested[sizeof(path) + 16U];
	int                 fd;

	fd = mkstemp(path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(close(fd), 0);
	(void)snprintf(nested, sizeof(nested), "%s/no-such-file", path);
	ASSERT_EQ_INT(unlink(path), 0);

	errno = 0;
	ASSERT_EQ_INT(sessd_config_load(nested, &config), -ENOENT);
	ASSERT_EQ_INT(config.error_code, CONFIG_ERR_IO);
	ASSERT_TRUE(config.loaded_file == false);
	return 0;
}

static int
test_defaults_without_file(void)
{
	struct sessd_config config;

	ASSERT_EQ_INT(sessd_config_load(NULL, &config), 0);
	ASSERT_TRUE(strcmp(config.db_path, SESSD_CONFIG_DEFAULT_DB_PATH) == 0);
	ASSERT_TRUE(strcmp(config.socket_path, SESSD_CONFIG_DEFAULT_SOCKET_PATH) == 0);
	ASSERT_EQ_INT(config.log_level, SESSD_CONFIG_DEFAULT_LOG_LEVEL);
	ASSERT_EQ_INT((int)config.prune_after_days, (int)SESSD_CONFIG_DEFAULT_PRUNE_AFTER_DAYS);
	ASSERT_EQ_INT(config.live_state, SESSD_LIVE_STATE_AUTO);
	ASSERT_TRUE(config.shadow_wtmp == false);
	ASSERT_TRUE(config.shadow_btmp == false);
	ASSERT_TRUE(strcmp(config.shadow_wtmp_path, SESSD_CONFIG_DEFAULT_WTMP_PATH) == 0);
	ASSERT_TRUE(strcmp(config.shadow_btmp_path, SESSD_CONFIG_DEFAULT_BTMP_PATH) == 0);
	ASSERT_EQ_INT((int)config.ignored_keys, 0);
	ASSERT_TRUE(config.loaded_file == false);
	return 0;
}

static int
test_empty_general_section(void)
{
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-empty-XXXXXX";

	ASSERT_EQ_INT(write_config_file(path, "[general]\n"), 0);
	ASSERT_EQ_INT(sessd_config_load(path, &config), 0);
	ASSERT_TRUE(strcmp(config.db_path, SESSD_CONFIG_DEFAULT_DB_PATH) == 0);
	ASSERT_TRUE(config.loaded_file);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_all_keys(void)
{
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-all-XXXXXX";

	ASSERT_EQ_INT(write_config_file(path, "[general]\n"
	                                      "db_path = /tmp/a.db\n"
	                                      "socket_path = /tmp/a.sock\n"
	                                      "log_level = DEBUG\n"),
	              0);
	ASSERT_EQ_INT(sessd_config_load(path, &config), 0);
	ASSERT_TRUE(strcmp(config.db_path, "/tmp/a.db") == 0);
	ASSERT_TRUE(strcmp(config.socket_path, "/tmp/a.sock") == 0);
	ASSERT_EQ_INT(config.log_level, LOG_DEBUG);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_live_state_values(void)
{
	struct sessd_config config;
	char                disabled[] = "/tmp/sessd-config-live-a-XXXXXX";
	char                enabled[] = "/tmp/sessd-config-live-b-XXXXXX";
	char                automatic[] = "/tmp/sessd-config-live-c-XXXXXX";
	char                invalid[] = "/tmp/sessd-config-live-d-XXXXXX";

	ASSERT_EQ_INT(write_config_file(disabled, "[general]\nlive_state = disabled\n"), 0);
	ASSERT_EQ_INT(sessd_config_load(disabled, &config), 0);
	ASSERT_EQ_INT(config.live_state, SESSD_LIVE_STATE_STANDALONE);
	ASSERT_EQ_INT(unlink(disabled), 0);

	ASSERT_EQ_INT(write_config_file(enabled, "[general]\nlive_state = enabled\n"), 0);
	ASSERT_EQ_INT(sessd_config_load(enabled, &config), 0);
	ASSERT_EQ_INT(config.live_state, SESSD_LIVE_STATE_SYSTEMD);
	ASSERT_EQ_INT(unlink(enabled), 0);

	ASSERT_EQ_INT(write_config_file(automatic, "[general]\nlive_state = auto\n"), 0);
	ASSERT_EQ_INT(sessd_config_load(automatic, &config), 0);
	ASSERT_EQ_INT(config.live_state, SESSD_LIVE_STATE_AUTO);
	ASSERT_EQ_INT(unlink(automatic), 0);

	ASSERT_EQ_INT(write_config_file(invalid, "[general]\nlive_state = nope\n"), 0);
	ASSERT_EQ_INT(sessd_config_load(invalid, &config), -EINVAL);
	ASSERT_EQ_INT(config.error_code, CONFIG_ERR_INVALID_VALUE);
	ASSERT_EQ_INT(unlink(invalid), 0);
	return 0;
}

static int
test_prune_after_days(void)
{
	char                valid[] = "/tmp/sessd-config-prune-XXXXXX";
	char                zero[] = "/tmp/sessd-config-prune-zero-XXXXXX";
	char                large[] = "/tmp/sessd-config-prune-large-XXXXXX";
	struct sessd_config config;

	ASSERT_EQ_INT(write_config_file(valid, "[general]\nprune_after_days = 30\n"), 0);
	ASSERT_EQ_INT(sessd_config_load(valid, &config), 0);
	ASSERT_EQ_INT((int)config.prune_after_days, 30);
	(void)unlink(valid);

	ASSERT_EQ_INT(write_config_file(zero, "[general]\nprune_after_days = 0\n"), 0);
	ASSERT_EQ_INT(sessd_config_load(zero, &config), -EINVAL);
	ASSERT_EQ_INT(config.error_code, CONFIG_ERR_INVALID_VALUE);
	(void)unlink(zero);

	ASSERT_EQ_INT(write_config_file(large, "[general]\nprune_after_days = 36501\n"), 0);
	ASSERT_EQ_INT(sessd_config_load(large, &config), -EINVAL);
	(void)unlink(large);
	return 0;
}

static int
test_shadow_values(void)
{
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-shadow-XXXXXX";
	char                invalid[] = "/tmp/sessd-config-shadow-bad-XXXXXX";
	char                defaults[] = "/tmp/sessd-config-shadow-defaults-XXXXXX";

	ASSERT_EQ_INT(write_config_file(path, "[shadow]\n"
	                                      "wtmp = yes\n"
	                                      "btmp = true\n"
	                                      "wtmp_path = /tmp/wtmp\n"
	                                      "btmp_path = /tmp/btmp\n"),
	              0);
	ASSERT_EQ_INT(sessd_config_load(path, &config), 0);
	ASSERT_TRUE(config.shadow_wtmp);
	ASSERT_TRUE(config.shadow_btmp);
	ASSERT_TRUE(strcmp(config.shadow_wtmp_path, "/tmp/wtmp") == 0);
	ASSERT_TRUE(strcmp(config.shadow_btmp_path, "/tmp/btmp") == 0);
	ASSERT_EQ_INT(unlink(path), 0);

	ASSERT_EQ_INT(write_config_file(defaults, "[shadow]\nwtmp = true\n"), 0);
	ASSERT_EQ_INT(sessd_config_load(defaults, &config), 0);
	ASSERT_TRUE(config.shadow_wtmp);
	ASSERT_TRUE(strcmp(config.shadow_wtmp_path, SESSD_CONFIG_DEFAULT_WTMP_PATH) == 0);
	ASSERT_TRUE(strcmp(config.shadow_btmp_path, SESSD_CONFIG_DEFAULT_BTMP_PATH) == 0);
	ASSERT_EQ_INT(unlink(defaults), 0);

	ASSERT_EQ_INT(write_config_file(invalid, "[shadow]\nwtmp = maybe\n"), 0);
	ASSERT_EQ_INT(sessd_config_load(invalid, &config), -EINVAL);
	ASSERT_EQ_INT(config.error_code, CONFIG_ERR_INVALID_VALUE);
	ASSERT_EQ_INT(unlink(invalid), 0);
	return 0;
}

static int
test_missing_file_fails(void)
{
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-missing-XXXXXX";
	int                 fd;

	fd = mkstemp(path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(close(fd), 0);
	ASSERT_EQ_INT(unlink(path), 0);

	ASSERT_EQ_INT(sessd_config_load(path, &config), -ENOENT);
	ASSERT_EQ_INT(config.error_code, CONFIG_ERR_IO);
	return 0;
}

static int
test_unknown_keys_warn_and_continue(void)
{
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-unknown-XXXXXX";

	ASSERT_EQ_INT(write_config_file(path, "[general]\n"
	                                      "unknown_key = value\n"
	                                      "db = value\n"
	                                      "db_path_extra = value\n"
	                                      "[systemd]\n"
	                                      "mode = auto\n"),
	              0);
	ASSERT_EQ_INT(sessd_config_load(path, &config), 0);
	ASSERT_EQ_INT((int)config.ignored_keys, 4);
	ASSERT_TRUE(strcmp(config.db_path, SESSD_CONFIG_DEFAULT_DB_PATH) == 0);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_invalid_log_level_fails(void)
{
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-badlevel-XXXXXX";

	ASSERT_EQ_INT(write_config_file(path, "[general]\nlog_level = bogus\n"), 0);
	ASSERT_EQ_INT(sessd_config_load(path, &config), -EINVAL);
	ASSERT_EQ_INT(config.error_code, CONFIG_ERR_INVALID_LOG_LEVEL);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_path_too_long_fails(void)
{
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-long-XXXXXX";

	ASSERT_EQ_INT(write_long_config(path, SESSD_MAX_PATH_LEN), 0);
	ASSERT_EQ_INT(sessd_config_load(path, &config), -EINVAL);
	ASSERT_EQ_INT(config.error_code, CONFIG_ERR_PATH_TOO_LONG);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_duplicate_key_last_wins(void)
{
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-duplicate-XXXXXX";

	ASSERT_EQ_INT(write_config_file(path, "[general]\n"
	                                      "db_path = /tmp/first.db\n"
	                                      "db_path = /tmp/second.db\n"),
	              0);
	ASSERT_EQ_INT(sessd_config_load(path, &config), 0);
	ASSERT_TRUE(strcmp(config.db_path, "/tmp/second.db") == 0);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_relative_path_and_comments(void)
{
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-relative-XXXXXX";

	ASSERT_EQ_INT(write_config_file(path, "# comment\n"
	                                      "[general]\n"
	                                      "  db_path = relative.db  \n"),
	              0);
	ASSERT_EQ_INT(sessd_config_load(path, &config), 0);
	ASSERT_TRUE(strcmp(config.db_path, "relative.db") == 0);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_malformed_and_empty_values_fail(void)
{
	struct sessd_config config;
	char                malformed_path[] = "/tmp/sessd-config-malformed-XXXXXX";
	char                empty_path[] = "/tmp/sessd-config-empty-value-XXXXXX";

	ASSERT_EQ_INT(write_config_file(malformed_path, "[general]\nnot-a-key-value\n"), 0);
	ASSERT_EQ_INT(sessd_config_load(malformed_path, &config), -EINVAL);
	ASSERT_EQ_INT(config.error_code, CONFIG_ERR_INVALID_SYNTAX);
	ASSERT_EQ_INT(unlink(malformed_path), 0);

	ASSERT_EQ_INT(write_config_file(empty_path, "[general]\ndb_path =\n"), 0);
	ASSERT_EQ_INT(sessd_config_load(empty_path, &config), -EINVAL);
	ASSERT_EQ_INT(config.error_code, CONFIG_ERR_INVALID_VALUE);
	ASSERT_EQ_INT(unlink(empty_path), 0);
	return 0;
}

static int
test_invalid_arguments(void)
{
	struct sessd_config config;
	char                path[SESSD_MAX_PATH_LEN + 1U];
	size_t              index;

	ASSERT_EQ_INT(sessd_config_load(NULL, NULL), -EINVAL);
	for (index = 0; index < SESSD_MAX_PATH_LEN; ++index) {
		path[index] = 'a';
	}
	path[SESSD_MAX_PATH_LEN] = '\0';
	ASSERT_EQ_INT(sessd_config_load(path, &config), -ENAMETOOLONG);
	ASSERT_EQ_INT(config.error_code, CONFIG_ERR_PATH_TOO_LONG);
	ASSERT_TRUE(strcmp(sessd_config_error_string(CONFIG_ERR_IO),
	                   "cannot read configuration file") == 0);
	return 0;
}

static int
test_overlong_line_fails(void)
{
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-overlong-XXXXXX";

	ASSERT_EQ_INT(write_long_config(path, SESSD_CONFIG_MAX_LINE_LEN), 0);
	ASSERT_EQ_INT(sessd_config_load(path, &config), -EINVAL);
	ASSERT_EQ_INT(config.error_code, CONFIG_ERR_INVALID_VALUE);
	ASSERT_EQ_INT((int)config.error_line, 2);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_log_level_warn(void)
{
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-warn-XXXXXX";

	ASSERT_EQ_INT(write_config_file(path, "[general]\nlog_level = warn\n"), 0);
	ASSERT_EQ_INT(sessd_config_load(path, &config), 0);
	ASSERT_EQ_INT(config.log_level, LOG_WARNING);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_unknown_shadow_key(void)
{
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-shadow-unknown-XXXXXX";

	ASSERT_EQ_INT(write_config_file(path, "[shadow]\nunknown_key = value\n"), 0);
	ASSERT_EQ_INT(sessd_config_load(path, &config), 0);
	ASSERT_EQ_INT((int)config.ignored_keys, 1);
	ASSERT_TRUE(config.shadow_wtmp == false);
	ASSERT_TRUE(config.shadow_btmp == false);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_all_error_strings(void)
{
	static const struct {
		enum config_error_code code;
		const char            *text;
	} cases[] = {
		{ CONFIG_OK, "no configuration error" },
		{ CONFIG_ERR_IO, "cannot read configuration file" },
		{ CONFIG_ERR_INVALID_SYNTAX, "invalid configuration syntax" },
		{ CONFIG_ERR_INVALID_VALUE, "invalid configuration value" },
		{ CONFIG_ERR_INVALID_LOG_LEVEL, "invalid log level" },
		{ CONFIG_ERR_PATH_TOO_LONG, "configuration path is too long" },
		// NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange): deliberately exercises the default branch.
		{ (enum config_error_code)999, "unknown configuration error" },
	};

	for (size_t index = 0; index < SESSD_ARRAY_SIZE(cases); ++index) {
		const char *text = sessd_config_error_string(cases[index].code);

		ASSERT_TRUE(text != NULL);
		ASSERT_TRUE(strcmp(text, cases[index].text) == 0);
	}
	return 0;
}

static int
test_boolean_spellings(void)
{
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-bool-XXXXXX";

	ASSERT_EQ_INT(write_config_file(path, "[shadow]\nwtmp = 1\nbtmp = 0\n"), 0);
	ASSERT_EQ_INT(sessd_config_load(path, &config), 0);
	ASSERT_TRUE(config.shadow_wtmp);
	ASSERT_TRUE(!config.shadow_btmp);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_socket_path_too_long(void)
{
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-socket-long-XXXXXX";

	ASSERT_EQ_INT(write_long_value(path, "general", "socket_path", SESSD_MAX_PATH_LEN), 0);
	ASSERT_EQ_INT(sessd_config_load(path, &config), -EINVAL);
	ASSERT_EQ_INT(config.error_code, CONFIG_ERR_PATH_TOO_LONG);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_shadow_path_too_long(void)
{
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-shadow-long-XXXXXX";

	ASSERT_EQ_INT(write_long_value(path, "shadow", "wtmp_path", SESSD_MAX_PATH_LEN), 0);
	ASSERT_EQ_INT(sessd_config_load(path, &config), -EINVAL);
	ASSERT_EQ_INT(config.error_code, CONFIG_ERR_PATH_TOO_LONG);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_empty_key_fails(void)
{
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-empty-key-XXXXXX";

	ASSERT_EQ_INT(write_config_file(path, "[general]\n = value\n"), 0);
	ASSERT_EQ_INT(sessd_config_load(path, &config), -EINVAL);
	ASSERT_EQ_INT(config.error_code, CONFIG_ERR_INVALID_VALUE);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_section_too_long(void)
{
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-section-long-XXXXXX";
	char                section[SESSD_CONFIG_MAX_SECTION_LEN + 1U];
	char                content[SESSD_CONFIG_MAX_SECTION_LEN + 4U];

	memset(section, 'a', SESSD_CONFIG_MAX_SECTION_LEN);
	section[SESSD_CONFIG_MAX_SECTION_LEN] = '\0';
	(void)snprintf(content, sizeof(content), "[%s]\n", section);
	ASSERT_EQ_INT(write_config_file(path, content), 0);
	ASSERT_EQ_INT(sessd_config_load(path, &config), -EINVAL);
	ASSERT_EQ_INT(config.error_code, CONFIG_ERR_INVALID_VALUE);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_whitespace_dimensions(void)
{
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-ws-XXXXXX";

	ASSERT_EQ_INT(write_config_file(path, "\v[general]\f\n\tlog_level\v=\fdebug\r\n"), 0);
	ASSERT_EQ_INT(sessd_config_load(path, &config), 0);
	ASSERT_EQ_INT(config.log_level, LOG_DEBUG);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_boolean_false_word(void)
{
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-bool-word-XXXXXX";

	ASSERT_EQ_INT(write_config_file(path, "[shadow]\nbtmp = no\n"), 0);
	ASSERT_EQ_INT(sessd_config_load(path, &config), 0);
	ASSERT_TRUE(!config.shadow_btmp);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_prune_non_numeric(void)
{
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-prune-text-XXXXXX";

	ASSERT_EQ_INT(write_config_file(path, "[general]\nprune_after_days = nope\n"), 0);
	ASSERT_EQ_INT(sessd_config_load(path, &config), -EINVAL);
	ASSERT_EQ_INT(config.error_code, CONFIG_ERR_INVALID_VALUE);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_shadow_btmp_path_too_long(void)
{
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-shadow-btmp-long-XXXXXX";

	ASSERT_EQ_INT(write_long_value(path, "shadow", "btmp_path", SESSD_MAX_PATH_LEN), 0);
	ASSERT_EQ_INT(sessd_config_load(path, &config), -EINVAL);
	ASSERT_EQ_INT(config.error_code, CONFIG_ERR_PATH_TOO_LONG);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_malformed_section(void)
{
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-bad-section-XXXXXX";

	ASSERT_EQ_INT(write_config_file(path, "[general\n"), 0);
	ASSERT_EQ_INT(sessd_config_load(path, &config), -EINVAL);
	ASSERT_EQ_INT(config.error_code, CONFIG_ERR_INVALID_SYNTAX);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_prune_overflow_and_trailing(void)
{
	struct sessd_config config;
	char                overflow[] = "/tmp/sessd-config-prune-overflow-XXXXXX";
	char                trailing[] = "/tmp/sessd-config-prune-trailing-XXXXXX";

	ASSERT_EQ_INT(write_config_file(overflow,
	                                "[general]\nprune_after_days = 999999999999999999999999\n"),
	              0);
	ASSERT_EQ_INT(sessd_config_load(overflow, &config), -EINVAL);
	ASSERT_EQ_INT(config.error_code, CONFIG_ERR_INVALID_VALUE);
	ASSERT_EQ_INT(unlink(overflow), 0);

	ASSERT_EQ_INT(write_config_file(trailing, "[general]\nprune_after_days = 30days\n"), 0);
	ASSERT_EQ_INT(sessd_config_load(trailing, &config), -EINVAL);
	ASSERT_EQ_INT(config.error_code, CONFIG_ERR_INVALID_VALUE);
	ASSERT_EQ_INT(unlink(trailing), 0);
	return 0;
}

static int
test_max_length_comment_line(void)
{
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-max-comment-XXXXXX";
	char                content[SESSD_CONFIG_MAX_LINE_LEN + 2U];
	size_t              index;

	content[0] = '#';
	for (index = 1U; index < SESSD_CONFIG_MAX_LINE_LEN - 1U; ++index) {
		content[index] = 'a';
	}
	content[SESSD_CONFIG_MAX_LINE_LEN - 1U] = '\n';
	content[SESSD_CONFIG_MAX_LINE_LEN] = '\0';

	ASSERT_EQ_INT(write_config_file(path, content), 0);
	ASSERT_EQ_INT(sessd_config_load(path, &config), 0);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_single_bracket_section(void)
{
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-single-bracket-XXXXXX";

	ASSERT_EQ_INT(write_config_file(path, "[\n"), 0);
	ASSERT_EQ_INT(sessd_config_load(path, &config), -EINVAL);
	ASSERT_EQ_INT(config.error_code, CONFIG_ERR_INVALID_SYNTAX);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_empty_section_rejected(void)
{
	struct sessd_config config;
	char                empty[] = "/tmp/sessd-config-empty-section-XXXXXX";
	char                spaces[] = "/tmp/sessd-config-spaces-section-XXXXXX";

	ASSERT_EQ_INT(write_config_file(empty, "[]\n"), 0);
	ASSERT_EQ_INT(sessd_config_load(empty, &config), -EINVAL);
	ASSERT_EQ_INT(config.error_code, CONFIG_ERR_INVALID_SYNTAX);
	ASSERT_TRUE(!config.loaded_file);
	ASSERT_EQ_INT(unlink(empty), 0);

	ASSERT_EQ_INT(write_config_file(spaces, "[   ]\n"), 0);
	ASSERT_EQ_INT(sessd_config_load(spaces, &config), -EINVAL);
	ASSERT_EQ_INT(config.error_code, CONFIG_ERR_INVALID_SYNTAX);
	ASSERT_TRUE(!config.loaded_file);
	ASSERT_EQ_INT(unlink(spaces), 0);
	return 0;
}

static int
test_loaded_file_cleared_on_parse_error(void)
{
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-loaded-file-XXXXXX";

	ASSERT_EQ_INT(write_config_file(path, "[general]\nnot-a-key-value\n"), 0);
	ASSERT_EQ_INT(sessd_config_load(path, &config), -EINVAL);
	ASSERT_EQ_INT(config.error_code, CONFIG_ERR_INVALID_SYNTAX);
	ASSERT_TRUE(!config.loaded_file);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static int
test_locale_independent_keys(void)
{
	static const char   content[] = "[GENERAL]\nLOG_LEVEL = INFO\n[SHADOW]\nWTMP = TRUE\n";
	struct sessd_config config;
	char                path[] = "/tmp/sessd-config-locale-XXXXXX";
	char                saved[128] = "C";
	const char         *current = setlocale(LC_ALL, NULL);
	int                 rc;

	if (current != NULL) {
		(void)snprintf(saved, sizeof(saved), "%s", current);
	}
	/* Test against the infamous Turjish 'I' trap (try both spellings, because
	 * Linux distros couldn't even agree on how to spell "UTF-8") */
	if (setlocale(LC_ALL, "tr_TR.UTF-8") == NULL) {
		(void)setlocale(LC_ALL, "tr_TR.utf8");
	}
	ASSERT_EQ_INT(write_config_file(path, content), 0);
	rc = sessd_config_load(path, &config);
	(void)setlocale(LC_ALL, saved);
	ASSERT_EQ_INT(rc, 0);
	ASSERT_EQ_INT(config.log_level, LOG_INFO);
	ASSERT_TRUE(config.shadow_wtmp);
	ASSERT_EQ_INT(unlink(path), 0);
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_defaults_without_file),
	RUN_TEST(test_empty_general_section),
	RUN_TEST(test_all_keys),
	RUN_TEST(test_live_state_values),
	RUN_TEST(test_prune_after_days),
	RUN_TEST(test_shadow_values),
	RUN_TEST(test_missing_file_fails),
	RUN_TEST(test_unknown_keys_warn_and_continue),
	RUN_TEST(test_invalid_log_level_fails),
	RUN_TEST(test_log_level_warn),
	RUN_TEST(test_unknown_shadow_key),
	RUN_TEST(test_all_error_strings),
	RUN_TEST(test_boolean_spellings),
	RUN_TEST(test_socket_path_too_long),
	RUN_TEST(test_shadow_path_too_long),
	RUN_TEST(test_empty_key_fails),
	RUN_TEST(test_section_too_long),
	RUN_TEST(test_whitespace_dimensions),
	RUN_TEST(test_boolean_false_word),
	RUN_TEST(test_prune_non_numeric),
	RUN_TEST(test_prune_overflow_and_trailing),
	RUN_TEST(test_max_length_comment_line),
	RUN_TEST(test_single_bracket_section),
	RUN_TEST(test_empty_section_rejected),
	RUN_TEST(test_loaded_file_cleared_on_parse_error),
	RUN_TEST(test_locale_independent_keys),
	RUN_TEST(test_shadow_btmp_path_too_long),
	RUN_TEST(test_malformed_section),
	RUN_TEST(test_path_too_long_fails),
	RUN_TEST(test_overlong_line_fails),
	RUN_TEST(test_duplicate_key_last_wins),
	RUN_TEST(test_relative_path_and_comments),
	RUN_TEST(test_malformed_and_empty_values_fail),
	RUN_TEST(test_invalid_arguments),
	RUN_TEST(test_nul_byte_rejected),
	RUN_TEST(test_nul_byte_first_line_rejected),
	RUN_TEST(test_nul_byte_last_line_rejected),
	RUN_TEST(test_fopen_error_with_zero_errno),
};

TEST_MAIN(cases)
