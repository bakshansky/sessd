/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "sessd/config.h"

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "sessd/common.h"
#include "sessd/util_string.h"

/**
 * is_space_char() - recognize the six ASCII whitespace characters.
 *
 * isspace() consults a locale table and is undefined for a plain char whose
 * value is negative; the parser assume config lines are ASCII, so an explicit
 * check keeps the hot loop free of locale state.
 */
static bool
is_space_char(char character)
{
	return character == ' ' || character == '\t' || character == '\n' || character == '\r' ||
	       character == '\v' || character == '\f';
}

/**
 * ascii_lower() - ASCII-only lowercase mapping without locale tables.
 *
 * Bit 5 is set exactly for 'A'..'Z', so OR-ing it in lowercases only ASCII
 * uppercase letters. The comparisons are combined with & so the mapping has
 * no locale dependency and no per-character branch.
 */
/* Why bit-math instead of tolower()? Because tr_TR.UTF-8 exists,
 * and debugging why 'I' didn't match 'i' is not on my bucket list. */
static unsigned char
ascii_lower(unsigned char character)
{
	/* Fun fact: (c | 0x20) leaves '0' alone (0x30 | 0x20 == 0x30, pure luck),
	 * lulling you into confidence right before turning '_' into DEL (0x7F). */
	unsigned int above_a = (unsigned int)(character >= 'A');
	unsigned int below_z = (unsigned int)(character <= 'Z');

	return (unsigned char)(character | ((above_a & below_z) << 5U));
}

/**
 * sessd_strcasecmp() - locale-independent ASCII case-insensitive compare.
 *
 * Config keys and values are ASCII. strcasecmp() follows LC_CTYPE, where (for
 * example) Turkish maps 'I' to a dotless 'i' and rejects "INFO" as "info".
 */
static int
sessd_strcasecmp(const char *left, const char *right)
{
	const unsigned char *a = (const unsigned char *)left;
	const unsigned char *b = (const unsigned char *)right;

	while (*a != '\0' && *b != '\0') {
		unsigned char lower_a = ascii_lower(*a);
		unsigned char lower_b = ascii_lower(*b);

		if (lower_a != lower_b) {
			return lower_a < lower_b ? -1 : 1;
		}
		a += 1;
		b += 1;
	}
	if (*a == *b) {
		return 0;
	}
	return *a == '\0' ? -1 : 1;
}

/**
 * trim() - strip leading/trailing whitespace without allocating.
 *
 * The config parser runs this for every line; modifying the line buffer in
 * place keeps parsing allocation-free and lets the caller keep using the
 * returned interior pointer until the next read.
 */
static char *
trim(char *text)
{
	char *end;

	while (is_space_char(*text)) {
		text += 1;
	}
	end = text + strlen(text);
	while (end > text && is_space_char(end[-1])) {
		end -= 1;
	}
	*end = '\0';
	return text;
}

/**
 * parse_log_level() - map a case-insensitive level name to syslog priority.
 *
 * Accepted spellings are deliberately short (error/warn/info/debug), matching
 * what sessd.conf documents, so a full syslog name such as "warning" fails
 * instead of being quietly guessed at.
 */
static int
parse_log_level(const char *value, int *level)
{
	if (sessd_strcasecmp(value, "error") == 0) {
		*level = LOG_ERR;
	} else if (sessd_strcasecmp(value, "warn") == 0) {
		*level = LOG_WARNING;
	} else if (sessd_strcasecmp(value, "info") == 0) {
		*level = LOG_INFO;
	} else if (sessd_strcasecmp(value, "debug") == 0) {
		*level = LOG_DEBUG;
	} else {
		return CONFIG_ERR_INVALID_LOG_LEVEL;
	}
	return CONFIG_OK;
}

/**
 * set_defaults() - fill every field before any file content is read.
 *
 * A short config file that only sets one key must still leave the others at
 * their documented values; doing this once here avoids a half-initialized
 * config reaching the daemon when a key is absent.
 */
static void
set_defaults(struct sessd_config *config)
{
	(void)sessd_strlcpy(config->db_path, sizeof(config->db_path), SESSD_CONFIG_DEFAULT_DB_PATH);
	(void)sessd_strlcpy(config->socket_path, sizeof(config->socket_path),
	                    SESSD_CONFIG_DEFAULT_SOCKET_PATH);
	config->log_level = SESSD_CONFIG_DEFAULT_LOG_LEVEL;
	config->prune_after_days = SESSD_CONFIG_DEFAULT_PRUNE_AFTER_DAYS;
	config->live_state = SESSD_LIVE_STATE_AUTO;
	config->shadow_wtmp = false;
	config->shadow_btmp = false;
	(void)sessd_strlcpy(config->shadow_wtmp_path, sizeof(config->shadow_wtmp_path),
	                    SESSD_CONFIG_DEFAULT_WTMP_PATH);
	(void)sessd_strlcpy(config->shadow_btmp_path, sizeof(config->shadow_btmp_path),
	                    SESSD_CONFIG_DEFAULT_BTMP_PATH);
}

/**
 * parse_bool() - accept only the boolean spellings documented in the man page.
 *
 * Being strict turns a typo such as "ture" into a startup error instead of a
 * silently disabled writer.
 */
static int
parse_bool(const char *value, bool *out)
{
	if (sessd_strcasecmp(value, "true") == 0 || sessd_strcasecmp(value, "yes") == 0 ||
	    strcmp(value, "1") == 0) {
		*out = true;
		return CONFIG_OK;
	}
	if (sessd_strcasecmp(value, "false") == 0 || sessd_strcasecmp(value, "no") == 0 ||
	    strcmp(value, "0") == 0) {
		*out = false;
		return CONFIG_OK;
	}
	return CONFIG_ERR_INVALID_VALUE;
}

/**
 * apply_key() - apply one general-section key.
 *
 * Unknown keys are counted as ignored instead of failing startup, so a newer
 * config file keeps working on an older binary; main logs the warning once
 * logging is up, because the config parser itself has no logger yet.
 */
static int
apply_key(struct sessd_config *config, const char *key, const char *value)
{
	if (sessd_strcasecmp(key, "db_path") == 0) {
		return sessd_strlcpy(config->db_path, sizeof(config->db_path), value) == 0
			       ? CONFIG_OK
			       : CONFIG_ERR_PATH_TOO_LONG;
	}
	if (sessd_strcasecmp(key, "socket_path") == 0) {
		return sessd_strlcpy(config->socket_path, sizeof(config->socket_path), value) == 0
			       ? CONFIG_OK
			       : CONFIG_ERR_PATH_TOO_LONG;
	}
	if (sessd_strcasecmp(key, "log_level") == 0) {
		return parse_log_level(value, &config->log_level);
	}
	if (sessd_strcasecmp(key, "prune_after_days") == 0) {
		char         *end = NULL;
		unsigned long days;

		errno = 0;
		days = strtoul(value, &end, 10);
		if (errno != 0 || end == value || *end != '\0' || days == 0U || days > 36500U) {
			return CONFIG_ERR_INVALID_VALUE;
		}
		config->prune_after_days = (unsigned int)days;
		return CONFIG_OK;
	}
	if (sessd_strcasecmp(key, "live_state") == 0) {
		if (sessd_strcasecmp(value, "auto") == 0) {
			config->live_state = SESSD_LIVE_STATE_AUTO;
		} else if (sessd_strcasecmp(value, "enabled") == 0) {
			config->live_state = SESSD_LIVE_STATE_SYSTEMD;
		} else if (sessd_strcasecmp(value, "disabled") == 0) {
			config->live_state = SESSD_LIVE_STATE_STANDALONE;
		} else {
			return CONFIG_ERR_INVALID_VALUE;
		}
		return CONFIG_OK;
	}

	config->ignored_keys += 1U;
	return CONFIG_OK;
}

/**
 * apply_shadow_key() - apply one shadow-section key.
 *
 * Kept apart from apply_key() so a "wtmp" key in [general] and in [shadow]
 * cannot silently mean two different things when sections are misspelled.
 */
static int
apply_shadow_key(struct sessd_config *config, const char *key, const char *value)
{
	if (sessd_strcasecmp(key, "wtmp") == 0) {
		return parse_bool(value, &config->shadow_wtmp);
	}
	if (sessd_strcasecmp(key, "btmp") == 0) {
		return parse_bool(value, &config->shadow_btmp);
	}
	if (sessd_strcasecmp(key, "wtmp_path") == 0) {
		return sessd_strlcpy(config->shadow_wtmp_path, sizeof(config->shadow_wtmp_path),
		                     value) == 0
			       ? CONFIG_OK
			       : CONFIG_ERR_PATH_TOO_LONG;
	}
	if (sessd_strcasecmp(key, "btmp_path") == 0) {
		return sessd_strlcpy(config->shadow_btmp_path, sizeof(config->shadow_btmp_path),
		                     value) == 0
			       ? CONFIG_OK
			       : CONFIG_ERR_PATH_TOO_LONG;
	}

	config->ignored_keys += 1U;
	return CONFIG_OK;
}

/**
 * parse_file() - parse INI lines from an open file.
 *
 * Everything is parsed in one pass with a fixed line buffer: the file is
 * config, not user input we want to grow memory for, so a too-long line is a
 * hard error instead of an unbounded allocation.
 */
static int
parse_file(FILE *file, struct sessd_config *config)
{
	char   section[SESSD_CONFIG_MAX_SECTION_LEN] = "";
	char   line[SESSD_CONFIG_MAX_LINE_LEN + 1U];
	size_t line_number = 0;
	int    rc = CONFIG_OK;

	while (true) {
		char  *trimmed;
		char  *equals;
		char  *key;
		char  *value;
		size_t length;
		bool   embedded_nul = false;

		/* Sentinel-fill before reading so the embedded-NUL check below can
		 * tell which bytes fgets() actually wrote. */
		memset(line, '\x01', sizeof(line));
		if (fgets(line, sizeof(line), file) == NULL) {
			break;
		}
		/* fgets() writes at most sizeof(line) - 1 bytes, so the final slot is
		 * either its own terminator or still the sentinel. Pin it to NUL so
		 * strlen() and trim() always have an in-bounds terminator to stop at,
		 * even where the analyzer cannot model fgets()'s terminator. The scan
		 * below excludes this slot because it is no longer a sentinel. */
		line[sizeof(line) - 1U] = '\0';
		length = strlen(line);
		line_number += 1U;
		/* An embedded NUL truncates strlen(), so detect it by filling the
		 * buffer with a sentinel: fgets() overwrites every byte it reads, and
		 * any non-sentinel byte after the first NUL means there was more data
		 * on the line that the string functions cannot see. */
		for (size_t index = length + 1U; index < sizeof(line) - 1U; ++index) {
			if (line[index] != '\x01') {
				embedded_nul = true;
				break;
			}
		}
		if (embedded_nul) {
			rc = CONFIG_ERR_INVALID_SYNTAX;
			break;
		}
		if (length == sizeof(line) - 1U && line[length - 1U] != '\n') {
			/* fgets stopped at the buffer boundary without a newline: the
			 * line is over the configured maximum. Do not try to consume the
			 * rest; the caller gets a clear parse error instead of an
			 * unbounded allocation. */
			rc = CONFIG_ERR_INVALID_VALUE;
			break;
		}
		trimmed = trim(line);
		if (trimmed[0] == '\0' || trimmed[0] == '#') {
			continue;
		}

		if (trimmed[0] == '[') {
			size_t section_length = strlen(trimmed);

			if (section_length < 2U || trimmed[section_length - 1U] != ']') {
				rc = CONFIG_ERR_INVALID_SYNTAX;
				break;
			}
			trimmed[section_length - 1U] = '\0';
			trimmed += 1;
			trimmed = trim(trimmed);
			if (trimmed[0] == '\0') {
				rc = CONFIG_ERR_INVALID_SYNTAX;
				break;
			}
			if (sessd_strlcpy(section, sizeof(section), trimmed) != 0) {
				rc = CONFIG_ERR_INVALID_VALUE;
				break;
			}
			continue;
		}

		equals = strchr(trimmed, '=');
		if (equals == NULL) {
			rc = CONFIG_ERR_INVALID_SYNTAX;
			break;
		}
		*equals = '\0';
		key = trim(trimmed);
		value = trim(equals + 1);
		if (key[0] == '\0' || value[0] == '\0') {
			rc = CONFIG_ERR_INVALID_VALUE;
			break;
		}

		if (sessd_strcasecmp(section, "general") == 0) {
			rc = apply_key(config, key, value);
		} else if (sessd_strcasecmp(section, "shadow") == 0) {
			rc = apply_shadow_key(config, key, value);
		} else {
			config->ignored_keys += 1U;
			continue;
		}
		if (rc != CONFIG_OK) {
			break;
		}
	}

	/* ferror() needs a read fault; the parser already stops on every other
	 * error path, so this branch is untestable without fault injection. */
	if (rc == CONFIG_OK && ferror(file) != 0) { /* LCOV_EXCL_LINE */
		rc = CONFIG_ERR_IO;                 /* LCOV_EXCL_LINE */
	}
	if (rc != CONFIG_OK) {
		config->error_line = line_number;
	}
	return rc;
}

/**
 * open_config() - open a config file without following a final symlink.
 *
 * fopen() follows symlinks, so an attacker who can replace the config path
 * with a symlink could make the daemon parse a hostile db_path/socket_path.
 * open(O_NOFOLLOW) plus fdopen() keeps the symlink check and the read on the
 * same inode; O_CLOEXEC keeps the descriptor out of any child process.
 */
static FILE *
open_config(const char *path)
{
	int   fd;
	FILE *file;

	fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) {
		return NULL;
	}
	file = fdopen(fd, "r");
	if (file == NULL) {
		int saved_errno = errno;

		(void)close(fd);
		errno = saved_errno;
		return NULL;
	}
	return file;
}

int
sessd_config_load(const char *path, struct sessd_config *out)
{
	FILE *file;
	int   rc;

	if (out == NULL) {
		return -EINVAL;
	}

	*out = (struct sessd_config){ 0 };
	set_defaults(out);

	if (path == NULL) {
		return 0;
	}
	if (strlen(path) >= SESSD_MAX_PATH_LEN) {
		out->error_code = CONFIG_ERR_PATH_TOO_LONG;
		return -ENAMETOOLONG;
	}

	file = open_config(path);
	if (file == NULL) {
		/* A failed open() is not required to set errno; never turn a
		 * zero errno into a success return. */
		out->error_code = CONFIG_ERR_IO;
		return errno == 0 ? -EIO : -errno;
	}

	out->loaded_file = false;
	rc = parse_file(file, out);
	/* fclose() only fails on an injected close fault. */
	if (fclose(file) != 0 && rc == CONFIG_OK) { /* LCOV_EXCL_LINE */
		rc = CONFIG_ERR_IO;                 /* LCOV_EXCL_LINE */
	}
	if (rc != CONFIG_OK) {
		out->loaded_file = false;
		out->error_code = (enum config_error_code)rc;
		return -EINVAL;
	}
	out->loaded_file = true;
	return 0;
}

const char *
sessd_config_error_string(enum config_error_code code)
{
	switch (code) {
	case CONFIG_OK:
		return "no configuration error";
	case CONFIG_ERR_IO:
		return "cannot read configuration file";
	case CONFIG_ERR_INVALID_SYNTAX:
		return "invalid configuration syntax";
	case CONFIG_ERR_INVALID_VALUE:
		return "invalid configuration value";
	case CONFIG_ERR_INVALID_LOG_LEVEL:
		return "invalid log level";
	case CONFIG_ERR_PATH_TOO_LONG:
		return "configuration path is too long";
	default:
		return "unknown configuration error";
	}
}
