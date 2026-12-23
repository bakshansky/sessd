/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "tool_common.h"

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <jansson.h>

#include "sessd-version.h"
#include "sessd/common.h"
#include "sessd/db.h"
#include "sessd/util_string.h"

static const char *program_name = "sessd-inspect";

enum inspect_mode {
	INSPECT_REPORT = 0,
	INSPECT_STATS = 1,
	INSPECT_INTEGRITY = 2,
	INSPECT_VACUUM = 3,
};

struct inspect_options {
	const char       *db_path;
	bool              json;
	enum inspect_mode mode;
};

struct inspect_report {
	int                          schema_version;
	int64_t                      db_size;
	int64_t                      wal_size;
	struct sessd_db_event_counts counts;
	int64_t                      lastlog_count;
	int64_t                      oldest_us;
	int64_t                      newest_us;
	char                         current_boot[SESSD_MAX_BOOT_ID_LEN];
	char                         oldest_boot[SESSD_MAX_BOOT_ID_LEN];
	char                         integrity[4096];
};

static void
usage(FILE *stream)
{
	sessd_tool_printf(stream, "Usage: %s [options]\n", program_name);
	sessd_tool_printf(stream, "\n");
	sessd_tool_printf(stream, "Offline, read-only diagnostics for a sessd database.\n");
	sessd_tool_printf(stream, "\n");
	sessd_tool_printf(stream,
	                  "  --db PATH           database (default /var/lib/sessd/history.db)\n");
	sessd_tool_printf(stream,
	                  "  --stats             size, WAL, event counts, lastlog, timestamps\n");
	sessd_tool_printf(stream,
	                  "  --integrity-check   full PRAGMA integrity_check (exit 3 on damage)\n");
	sessd_tool_printf(
		stream, "  --vacuum            checkpoint/truncate WAL and VACUUM (read-write)\n");
	sessd_tool_printf(stream, "  --json              machine-readable output\n");
	sessd_tool_printf(stream, "  --help              show this help\n");
	sessd_tool_printf(stream, "  --version           show the version\n");
	sessd_tool_printf(stream, "\n");
	sessd_tool_printf(stream,
	                  "Exit status: 0 healthy, 1 error, 2 usage, 3 corruption detected.\n");
}

static int
usage_error(const char *message)
{
	sessd_tool_errf("%s: %s\n", program_name, message);
	usage(stderr);
	return 2;
}

static bool
is_known_flag(const char *argument)
{
	return strcmp(argument, "--db") == 0 || strcmp(argument, "--stats") == 0 ||
	       strcmp(argument, "--integrity-check") == 0 || strcmp(argument, "--vacuum") == 0 ||
	       strcmp(argument, "--json") == 0 || strcmp(argument, "--help") == 0 ||
	       strcmp(argument, "--version") == 0;
}

static bool
parse_args(int argc, char **argv, struct inspect_options *options, int *exit_code)
{
	options->db_path = "/var/lib/sessd/history.db";

	for (int index = 1; index < argc; ++index) {
		const char *argument = argv[index];

		if (strcmp(argument, "--help") == 0) {
			usage(stdout);
			*exit_code = 0;
			return false;
		}
		if (strcmp(argument, "--version") == 0) {
			sessd_tool_outf("%s (sessd) %s\n", program_name, SESSD_VERSION_STRING);
			*exit_code = 0;
			return false;
		}
		if (strcmp(argument, "--json") == 0) {
			options->json = true;
			continue;
		}
		/* Mode flags overwrite each other on purpose; last one on the command
		 * line wins, so --stats --json reads fine and --stats --vacuum is not an error. */
		if (strcmp(argument, "--stats") == 0) {
			options->mode = INSPECT_STATS;
			continue;
		}
		if (strcmp(argument, "--integrity-check") == 0) {
			options->mode = INSPECT_INTEGRITY;
			continue;
		}
		if (strcmp(argument, "--vacuum") == 0) {
			options->mode = INSPECT_VACUUM;
			continue;
		}
		if (strcmp(argument, "--db") == 0) {
			if (index + 1 >= argc) {
				*exit_code = usage_error(
					"--db requires a PATH (use --db PATH; try --help)");
				return false;
			}
			options->db_path = argv[++index];
			continue;
		}
		if (strcmp(argument, "--") == 0) {
			*exit_code = usage_error(
				"positional arguments are not accepted: '--' (use --help)");
		} else if (argument[0] == '\0') {
			*exit_code = usage_error("positional arguments are not accepted: empty "
			                         "argument (use --help)");
		} else if (strchr(argument, '=') != NULL) {
			char message[512];

			(void)snprintf(message, sizeof(message),
			               "unknown option '%s': --option=VALUE is not supported; "
			               "use --db PATH (try --help)",
			               argument);
			*exit_code = usage_error(message);
		} else if (argument[0] == '-' && argument[1] == '-' && is_known_flag(argument)) {
			char message[512];

			(void)snprintf(message, sizeof(message),
			               "unknown option '%s': not supported by this command "
			               "(try --help; --db PATH is required for a value)",
			               argument);
			*exit_code = usage_error(message);
		} else if (argument[0] == '-') {
			char message[512];

			(void)snprintf(message, sizeof(message),
			               "unknown option '%s': short options are not supported; "
			               "use --help",
			               argument);
			*exit_code = usage_error(message);
		} else {
			char message[512];

			(void)snprintf(message, sizeof(message),
			               "positional arguments are not accepted: '%s' (use --help)",
			               argument);
			*exit_code = usage_error(message);
		}
		return false;
	}
	return true;
}

static void
read_current_boot_id(char *out, size_t size)
{
	FILE *file = fopen("/proc/sys/kernel/random/boot_id", "r");

	out[0] = '\0';
	if (file == NULL) {
		return;
	}
	if (fgets(out, (int)size, file) == NULL) {
		out[0] = '\0';
		(void)fclose(file);
		return;
	}
	(void)fclose(file);
	/* procfs ends the id with a newline; leaving it in would make the JSON
	 * value and the human output disagree with the db-stored boot id. */
	for (size_t index = 0; out[index] != '\0'; ++index) {
		if (out[index] == '\n' || out[index] == '\r') {
			out[index] = '\0';
			break;
		}
	}
}

static int
open_inspect(const struct inspect_options *options, struct sessd_db **out, struct stat *info,
             bool readwrite)
{
	int rc;

	*out = NULL;
	if (stat(options->db_path, info) != 0) {
		sessd_tool_errf("%s: database not found: %s\n", program_name, options->db_path);
		return 1;
	}
	/* Read-only by default: inspecting a live database must never create a WAL
	 * or change the file, so only vacuum gets a read-write handle. */
	rc = readwrite ? sessd_db_open(options->db_path, out)
	               : sessd_db_open_readonly(options->db_path, out);
	if (rc != 0) {
		sessd_tool_errf("%s: cannot open %s %s: %s\n", program_name, options->db_path,
		                readwrite ? "read-write" : "read-only", strerror(-rc));
		return 1;
	}
	return 0;
}

static int64_t
file_size_or_zero(const char *path)
{
	struct stat info;

	return stat(path, &info) == 0 && info.st_size > 0 ? (int64_t)info.st_size : 0;
}

static void
make_wal_path(const char *db_path, char *out, size_t size)
{
	/* SQLite names the sidecar exactly "<db>-wal"; guessing any other suffix
	 * makes the reported WAL size silently read as zero. */
	(void)snprintf(out, size, "%s-wal", db_path);
}

static int
print_corrupted(bool json, const char *integrity)
{
	if (json) {
		json_t *object = json_object();

		if (object == NULL) {
			return 1;
		}
		(void)json_object_set_new(object, "corrupted", json_true());
		(void)json_object_set_new(object, "integrity_check", json_string(integrity));
		{
			char *text = json_dumps(object, JSON_INDENT(2));

			if (text != NULL) {
				sessd_tool_outf("%s\n", text);
				free(text);
			}
		}
		json_decref(object);
	} else {
		sessd_tool_errf("%s: corrupted: %s\n", program_name, integrity);
	}
	return 0;
}

static int
inspect_integrity(struct sessd_db *db, bool json, char *integrity, size_t size)
{
	int rc = sessd_db_quick_check(db, integrity, size);

	if (rc < 0) {
		sessd_tool_errf("%s: quick_check failed: %s\n", program_name, strerror(-rc));
		return 1;
	}
	if (rc == 1) {
		(void)print_corrupted(json, integrity);
		return 3;
	}
	return 0;
}

static int
inspect_data(struct sessd_db *db, const char *db_path, struct inspect_report *report)
{
	int rc;

	report->schema_version = sessd_db_schema_version(db);
	rc = sessd_db_event_counts(db, &report->counts);
	if (rc == 0) {
		rc = sessd_db_event_time_bounds(db, &report->oldest_us, &report->newest_us);
	}
	if (rc == 0) {
		rc = sessd_db_lastlog_count(db, &report->lastlog_count);
	}
	if (rc == 0) {
		rc = sessd_db_boot_ids(db, report->oldest_boot, sizeof(report->oldest_boot),
		                       report->current_boot, sizeof(report->current_boot));
	}
	if (rc != 0) {
		sessd_tool_errf("%s: cannot read %s: %s\n", program_name, db_path, strerror(-rc));
		return 1;
	}
	read_current_boot_id(report->current_boot, sizeof(report->current_boot));
	return 0;
}

static json_t *
build_json(const struct inspect_report *report)
{
	json_t *object = json_object();

	if (object == NULL) {
		return NULL;
	}
	(void)json_object_set_new(object, "schema_version", json_integer(report->schema_version));
	(void)json_object_set_new(object, "db_size_bytes", json_integer(report->db_size));
	(void)json_object_set_new(object, "wal_size_bytes", json_integer(report->wal_size));
	(void)json_object_set_new(object, "events_total", json_integer(report->counts.total));
	(void)json_object_set_new(object, "events_confirmed",
	                          json_integer(report->counts.confirmed));
	(void)json_object_set_new(object, "events_pending", json_integer(report->counts.pending));
	(void)json_object_set_new(object, "events_closed", json_integer(report->counts.closed));
	(void)json_object_set_new(object, "events_aborted", json_integer(report->counts.aborted));
	(void)json_object_set_new(object, "lastlog_entries", json_integer(report->lastlog_count));
	(void)json_object_set_new(object, "oldest_event_us", json_integer(report->oldest_us));
	(void)json_object_set_new(object, "newest_event_us", json_integer(report->newest_us));
	(void)json_object_set_new(object, "current_boot_id", json_string(report->current_boot));
	(void)json_object_set_new(object, "oldest_boot_id_in_db", json_string(report->oldest_boot));
	(void)json_object_set_new(object, "integrity_check", json_string(report->integrity));
	return object;
}

static int
print_json(const struct inspect_report *report)
{
	json_t *object = build_json(report);
	char   *text;

	if (object == NULL) {
		return 1;
	}
	text = json_dumps(object, JSON_INDENT(2));
	if (text == NULL) {
		json_decref(object);
		return 1;
	}
	sessd_tool_outf("%s\n", text);
	free(text);
	json_decref(object);
	return 0;
}

static void
print_human(const struct inspect_report *report)
{
	sessd_tool_outf("schema_version = %d\n", report->schema_version);
	sessd_tool_outf("db_size_bytes = %lld\n", (long long)report->db_size);
	sessd_tool_outf("wal_size_bytes = %lld\n", (long long)report->wal_size);
	sessd_tool_outf("events_total = %lld\n", (long long)report->counts.total);
	sessd_tool_outf("events_confirmed = %lld\n", (long long)report->counts.confirmed);
	sessd_tool_outf("events_pending = %lld\n", (long long)report->counts.pending);
	sessd_tool_outf("events_closed = %lld\n", (long long)report->counts.closed);
	sessd_tool_outf("events_aborted = %lld\n", (long long)report->counts.aborted);
	sessd_tool_outf("lastlog_entries = %lld\n", (long long)report->lastlog_count);
	sessd_tool_outf("oldest_event_us = %lld\n", (long long)report->oldest_us);
	sessd_tool_outf("newest_event_us = %lld\n", (long long)report->newest_us);
	sessd_tool_outf("current_boot_id = %s\n", report->current_boot);
	sessd_tool_outf("oldest_boot_id_in_db = %s\n", report->oldest_boot);
	sessd_tool_outf("integrity_check = %s\n", report->integrity);
}

static int
print_integrity_success(bool json, const char *integrity)
{
	if (json) {
		json_t *object = json_object();

		if (object == NULL) {
			return 1;
		}
		(void)json_object_set_new(object, "corrupted", json_false());
		(void)json_object_set_new(object, "integrity_check", json_string(integrity));
		{
			char *text = json_dumps(object, JSON_INDENT(2));

			if (text != NULL) {
				sessd_tool_outf("%s\n", text);
				free(text);
			}
		}
		json_decref(object);
	} else {
		sessd_tool_outf("integrity_check = %s\n", integrity);
	}
	return 0;
}

static int
print_vacuum_result(bool json, int64_t db_size, int64_t wal_size)
{
	if (json) {
		json_t *object = json_object();
		char   *text;

		if (object == NULL) {
			return 1;
		}
		(void)json_object_set_new(object, "vacuum", json_string("ok"));
		(void)json_object_set_new(object, "db_size_bytes", json_integer(db_size));
		(void)json_object_set_new(object, "wal_size_bytes", json_integer(wal_size));
		text = json_dumps(object, JSON_INDENT(2));
		json_decref(object);
		if (text == NULL) {
			return 1;
		}
		sessd_tool_outf("%s\n", text);
		free(text);
	} else {
		sessd_tool_outf("vacuum = ok\n");
		sessd_tool_outf("db_size_bytes = %lld\n", (long long)db_size);
		sessd_tool_outf("wal_size_bytes = %lld\n", (long long)wal_size);
	}
	return 0;
}

int
main(int argc, char **argv)
{
	struct inspect_options options = { 0 };
	struct inspect_report  report = { 0 };
	struct sessd_db       *db = NULL;
	struct stat            info = { 0 };
	char                   wal_path[SESSD_MAX_PATH_LEN + 5U];
	int                    exit_code = 0;
	int                    status;

	if (!parse_args(argc, argv, &options, &exit_code)) {
		return exit_code;
	}
	status = open_inspect(&options, &db, &info, options.mode == INSPECT_VACUUM);
	if (status != 0) {
		return status;
	}
	report.db_size = (int64_t)info.st_size;
	make_wal_path(options.db_path, wal_path, sizeof(wal_path));
	report.wal_size = file_size_or_zero(wal_path);

	if (options.mode == INSPECT_VACUUM) {
		char message[512] = { 0 };

		status = sessd_db_vacuum(db, message, sizeof(message));
		(void)sessd_db_close(db);
		if (status != 0) {
			sessd_tool_errf("%s: vacuum failed: %s\n", program_name,
			                message[0] == '\0' ? strerror(-status) : message);
			return 1;
		}
		report.db_size = file_size_or_zero(options.db_path);
		report.wal_size = file_size_or_zero(wal_path);
		return print_vacuum_result(options.json, report.db_size, report.wal_size);
	}

	if (options.mode == INSPECT_INTEGRITY) {
		status = sessd_db_integrity_check(db, report.integrity, sizeof(report.integrity));
		(void)sessd_db_close(db);
		if (status < 0) {
			sessd_tool_errf("%s: integrity_check failed: %s\n", program_name,
			                strerror(-status));
			return 1;
		}
		if (status == 1) {
			(void)print_corrupted(options.json, report.integrity);
			return 3;
		}
		return print_integrity_success(options.json, report.integrity);
	}

	if (options.mode == INSPECT_STATS) {
		status = inspect_data(db, options.db_path, &report);
		(void)sessd_db_close(db);
		if (status != 0) {
			return status;
		}
		(void)sessd_copy_truncate(report.integrity, sizeof(report.integrity), "skipped");
		if (options.json) {
			return print_json(&report);
		}
		print_human(&report);
		return 0;
	}

	status = inspect_integrity(db, options.json, report.integrity, sizeof(report.integrity));
	if (status == 0) {
		status = inspect_data(db, options.db_path, &report);
	}
	(void)sessd_db_close(db);
	if (status != 0) {
		return status;
	}
	if (options.json) {
		return print_json(&report);
	}
	print_human(&report);
	return 0;
}
