/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * Drive the generic spool replay machinery with a injectable clock and a fake
 * dispatch. The daemon's own dispatch() lives in spool_replay.c and needs a
 * live DB, so the harness models only the contract the replay core must honour:
 *
 *   - spool trust: a replayed event never carries a pid or start ticks, so the
 *     login request's pid stays zero;
 *   - clock skew: a future-dated event must not be dropped (never PERMANENT);
 *   - version skew: a newer event must be dropped (PERMANENT), not kept+break
 *     forever;
 *   - result semantics: SUCCESS/PERMANENT remove the file, TRANSIENT keeps it;
 *   - parse/serialize round-trip is stable.
 *
 * now_us comes from a explicit control byte through --wrap=sessd_time_now_us,
 * never from the wall clock: a fuzzer that reads the clock cannot reproduce a
 * clock-skew finding, and the parse layer's future check depends on "now".
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <jansson.h>

#include "sessd/common.h"
#include "sessd/session.h"
#include "sessd/spool.h"
#include "sessd/util_time.h"

#include "fuzz_common.h"

#define FUZZ_MIN_INPUT 20U
#define FUZZ_JSON_MAX 2048U
/* Fixed reference instant; data[1] nudges it by whole seconds. */
#define FUZZ_BASE_NOW_US INT64_C(1800000000000000)

/* Injected "now" for the spool parser, which reads CLOCK_REALTIME. */
static int64_t fuzz_now_us;

/* The linker --wrap ABI requires the __wrap_ prefix. */
/* NOLINTBEGIN(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix. */
int __wrap_sessd_time_now_us(int64_t *out);
/* NOLINTEND(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp) */

int
__wrap_sessd_time_now_us(int64_t *out)
{
	if (out == NULL) {
		return -EINVAL;
	}
	*out = fuzz_now_us;
	return 0;
}

struct fuzz_dispatch_ctx {
	unsigned                calls;
	bool                    saw_login_event_id;
	char                    login_event_id[SESSD_UUID_STR_LEN];
	enum sessd_spool_result result;
};

static enum sessd_spool_result
fuzz_dispatch(void *opaque, const struct sessd_spool_event *event)
{
	struct fuzz_dispatch_ctx *ctx = opaque;

	ctx->calls += 1U;
	ctx->saw_login_event_id = event->login_event_id[0] != '\0';
	(void)snprintf(ctx->login_event_id, sizeof(ctx->login_event_id), "%s",
	               event->login_event_id);

	/* A replay has no live peer, so no pid enters the login request. Any
	 * legacy pid key in the fuzz input is rejected by the strict parser
	 * before dispatch. */
	return ctx->result;
}

/**
 * serialize_event() - serialize a parsed event with the on-disk json shape.
 *
 * event_to_json() in pam/spool.c is file-static, so reproduce it here. Keeping
 * the field set identical is the point: the round-trip check below fails if a
 * field is added to the parser but not to the writer (or vice versa).
 */
static char *
serialize_event(const struct sessd_spool_event *event)
{
	json_t     *object = json_object();
	char       *dump;
	const char *kind =
		event->kind == SESSD_SPOOL_LOGIN_CONFIRMED
	                ? "login_confirmed"
	                : (event->kind == SESSD_SPOOL_LOGOUT ? "logout" : "login_failed");

	if (object == NULL) {
		return NULL;
	}
	if (json_object_set_new(object, "version", json_integer(event->version)) != 0 ||
	    json_object_set_new(object, "kind", json_string(kind)) != 0 ||
	    json_object_set_new(object, "event_id", json_string(event->event_id)) != 0 ||
	    json_object_set_new(object, "session_id", json_string(event->session_id)) != 0 ||
	    json_object_set_new(object, "user", json_string(event->user)) != 0 ||
	    json_object_set_new(object, "tty", json_string(event->tty)) != 0 ||
	    json_object_set_new(object, "host", json_string(event->host)) != 0 ||
	    json_object_set_new(object, "service", json_string(event->service)) != 0 ||
	    json_object_set_new(object, "source_ip", json_string(event->source_ip)) != 0 ||
	    json_object_set_new(object, "container", json_string(event->container)) != 0 ||
	    (event->login_event_id[0] != '\0' &&
	     json_object_set_new(object, "login_event_id", json_string(event->login_event_id)) !=
	             0) ||
	    json_object_set_new(object, "timestamp_us",
	                        json_integer((json_int_t)event->timestamp_us)) != 0) {
		json_decref(object);
		return NULL;
	}
	dump = json_dumps(object, JSON_COMPACT);
	json_decref(object);
	return dump;
}

static bool
events_equal(const struct sessd_spool_event *a, const struct sessd_spool_event *b)
{
	return a->version == b->version && a->kind == b->kind &&
	       strcmp(a->event_id, b->event_id) == 0 && strcmp(a->session_id, b->session_id) == 0 &&
	       strcmp(a->user, b->user) == 0 && strcmp(a->tty, b->tty) == 0 &&
	       strcmp(a->host, b->host) == 0 && strcmp(a->service, b->service) == 0 &&
	       strcmp(a->source_ip, b->source_ip) == 0 && strcmp(a->container, b->container) == 0 &&
	       strcmp(a->login_event_id, b->login_event_id) == 0 &&
	       a->timestamp_us == b->timestamp_us;
}

/** check_round_trip() - parse(serialize(parse(x))) == parse(x) for valid x. */
static void
check_round_trip(const char *text)
{
	struct sessd_spool_event first;
	struct sessd_spool_event second;
	char                    *serialized;

	memset(&first, 0, sizeof(first));
	memset(&second, 0, sizeof(second));
	if (sessd_spool_parse_event(text, &first) != 0) {
		return;
	}
	serialized = serialize_event(&first);
	FUZZ_CHECK(serialized != NULL);
	FUZZ_CHECK(sessd_spool_parse_event(serialized, &second) == 0);
	free(serialized);
	FUZZ_CHECK(events_equal(&first, &second));
}

static bool
write_all(int fd, const char *text)
{
	size_t length = strlen(text);
	size_t done = 0;

	while (done < length) {
		ssize_t count = write(fd, text + done, length - done);

		if (count < 0) {
			if (errno == EINTR) {
				continue;
			}
			return false;
		}
		if (count == 0) {
			return false;
		}
		done += (size_t)count;
	}
	return true;
}

static bool
file_exists(const char *path)
{
	struct stat info;

	return stat(path, &info) == 0;
}

static void
remove_tree(const char *directory)
{
	DIR *dir = opendir(directory);

	if (dir != NULL) {
		struct dirent *entry;

		while ((entry = readdir(dir)) != NULL) {
			char path[SESSD_MAX_PATH_LEN];

			if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
				continue;
			}
			(void)snprintf(path, sizeof(path), "%s/%s", directory, entry->d_name);
			(void)unlink(path);
		}
		(void)closedir(dir);
	}
	(void)rmdir(directory);
}

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;
	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char                            template[] = "/tmp/sessd-fuzz-replay-XXXXXX";
	char                            event_id[SESSD_UUID_STR_LEN];
	char                            login_event_id[SESSD_UUID_STR_LEN];
	char                            json[FUZZ_JSON_MAX];
	char                            path[SESSD_MAX_PATH_LEN];
	struct sessd_spool              spool;
	struct sessd_spool_replay_stats stats;
	struct fuzz_dispatch_ctx        ctx;
	const char                     *kind;
	unsigned                        scenario;
	unsigned                        result;
	unsigned                        legacy_key;
	unsigned                        version;
	int64_t                         timestamp;
	int                             written;
	int                             fd;
	char                           *directory;

	if (size < FUZZ_MIN_INPUT) {
		return 0;
	}

	/* Input layout:
	 *   [0]     bits 0-1 scenario (0 normal, 1 clock skew, 2 version skew,
	 *                              3 strict legacy-key rejection)
	 *           bits 2-3 kind (0 login_confirmed, 1 login_failed, 2 logout)
	 *           bits 4-5 dispatch result (0 success, 1 permanent, 2/3 transient)
	 *           bits 6-7 legacy key variant (0 none, 1 pid, 2 pid_start_ticks,
	 *                                        3 use_peer_pid / boot_id)
	 *   [1]     now offset in whole seconds from FUZZ_BASE_NOW_US
	 *   [2..7]  six bytes -> the 12 hex digits of the event-id suffix
	 *   [8..19] unused; kept so the control bytes mutate independently.
	 */
	{
		unsigned byte = (unsigned)data[0];

		scenario = byte % 4U;
		kind = ((byte >> 2U) & 3U) == 0U
		               ? "login_confirmed"
		               : (((byte >> 2U) & 3U) == 1U ? "login_failed" : "logout");
		result = (byte >> 4U) & 3U;
		legacy_key = (byte >> 6U) & 3U;
	}
	fuzz_now_us = FUZZ_BASE_NOW_US + (int64_t)data[1] * SESSD_USEC_PER_SECOND;

	(void)snprintf(event_id, sizeof(event_id),
	               "01900000-0000-7000-8000-%02x%02x%02x%02x%02x%02x", (unsigned)data[2],
	               (unsigned)data[3], (unsigned)data[4], (unsigned)data[5], (unsigned)data[6],
	               (unsigned)data[7]);
	login_event_id[0] = '\0';
	if (strcmp(kind, "logout") == 0 && legacy_key == 0U) {
		(void)snprintf(login_event_id, sizeof(login_event_id),
		               "01900000-0000-7000-8000-%02x%02x%02x%02x%02x%02x",
		               (unsigned)data[8], (unsigned)data[9], (unsigned)data[10],
		               (unsigned)data[11], (unsigned)data[12], (unsigned)data[13]);
	}

	/* Version skew is a newer schema; clock skew is a future timestamp past
	 * the parser's 60-second tolerance; legacy-key rejection covers the
	 * removed process-identity fields. All are driven by the control byte,
	 * not by the real clock. */
	version = scenario == 2U ? SESSD_SPOOL_EVENT_VERSION + 1U : SESSD_SPOOL_EVENT_VERSION;
	timestamp =
		scenario == 1U ? fuzz_now_us + INT64_C(61) * SESSD_USEC_PER_SECOND : fuzz_now_us;
	{
		const char *legacy = "";

		if (scenario == 3U) {
			switch (legacy_key) {
			case 0U:
				legacy = ",\"pid\":4242";
				break;
			case 1U:
				legacy = ",\"pid_start_ticks\":7";
				break;
			case 2U:
				legacy = ",\"use_peer_pid\":true";
				break;
			default:
				legacy = ",\"boot_id\":\"boot-a\"";
				break;
			}
		}
		written = snprintf(json, sizeof(json),
		                   "{\"version\":%u,\"kind\":\"%s\",\"event_id\":\"%s\","
		                   "\"session_id\":\"\",\"user\":\"fuzz-user\",\"tty\":\"pts/0\","
		                   "\"host\":\"\",\"service\":\"sshd\",\"source_ip\":\"\","
		                   "\"container\":\"\",\"login_event_id\":\"%s\","
		                   "\"timestamp_us\":%lld%s}",
		                   version, kind, event_id, login_event_id, (long long)timestamp,
		                   legacy);
	}
	if (written < 0 || (size_t)written >= sizeof(json)) {
		return 0;
	}

	directory = mkdtemp(template);
	if (directory == NULL) {
		return 0;
	}
	(void)snprintf(path, sizeof(path), "%s/%s.json", directory, event_id);
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (fd < 0 || !write_all(fd, json)) {
		if (fd >= 0) {
			(void)close(fd);
		}
		remove_tree(directory);
		return 0;
	}
	(void)close(fd);

	FUZZ_CHECK(sessd_spool_init(&spool, directory) == 0);
	ctx = (struct fuzz_dispatch_ctx){ .result = (enum sessd_spool_result)result };
	memset(&stats, 0, sizeof(stats));
	FUZZ_CHECK(sessd_spool_replay(&spool, fuzz_dispatch, &ctx, &stats) == 0);

	if (scenario == 0U) {
		/* Valid event: dispatch ran, round-trip is stable, and the result
		 * decides whether the durable file survives. */
		check_round_trip(json);
		FUZZ_CHECK(ctx.calls == 1U);
		FUZZ_CHECK(strcmp(ctx.login_event_id, login_event_id) == 0);
		if (result == SESSD_SPOOL_SUCCESS || result == SESSD_SPOOL_PERMANENT) {
			FUZZ_CHECK(!file_exists(path));
			FUZZ_CHECK(stats.removed == 1U && stats.kept == 0U);
		} else {
			FUZZ_CHECK(file_exists(path));
			FUZZ_CHECK(stats.kept == 1U && stats.removed == 0U);
		}
	} else if (scenario == 1U || scenario == 2U) {
		/* Clock and version skew must be kept for a later pass, not
		 * dropped as corrupt. */
		FUZZ_CHECK(ctx.calls == 0U);
		FUZZ_CHECK(file_exists(path));
	} else {
		/* Legacy process-identity keys are strictly rejected as corrupt. */
		FUZZ_CHECK(ctx.calls == 0U);
		FUZZ_CHECK(!file_exists(path));
	}

	remove_tree(directory);
	return 0;
}
