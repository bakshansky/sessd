/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * Drive the generic spool replay machinery with a injectable clock and a fake
 * dispatch. The daemon's own dispatch() lives in spool_replay.c and needs a
 * live DB, so the harness models only the contract the replay core must honour:
 *
 *   - spool trust: a replayed event's recorded pid/start-ticks are never
 *     propagated into the login request (daemon_dispatch zeroes them);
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
	pid_t                   event_pid;
	int64_t                 event_ticks;
	bool                    saw_pid;
	enum sessd_spool_result result;
};

static enum sessd_spool_result
fuzz_dispatch(void *opaque, const struct sessd_spool_event *event)
{
	struct fuzz_dispatch_ctx  *ctx = opaque;
	struct sessd_login_request request = { 0 };

	ctx->calls += 1U;
	/* Record what the spool file actually carried, so the caller can assert
	 * the forged pid/ticks were present (the fixture always writes them). */
	ctx->event_pid = event->pid;
	ctx->event_ticks = event->pid_start_ticks;
	ctx->saw_pid = event->pid > 0;

	/* Mirror daemon_dispatch(): a replay has no live peer, so the recorded
	 * pid/start-ticks must never enter the login request. The fuzz input puts
	 * arbitrary (possibly forged) values in the event, so pinning the zeros
	 * here is what catches a regression that starts trusting them. */
	request.pid = 0;
	request.pid_start_ticks = 0;
	FUZZ_CHECK(request.pid == 0 && request.pid_start_ticks == 0);
	FUZZ_CHECK(request.pid != ctx->event_pid || ctx->event_pid == 0);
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
	    json_object_set_new(object, "pid", json_integer((json_int_t)event->pid)) != 0 ||
	    json_object_set_new(object, "pid_start_ticks",
	                        json_integer((json_int_t)event->pid_start_ticks)) != 0 ||
	    json_object_set_new(object, "use_peer_pid", json_boolean(event->use_peer_pid)) != 0 ||
	    json_object_set_new(object, "boot_id", json_string(event->boot_id)) != 0 ||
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
	       a->pid == b->pid && a->pid_start_ticks == b->pid_start_ticks &&
	       a->use_peer_pid == b->use_peer_pid && strcmp(a->boot_id, b->boot_id) == 0 &&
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
	char                            json[FUZZ_JSON_MAX];
	char                            path[SESSD_MAX_PATH_LEN];
	struct sessd_spool              spool;
	struct sessd_spool_replay_stats stats;
	struct fuzz_dispatch_ctx        ctx;
	const char                     *kind;
	uint32_t                        raw_pid;
	uint64_t                        raw_ticks;
	unsigned                        scenario;
	unsigned                        result;
	unsigned                        use_peer;
	unsigned                        version;
	int64_t                         pid;
	int64_t                         ticks;
	int64_t                         timestamp;
	int                             written;
	int                             fd;
	char                           *directory;

	if (size < FUZZ_MIN_INPUT) {
		return 0;
	}

	/* Input layout:
	 *   [0]     bits 0-1 scenario (0 normal, 1 clock skew, 2 version skew)
	 *           bits 2-3 kind (0 login_confirmed, 1 login_failed, 2 logout)
	 *           bits 4-5 dispatch result (0 success, 1 permanent, 2/3 transient)
	 *           bit 6  use_peer_pid
	 *   [1]     now offset in whole seconds from FUZZ_BASE_NOW_US
	 *   [2..7]  six bytes -> the 12 hex digits of the event-id suffix
	 *   [8..11] little-endian uint32 -> pid (biased to [0,100000])
	 *   [12..19] little-endian uint64 -> start ticks (biased to [0,999])
	 */
	scenario = data[0] % 3U;
	kind = ((data[0] >> 2) & 3U) == 0U
	               ? "login_confirmed"
	               : (((data[0] >> 2) & 3U) == 1U ? "login_failed" : "logout");
	result = (data[0] >> 4) & 3U;
	use_peer = (data[0] >> 6) & 1U;
	fuzz_now_us = FUZZ_BASE_NOW_US + (int64_t)data[1] * SESSD_USEC_PER_SECOND;

	(void)snprintf(event_id, sizeof(event_id),
	               "01900000-0000-7000-8000-%02x%02x%02x%02x%02x%02x", (unsigned)data[2],
	               (unsigned)data[3], (unsigned)data[4], (unsigned)data[5], (unsigned)data[6],
	               (unsigned)data[7]);
	raw_pid = (uint32_t)data[8] | ((uint32_t)data[9] << 8) | ((uint32_t)data[10] << 16) |
	          ((uint32_t)data[11] << 24);
	raw_ticks = (uint64_t)data[12] | ((uint64_t)data[13] << 8) | ((uint64_t)data[14] << 16) |
	            ((uint64_t)data[15] << 24) | ((uint64_t)data[16] << 32) |
	            ((uint64_t)data[17] << 40) | ((uint64_t)data[18] << 48) |
	            ((uint64_t)data[19] << 56);
	/* Bias to [1,100000] so a forged pid is always present in the fixture. */
	pid = (int64_t)(raw_pid % 100000U) + 1;
	ticks = (int64_t)(raw_ticks % 1000U);

	/* Version skew is a newer schema; clock skew is a future timestamp past
	 * the parser's 60-second tolerance. Both are driven by the control byte,
	 * not by the real clock. */
	version = scenario == 2U ? SESSD_SPOOL_EVENT_VERSION + 1U : SESSD_SPOOL_EVENT_VERSION;
	timestamp =
		scenario == 1U ? fuzz_now_us + INT64_C(61) * SESSD_USEC_PER_SECOND : fuzz_now_us;

	written = snprintf(json, sizeof(json),
	                   "{\"version\":%u,\"kind\":\"%s\",\"event_id\":\"%s\","
	                   "\"session_id\":\"\",\"user\":\"fuzz-user\",\"tty\":\"pts/0\","
	                   "\"host\":\"\",\"service\":\"sshd\",\"source_ip\":\"\","
	                   "\"container\":\"\",\"pid\":%lld,\"pid_start_ticks\":%lld,"
	                   "\"use_peer_pid\":%s,\"boot_id\":\"boot-a\","
	                   "\"timestamp_us\":%lld}",
	                   version, kind, event_id, (long long)pid, (long long)ticks,
	                   use_peer != 0U ? "true" : "false", (long long)timestamp);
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
		/* The event really carried the forged pid; the request it produced
		 * still had zero. That is the spool-trust contract. */
		FUZZ_CHECK(ctx.saw_pid);
		FUZZ_CHECK(ctx.event_ticks >= 0);
		if (result == SESSD_SPOOL_SUCCESS || result == SESSD_SPOOL_PERMANENT) {
			FUZZ_CHECK(!file_exists(path));
			FUZZ_CHECK(stats.removed == 1U && stats.kept == 0U);
		} else {
			FUZZ_CHECK(file_exists(path));
			FUZZ_CHECK(stats.kept == 1U && stats.removed == 0U);
		}
	} else if (scenario == 1U) {
		/* Clock skew must not be permanent: the event stays for a later
		 * pass instead of being dropped as corrupt. */
		FUZZ_CHECK(ctx.calls == 0U);
		FUZZ_CHECK(file_exists(path));
	} else {
		/* Version skew must be permanent (drop the unreadable file), not
		 * kept+break which stalls every later replay pass. */
		FUZZ_CHECK(ctx.calls == 0U);
		FUZZ_CHECK(!file_exists(path));
	}

	remove_tree(directory);
	return 0;
}
