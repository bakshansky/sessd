/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "sessd/common.h"
#include "sessd/db.h"
#include "sessd/session.h"
#include "sessd/shadow.h"
#include "sessd/spool.h"
#include "sessd/spool_replay.h"
#include "sessd/util_time.h"
#include "sessd/util_uuid.h"

static bool fake_link_failure;
static bool fake_rename_failure;

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __real_ prefix.
int __real_link(const char *oldpath, const char *newpath);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int __wrap_link(const char *oldpath, const char *newpath);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int
__wrap_link(const char *oldpath, const char *newpath)
{
	if (fake_link_failure) {
		errno = EIO;
		return -1;
	}
	return __real_link(oldpath, newpath);
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __real_ prefix.
int __real_rename(const char *oldpath, const char *newpath);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int __wrap_rename(const char *oldpath, const char *newpath);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_ prefix.
int
__wrap_rename(const char *oldpath, const char *newpath)
{
	if (fake_rename_failure) {
		errno = EIO;
		return -1;
	}
	return __real_rename(oldpath, newpath);
}

static size_t
count_json(const char *directory)
{
	DIR           *dir = opendir(directory);
	struct dirent *entry;
	size_t         count = 0;

	if (dir == NULL) {
		return 0;
	}
	while ((entry = readdir(dir)) != NULL) {
		size_t length = strlen(entry->d_name);

		if (length > 5U && strcmp(entry->d_name + length - 5U, ".json") == 0) {
			count += 1U;
		}
	}
	(void)closedir(dir);
	return count;
}

static void
remove_directory(const char *directory)
{
	DIR           *dir = opendir(directory);
	struct dirent *entry;

	if (dir == NULL) {
		return;
	}
	while ((entry = readdir(dir)) != NULL) {
		if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
			continue;
		}
		{
			char   path[SESSD_MAX_PATH_LEN];
			size_t length = strlen(directory);
			size_t name_length = strlen(entry->d_name);

			if (length + name_length + 2U <= sizeof(path)) {
				for (size_t index = 0; index < length; ++index) {
					path[index] = directory[index];
				}
				path[length] = '/';
				for (size_t index = 0; index < name_length; ++index) {
					path[length + 1U + index] = entry->d_name[index];
				}
				path[length + 1U + name_length] = '\0';
				(void)unlink(path);
			}
		}
	}
	(void)closedir(dir);
	(void)rmdir(directory);
}

static int
write_event(struct sessd_spool *spool, const char *event_id, enum sessd_spool_kind kind,
            const char *session_id, const char *user, const char *tty, int64_t timestamp_us)
{
	struct sessd_spool_event event = { 0 };

	event.version = SESSD_SPOOL_EVENT_VERSION;
	event.kind = kind;
	for (size_t index = 0; index <= strlen(event_id); ++index) {
		event.event_id[index] = event_id[index];
	}
	for (size_t index = 0; index <= strlen(session_id); ++index) {
		event.session_id[index] = session_id[index];
	}
	for (size_t index = 0; index <= strlen(user); ++index) {
		event.user[index] = user[index];
	}
	for (size_t index = 0; index <= strlen(tty); ++index) {
		event.tty[index] = tty[index];
	}
	for (size_t index = 0; index <= strlen("sshd"); ++index) {
		event.service[index] = "sshd"[index];
	}
	event.timestamp_us = timestamp_us;
	return sessd_spool_write(spool, &event);
}

static int
write_event_with_pid(struct sessd_spool *spool, const char *event_id, enum sessd_spool_kind kind,
                     const char *session_id, const char *user, const char *tty,
                     int64_t timestamp_us, pid_t pid, int64_t pid_start_ticks)
{
	struct sessd_spool_event event = { 0 };

	event.version = SESSD_SPOOL_EVENT_VERSION;
	event.kind = kind;
	for (size_t index = 0; index <= strlen(event_id); ++index) {
		event.event_id[index] = event_id[index];
	}
	for (size_t index = 0; index <= strlen(session_id); ++index) {
		event.session_id[index] = session_id[index];
	}
	for (size_t index = 0; index <= strlen(user); ++index) {
		event.user[index] = user[index];
	}
	for (size_t index = 0; index <= strlen(tty); ++index) {
		event.tty[index] = tty[index];
	}
	for (size_t index = 0; index <= strlen("sshd"); ++index) {
		event.service[index] = "sshd"[index];
	}
	event.timestamp_us = timestamp_us;
	event.pid = pid;
	event.pid_start_ticks = pid_start_ticks;
	return sessd_spool_write(spool, &event);
}

static int
join_path(const char *directory, const char *name, char *out, size_t size)
{
	size_t directory_length = strlen(directory);
	size_t name_length = strlen(name);
	size_t index;

	if (directory_length + 1U + name_length + 1U > size) {
		return -ENAMETOOLONG;
	}
	for (index = 0; index < directory_length; ++index) {
		out[index] = directory[index];
	}
	out[directory_length] = '/';
	for (index = 0; index < name_length; ++index) {
		out[directory_length + 1U + index] = name[index];
	}
	out[directory_length + 1U + name_length] = '\0';
	return 0;
}

static int
write_text_file(const char *directory, const char *name, const char *data)
{
	char   path[SESSD_MAX_PATH_LEN];
	FILE  *file;
	size_t length = strlen(data);
	int    written;
	int    rc;

	rc = join_path(directory, name, path, sizeof(path));
	if (rc != 0) {
		return rc;
	}
	file = fopen(path, "wb");
	if (file == NULL) {
		return -errno;
	}
	written = fwrite(data, 1U, length, file) == length ? 0 : -EIO;
	(void)fclose(file);
	return written;
}

static int
make_symlink(const char *directory, const char *name, const char *target)
{
	char path[SESSD_MAX_PATH_LEN];
	int  rc = join_path(directory, name, path, sizeof(path));

	return rc != 0 ? rc : (symlink(target, path) == 0 ? 0 : -errno);
}

static int
make_directory(const char *directory, const char *name)
{
	char path[SESSD_MAX_PATH_LEN];
	int  rc = join_path(directory, name, path, sizeof(path));

	return rc != 0 ? rc : (mkdir(path, 0700) == 0 ? 0 : -errno);
}

static enum sessd_spool_result
success_dispatch(void *ctx, const struct sessd_spool_event *event)
{
	(void)ctx;
	(void)event;
	return SESSD_SPOOL_SUCCESS;
}

static enum sessd_spool_result
permanent_dispatch(void *ctx, const struct sessd_spool_event *event)
{
	(void)ctx;
	(void)event;
	return SESSD_SPOOL_PERMANENT;
}

static enum sessd_spool_result
transient_other_dispatch(void *ctx, const struct sessd_spool_event *event)
{
	(void)ctx;
	(void)event;
	return SESSD_SPOOL_TRANSIENT_OTHER;
}

static int
test_malformed_spool(void)
{
	struct sessd_spool              spool;
	struct sessd_spool_replay_stats stats;
	char                            template[] = "/tmp/sessd-spool-malformed-XXXXXX";
	char                           *directory = mkdtemp(template);
	size_t                          removed = 0;

	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
	ASSERT_EQ_INT(write_text_file(directory, "corrupt.json", "not json"), 0);
	ASSERT_EQ_INT(write_text_file(directory, "notobject.json", "[]"), 0);
	ASSERT_EQ_INT(write_text_file(directory, "versionstr.json", "{\"version\":\"1\"}"), 0);
	ASSERT_EQ_INT(write_text_file(directory, "versionzero.json", "{\"version\":0}"), 0);
	ASSERT_EQ_INT(write_text_file(directory, "kindnum.json", "{\"version\":1,\"kind\":2}"), 0);
	ASSERT_EQ_INT(
		write_text_file(directory, "kindweird.json", "{\"version\":1,\"kind\":\"weird\"}"),
		0);
	ASSERT_EQ_INT(write_text_file(directory, "missinguser.json",
	                              "{\"version\":1,\"kind\":\"login_confirmed\","
	                              "\"event_id\":\"x\"}"),
	              0);
	ASSERT_EQ_INT(make_symlink(directory, "dangling.json", "missing-target"), 0);
	ASSERT_EQ_INT(make_directory(directory, "directory.json"), 0);
	ASSERT_EQ_INT(write_text_file(directory, "zzfuture.json", "{\"version\":999}"), 0);

	ASSERT_EQ_INT(sessd_spool_replay(&spool, success_dispatch, NULL, &stats), 0);
	ASSERT_EQ_INT((int)stats.processed, 9);
	ASSERT_EQ_INT((int)stats.kept, 1);
	ASSERT_EQ_INT((int)stats.removed, 0);
	{
		char path[SESSD_MAX_PATH_LEN];

		ASSERT_EQ_INT(join_path(directory, "zzfuture.json", path, sizeof(path)), 0);
		ASSERT_EQ_INT(access(path, F_OK), 0);
		ASSERT_EQ_INT(join_path(directory, "corrupt.json", path, sizeof(path)), 0);
		ASSERT_TRUE(access(path, F_OK) != 0);
	}

	/* Cleanup drops corrupt files and leaves unreadable entries alone. */
	ASSERT_EQ_INT(write_text_file(directory, "cleanupcorrupt.json", "{}"), 0);
	ASSERT_EQ_INT(sessd_spool_cleanup(&spool, INT64_MAX, &removed), 0);
	ASSERT_EQ_INT((int)removed, 1);

	remove_directory(directory);
	return 0;
}

static int
test_spool_read_errors(void)
{
	struct sessd_spool              spool;
	struct sessd_spool_replay_stats stats;
	char                            template[] = "/tmp/sessd-spool-read-XXXXXX";
	char                           *directory = mkdtemp(template);
	char                            path[SESSD_MAX_PATH_LEN];
	FILE                           *file;
	size_t                          index;

	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
	ASSERT_EQ_INT(join_path(directory, "huge.json", path, sizeof(path)), 0);
	file = fopen(path, "wb");
	ASSERT_TRUE(file != NULL);
	for (index = 0; index <= SESSD_SPOOL_MAX_FILE_SIZE; ++index) {
		ASSERT_EQ_INT(fputc('x', file), 'x');
	}
	ASSERT_EQ_INT(fclose(file), 0);

	ASSERT_EQ_INT(sessd_spool_replay(&spool, success_dispatch, NULL, &stats), 0);
	ASSERT_EQ_INT((int)stats.processed, 1);
	ASSERT_TRUE(access(path, F_OK) != 0);

	/* A FIFO in the root-only spool must not block the replay pass: opening
	 * it as a regular file would hang the daemon until a writer shows up. */
	ASSERT_EQ_INT(join_path(directory, "fifo.json", path, sizeof(path)), 0);
	ASSERT_EQ_INT(mkfifo(path, 0600), 0);
	stats = (struct sessd_spool_replay_stats){ 0 };
	ASSERT_EQ_INT(sessd_spool_replay(&spool, success_dispatch, NULL, &stats), 0);
	ASSERT_EQ_INT((int)stats.processed, 1);
	ASSERT_TRUE(access(path, F_OK) != 0);

	remove_directory(directory);
	return 0;
}

static int
test_permanent_and_state_failure(void)
{
	struct sessd_spool spool;
	char               template[] = "/tmp/sessd-spool-permanent-XXXXXX";
	char              *directory = mkdtemp(template);
	char               first[SESSD_UUID_STR_LEN];
	char               second[SESSD_UUID_STR_LEN];
	char               state_path[SESSD_MAX_PATH_LEN];
	int64_t            now_us = 0;

	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
	ASSERT_EQ_INT(sessd_time_now_us(&now_us), 0);
	ASSERT_EQ_INT(sessd_uuid_v7(first), 0);
	ASSERT_EQ_INT(write_event(&spool, first, SESSD_SPOOL_LOGIN_CONFIRMED, "", "alice", "pts/a",
	                          now_us),
	              0);
	ASSERT_EQ_INT(sessd_spool_replay(&spool, permanent_dispatch, NULL, NULL), 0);
	ASSERT_EQ_INT((int)count_json(directory), 0);

	ASSERT_EQ_INT(sessd_uuid_v7(second), 0);
	ASSERT_EQ_INT(write_event(&spool, second, SESSD_SPOOL_LOGIN_CONFIRMED, "", "bob", "pts/b",
	                          now_us),
	              0);
	{
		char state_name[sizeof(second) + sizeof(".state")];

		for (size_t index = 0; index < sizeof(second); ++index) {
			state_name[index] = second[index];
		}
		for (size_t index = 0; index < sizeof(".state"); ++index) {
			state_name[sizeof(second) + index] = ".state"[index];
		}
		ASSERT_EQ_INT(join_path(directory, state_name, state_path, sizeof(state_path)), 0);
	}
	ASSERT_EQ_INT(mkdir(state_path, 0700), 0);
	ASSERT_EQ_INT(sessd_spool_replay(&spool, transient_other_dispatch, NULL, NULL), 0);
	ASSERT_EQ_INT((int)count_json(directory), 1);
	ASSERT_EQ_INT(rmdir(state_path), 0);

	remove_directory(directory);
	return 0;
}

static int
test_event_time_parsing(void)
{
	int64_t out_us = 0;

	ASSERT_EQ_INT(sessd_spool_event_time_us("AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", &out_us),
	              0);
	ASSERT_TRUE(out_us > 0);
	ASSERT_EQ_INT(sessd_spool_event_time_us("GGGGGGGG-GGGG-4GGG-8GGG-GGGGGGGGGGGG", &out_us),
	              -EINVAL);
	ASSERT_EQ_INT(sessd_spool_event_time_us("short", &out_us), -EINVAL);
	ASSERT_EQ_INT(sessd_spool_event_time_us(NULL, &out_us), -EINVAL);
	return 0;
}

static int
test_startup_replay(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	struct sessd_login_request   seed = { 0 };
	struct sessd_login_response  seeded;
	struct sessd_session_t      *active = NULL;
	struct sessd_event_lookup_t  lookup;
	size_t                       count = 0;
	struct sessd_spool           spool;
	char                         template[] = "/tmp/sessd-spool-replay-XXXXXX";
	char                        *directory = mkdtemp(template);
	char                         first[SESSD_UUID_STR_LEN];
	char                         second[SESSD_UUID_STR_LEN];
	char                         logout[SESSD_UUID_STR_LEN];
	int64_t                      now_us = 0;

	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	ASSERT_EQ_INT(sessd_time_now_us(&now_us), 0);
	seed.event_id = "seed-c";
	seed.user = "carol";
	seed.tty = "pts/c";
	seed.service = "sshd";
	ASSERT_EQ_INT(sessd_session_login_confirmed(&manager, &seed, &seeded), 0);

	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
	ASSERT_EQ_INT(sessd_uuid_v7(first), 0);
	ASSERT_EQ_INT(sessd_uuid_v7(second), 0);
	ASSERT_EQ_INT(sessd_uuid_v7(logout), 0);
	ASSERT_EQ_INT(write_event(&spool, first, SESSD_SPOOL_LOGIN_CONFIRMED, "", "alice", "pts/a",
	                          now_us),
	              0);
	ASSERT_EQ_INT(write_event(&spool, second, SESSD_SPOOL_LOGIN_CONFIRMED, "", "bob", "pts/b",
	                          now_us),
	              0);
	ASSERT_EQ_INT(write_event(&spool, logout, SESSD_SPOOL_LOGOUT, seeded.session_id, "carol",
	                          "pts/c", now_us + INT64_C(1000000)),
	              0);
	ASSERT_EQ_INT((int)count_json(directory), 3);

	ASSERT_EQ_INT(sessd_daemon_spool_replay(db, &manager, NULL, directory), 0);
	ASSERT_EQ_INT((int)count_json(directory), 0);
	ASSERT_EQ_INT(sessd_db_session_list_active(db, &active, &count), 0);
	ASSERT_EQ_INT((int)count, 2);
	sessd_db_sessions_free(active);
	ASSERT_EQ_INT(sessd_db_event_find_by_session_id(db, seeded.session_id, &lookup), 0);
	ASSERT_EQ_INT(lookup.status, SESSD_EVENT_CLOSED);

	/* A second pass is idempotent and does not create duplicates: replay runs
	 * again after every crash, so re-applying the same event must not double
	 * count sessions. */
	ASSERT_EQ_INT(sessd_daemon_spool_replay(db, &manager, NULL, directory), 0);
	ASSERT_EQ_INT(sessd_db_session_list_active(db, &active, &count), 0);
	ASSERT_EQ_INT((int)count, 2);
	sessd_db_sessions_free(active);

	remove_directory(directory);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

/**
 * test_startup_replay_login_failed_keeps_session() - characterize C1.
 *
 * A spooled failed-login event is not a logout. Startup replay must record the
 * failed attempt and leave every active session for that user untouched.
 *
 * Startup replay dispatches SESSD_SPOOL_LOGIN_FAILED through
 * sessd_session_login_failed().
 */
static int
test_startup_replay_login_failed_keeps_session(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	struct sessd_login_request   seed = { 0 };
	struct sessd_login_response  seeded;
	struct sessd_session_t      *active = NULL;
	struct sessd_failed_t       *failed = NULL;
	size_t                       count = 0;
	size_t                       failed_count = 0;
	struct sessd_spool           spool;
	char                         template[] = "/tmp/sessd-spool-failed-login-XXXXXX";
	char                        *directory = mkdtemp(template);
	char                         event_id[SESSD_UUID_STR_LEN];
	int64_t                      now_us = 0;

	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	ASSERT_EQ_INT(sessd_time_now_us(&now_us), 0);
	seed.event_id = "seed-active-alice";
	seed.user = "alice";
	seed.tty = "pts/a";
	seed.service = "sshd";
	ASSERT_EQ_INT(sessd_session_login_confirmed(&manager, &seed, &seeded), 0);

	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
	ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
	ASSERT_EQ_INT(write_event(&spool, event_id, SESSD_SPOOL_LOGIN_FAILED, "", "alice", "pts/a",
	                          now_us + INT64_C(1000000)),
	              0);
	ASSERT_EQ_INT((int)count_json(directory), 1);

	ASSERT_EQ_INT(sessd_daemon_spool_replay(db, &manager, NULL, directory), 0);
	ASSERT_EQ_INT(sessd_db_session_list_active(db, &active, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	sessd_db_sessions_free(active);
	ASSERT_EQ_INT(sessd_db_failed_list(db, NULL, &failed, &failed_count), 0);
	ASSERT_EQ_INT((int)failed_count, 1);
	ASSERT_TRUE(strcmp(failed[0].user, "alice") == 0);
	sessd_db_faileds_free(failed);
	ASSERT_EQ_INT((int)count_json(directory), 0);

	remove_directory(directory);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

/**
 * test_startup_replay_login_pid_zero() - characterize C2.
 *
 * A replay has no live peer process, so the stored PID must be zero. Keeping
 * the old PID lets a later netlink exit close an unrelated process's session.
 *
 * Daemon replay clears request.pid/request.pid_start_ticks.
 */
static int
test_startup_replay_login_pid_zero(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	struct sessd_session_t      *active = NULL;
	size_t                       count = 0;
	struct sessd_spool           spool;
	char                         template[] = "/tmp/sessd-spool-pid-zero-XXXXXX";
	char                        *directory = mkdtemp(template);
	char                         event_id[SESSD_UUID_STR_LEN];
	int64_t                      now_us = 0;

	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	ASSERT_EQ_INT(sessd_time_now_us(&now_us), 0);
	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
	ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
	ASSERT_EQ_INT(write_event_with_pid(&spool, event_id, SESSD_SPOOL_LOGIN_CONFIRMED, "",
	                                   "alice", "pts/a", now_us, 4242, 123456),
	              0);

	ASSERT_EQ_INT(sessd_daemon_spool_replay(db, &manager, NULL, directory), 0);
	ASSERT_EQ_INT(sessd_db_session_list_active(db, &active, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	ASSERT_EQ_INT((int)active[0].pid, 0);
	ASSERT_EQ_INT((int)active[0].pid_start_ticks, 0);
	sessd_db_sessions_free(active);

	remove_directory(directory);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

/**
 * test_spool_read_error_keeps_event() - characterize C5.
 *
 * A transient read error (for example EACCES from a wrong owner/mode) is not
 * evidence of corruption. Replay must keep the durable event for a later pass.
 *
 * Root bypasses mode 0000, so this subtest is meaningful only for an
 * unprivileged test process.
 */
static int
test_spool_read_error_keeps_event(void)
{
	struct sessd_spool              spool;
	struct sessd_spool_replay_stats stats = { 0 };
	char                            template[] = "/tmp/sessd-spool-read-error-XXXXXX";
	char                           *directory = mkdtemp(template);
	char                            event_id[SESSD_UUID_STR_LEN];
	char                            path[SESSD_MAX_PATH_LEN];
	char                            name[64];
	int64_t                         now_us = 0;

	if (geteuid() == 0) {
		printf("spool-read-error: SKIP root bypasses mode 0000\n");
		TEST_SKIP();
	}
	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
	ASSERT_EQ_INT(sessd_time_now_us(&now_us), 0);
	ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
	ASSERT_EQ_INT(write_event(&spool, event_id, SESSD_SPOOL_LOGIN_CONFIRMED, "", "alice",
	                          "pts/a", now_us),
	              0);
	(void)snprintf(name, sizeof(name), "%s.json", event_id);
	ASSERT_EQ_INT(join_path(directory, name, path, sizeof(path)), 0);
	ASSERT_EQ_INT(chmod(path, 0000), 0);

	ASSERT_EQ_INT(sessd_spool_replay(&spool, success_dispatch, NULL, &stats), 0);
	ASSERT_EQ_INT(access(path, F_OK), 0);
	ASSERT_EQ_INT((int)stats.processed, 0);
	ASSERT_EQ_INT((int)stats.kept, 1);

	ASSERT_EQ_INT(chmod(path, 0600), 0);
	remove_directory(directory);
	return 0;
}

/**
 * test_spool_init_creates_shared_directory() - characterize C6.
 *
 * When PAM (root) creates a missing spool, the daemon must be able to read it:
 * mode 2770, owner root, group sessd. This test needs root and the packaged
 * sessd group; otherwise it skips with an explicit reason.
 */
static int
test_spool_init_creates_shared_directory(void)
{
	struct sessd_spool spool;
	struct stat        info;
	struct group      *group;
	char               parent[] = "/tmp/sessd-spool-create-XXXXXX";
	char              *root = mkdtemp(parent);
	char               path[SESSD_MAX_PATH_LEN];

	if (geteuid() != 0) {
		printf("spool-create: SKIP requires root\n");
		TEST_SKIP();
	}
	group = getgrnam("sessd");
	if (group == NULL) {
		printf("spool-create: SKIP sessd group is not installed\n");
		TEST_SKIP();
	}
	ASSERT_TRUE(root != NULL);
	(void)snprintf(path, sizeof(path), "%s/spool", root);
	ASSERT_EQ_INT(sessd_spool_init(&spool, path), 0);
	ASSERT_EQ_INT(stat(path, &info), 0);
	ASSERT_EQ_INT((int)info.st_uid, 0);
	ASSERT_EQ_INT((int)info.st_gid, (int)group->gr_gid);
	ASSERT_EQ_INT((int)(info.st_mode & (mode_t)07777U), 02770);
	ASSERT_EQ_INT(rmdir(path), 0);
	remove_directory(root);
	return 0;
}

static int
shadow_join(const char *directory, const char *name, char *out, size_t size)
{
	size_t directory_length = strlen(directory);
	size_t name_length = strlen(name);
	size_t index;

	if (directory_length + 1U + name_length + 1U > size) {
		return -ENAMETOOLONG;
	}
	for (index = 0; index < directory_length; ++index) {
		out[index] = directory[index];
	}
	out[directory_length] = '/';
	for (index = 0; index < name_length; ++index) {
		out[directory_length + 1U + index] = name[index];
	}
	out[directory_length + 1U + name_length] = '\0';
	return 0;
}

static int
test_replay_does_not_duplicate_shadow(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	struct sessd_spool           spool;
	struct sessd_shadow_config   shadow_config = { 0 };
	struct sessd_shadow         *shadow = NULL;
	struct stat                  info;
	char                         template[] = "/tmp/sessd-spool-shadow-XXXXXX";
	char                        *directory = mkdtemp(template);
	char                         event_id[SESSD_UUID_STR_LEN];
	char                         wtmp_path[SESSD_MAX_PATH_LEN];
	int64_t                      now_us = 0;

	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(shadow_join(directory, "wtmp", wtmp_path, sizeof(wtmp_path)), 0);
	shadow_config.wtmp_enabled = true;
	for (size_t index = 0; index <= strlen(wtmp_path); ++index) {
		shadow_config.wtmp_path[index] = wtmp_path[index];
	}
	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
	ASSERT_EQ_INT(sessd_shadow_init(&shadow_config, &shadow), 0);
	ASSERT_TRUE(shadow != NULL);
	ASSERT_EQ_INT(sessd_time_now_us(&now_us), 0);
	ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
	ASSERT_EQ_INT(write_event(&spool, event_id, SESSD_SPOOL_LOGIN_CONFIRMED, "", "alice",
	                          "pts/a", now_us),
	              0);
	ASSERT_EQ_INT(sessd_daemon_spool_replay(db, &manager, shadow, directory), 0);
	ASSERT_EQ_INT(stat(wtmp_path, &info), 0);
	ASSERT_TRUE(info.st_size == (off_t)SESSD_SHADOW_RECORD_SIZE);

	/* The same event id replays idempotently and must not append a second
	 * wtmp login. This is the daemon-crash-after-DB-commit path. */
	ASSERT_EQ_INT(write_event(&spool, event_id, SESSD_SPOOL_LOGIN_CONFIRMED, "", "alice",
	                          "pts/a", now_us),
	              0);
	ASSERT_EQ_INT(sessd_daemon_spool_replay(db, &manager, shadow, directory), 0);
	ASSERT_EQ_INT(stat(wtmp_path, &info), 0);
	ASSERT_TRUE(info.st_size == (off_t)SESSD_SHADOW_RECORD_SIZE);

	sessd_shadow_destroy(shadow);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	remove_directory(directory);
	return 0;
}

static int
test_missing_directory(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	char                         template[] = "/tmp/sessd-spool-missing-XXXXXX";
	char                        *directory = NULL;
	int                          rc;

	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);

	/* Use a unique path so a stale directory left behind by an earlier run
	 * (e.g. owned by a different uid/gid with mode 0000/2770) cannot turn
	 * this into a permissions failure. mkdtemp creates the directory, then we
	 * remove it so the replay genuinely sees a missing path. */
	directory = mkdtemp(template);
	ASSERT_TRUE(directory != NULL);
	remove_directory(directory);
	ASSERT_TRUE(stat(directory, &(struct stat){ 0 }) != 0);

	rc = sessd_daemon_spool_replay(db, &manager, NULL, directory);

	/* A missing spool directory is not an error. Depending on the platform
	 * and environment sessd_spool_init() may create it and return 0, report
	 * the missing path as -ENOENT/-ENOTDIR, or - when a root-owned directory
	 * was recreated with ownership this euid cannot adopt (common under
	 * rootful containers/musl) - return -EACCES. All of these mean "nothing
	 * to replay"; we must NOT see any other error. */
	ASSERT_TRUE(rc == 0 || rc == -ENOENT || rc == -ENOTDIR || rc == -EACCES);

	ASSERT_EQ_INT(sessd_daemon_spool_replay(NULL, NULL, NULL, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static int
test_empty_spool_directory(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	char                         template[] = "/tmp/sessd-spool-empty-XXXXXX";
	char                        *directory = mkdtemp(template);

	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	ASSERT_EQ_INT(sessd_daemon_spool_replay(db, &manager, NULL, directory), 0);
	ASSERT_EQ_INT((int)count_json(directory), 0);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	remove_directory(directory);
	return 0;
}

static int
test_ten_logins_replay(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	struct sessd_spool           spool;
	struct sessd_session_t      *active = NULL;
	size_t                       count = 0;
	char                         template[] = "/tmp/sessd-spool-ten-XXXXXX";
	char                        *directory = mkdtemp(template);
	int64_t                      now_us = 0;

	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
	ASSERT_EQ_INT(sessd_time_now_us(&now_us), 0);
	for (int index = 0; index < 10; ++index) {
		char event_id[SESSD_UUID_STR_LEN];
		char user[32];
		char tty[32];

		(void)snprintf(user, sizeof(user), "user-%d", index);
		(void)snprintf(tty, sizeof(tty), "pts/%d", index);
		ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
		ASSERT_EQ_INT(write_event(&spool, event_id, SESSD_SPOOL_LOGIN_CONFIRMED, "", user,
		                          tty, now_us + index),
		              0);
	}
	ASSERT_EQ_INT((int)count_json(directory), 10);
	ASSERT_EQ_INT(sessd_daemon_spool_replay(db, &manager, NULL, directory), 0);
	ASSERT_EQ_INT((int)count_json(directory), 0);
	ASSERT_EQ_INT(sessd_db_session_list_active(db, &active, &count), 0);
	ASSERT_EQ_INT((int)count, 10);
	sessd_db_sessions_free(active);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	remove_directory(directory);
	return 0;
}

static int
test_corrupt_between_valid(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	struct sessd_spool           spool;
	struct sessd_session_t      *active = NULL;
	size_t                       count = 0;
	char                         template[] = "/tmp/sessd-spool-mixed-XXXXXX";
	char                        *directory = mkdtemp(template);
	char                         first[SESSD_UUID_STR_LEN];
	char                         second[SESSD_UUID_STR_LEN];
	int64_t                      now_us = 0;

	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
	ASSERT_EQ_INT(sessd_time_now_us(&now_us), 0);
	ASSERT_EQ_INT(sessd_uuid_v7(first), 0);
	ASSERT_EQ_INT(sessd_uuid_v7(second), 0);
	ASSERT_EQ_INT(write_event(&spool, first, SESSD_SPOOL_LOGIN_CONFIRMED, "", "alice", "pts/a",
	                          now_us),
	              0);
	ASSERT_EQ_INT(write_text_file(directory, "corrupt.json", "not json"), 0);
	ASSERT_EQ_INT(write_event(&spool, second, SESSD_SPOOL_LOGIN_CONFIRMED, "", "bob", "pts/b",
	                          now_us),
	              0);

	ASSERT_EQ_INT(sessd_daemon_spool_replay(db, &manager, NULL, directory), 0);
	ASSERT_EQ_INT((int)count_json(directory), 0);
	ASSERT_EQ_INT(sessd_db_session_list_active(db, &active, &count), 0);
	ASSERT_EQ_INT((int)count, 2);
	sessd_db_sessions_free(active);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	remove_directory(directory);
	return 0;
}

static int
test_idempotent_event_id(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	struct sessd_spool           spool;
	struct sessd_login_request   request = { 0 };
	struct sessd_login_response  response;
	struct sessd_session_t      *active = NULL;
	size_t                       count = 0;
	char                         template[] = "/tmp/sessd-spool-dup-XXXXXX";
	char                        *directory = mkdtemp(template);
	char                         event_id[SESSD_UUID_STR_LEN];
	int64_t                      now_us = 0;

	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
	ASSERT_EQ_INT(sessd_time_now_us(&now_us), 0);
	ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);

	request.event_id = event_id;
	request.user = "alice";
	request.tty = "pts/a";
	request.service = "sshd";
	ASSERT_EQ_INT(sessd_session_login_confirmed(&manager, &request, &response), 0);
	ASSERT_EQ_INT(write_event(&spool, event_id, SESSD_SPOOL_LOGIN_CONFIRMED, "", "alice",
	                          "pts/a", now_us),
	              0);
	ASSERT_EQ_INT((int)count_json(directory), 1);
	ASSERT_EQ_INT(sessd_daemon_spool_replay(db, &manager, NULL, directory), 0);
	ASSERT_EQ_INT((int)count_json(directory), 0);
	ASSERT_EQ_INT(sessd_db_session_list_active(db, &active, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	sessd_db_sessions_free(active);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	remove_directory(directory);
	return 0;
}

static int
test_replay_file_cap(void)
{
	struct sessd_spool              spool;
	struct sessd_spool_replay_stats stats = { 0 };
	struct sessd_spool_event        event = { 0 };
	char                            event_id[SESSD_UUID_STR_LEN];
	char                            template[] = "/tmp/sessd-spool-cap-XXXXXX";
	char                           *directory = mkdtemp(template);

	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
	for (size_t index = 0; index < SESSD_SPOOL_MAX_FILES + 1U; ++index) {
		char path[SESSD_MAX_PATH_LEN];
		char name[64];
		int  fd;

		(void)snprintf(name, sizeof(name), "cap-%05zu.json", index);
		ASSERT_EQ_INT(join_path(directory, name, path, sizeof(path)), 0);
		fd = open(path, O_CREAT | O_WRONLY, 0600);
		ASSERT_TRUE(fd >= 0);
		ASSERT_EQ_INT(close(fd), 0);
	}
	ASSERT_EQ_INT((int)count_json(directory), (int)SESSD_SPOOL_MAX_FILES + 1);

	/* A full spool rejects new writes instead of growing without bound: the
	 * directory is root-owned and must not let PAM fill the disk. */
	ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
	for (size_t index = 0; index <= strlen(event_id); ++index) {
		event.event_id[index] = event_id[index];
	}
	event.version = SESSD_SPOOL_EVENT_VERSION;
	event.kind = SESSD_SPOOL_LOGIN_CONFIRMED;
	event.user[0] = 'a';
	event.user[1] = '\0';
	ASSERT_EQ_INT(sessd_spool_write(&spool, &event), -ENOSPC);
	ASSERT_EQ_INT((int)count_json(directory), (int)SESSD_SPOOL_MAX_FILES + 1);

	/* The byte quota counts sidecars as well as events. Use a sparse state
	 * file so the test exercises the 50 MiB boundary without writing 50 MiB. */
	{
		char                     byte_template[] = "/tmp/sessd-spool-bytes-XXXXXX";
		char                    *byte_directory = mkdtemp(byte_template);
		char                     big_path[SESSD_MAX_PATH_LEN];
		struct sessd_spool       byte_spool;
		struct sessd_spool_event second = event;
		int                      fd;

		ASSERT_TRUE(byte_directory != NULL);
		ASSERT_EQ_INT(sessd_spool_init(&byte_spool, byte_directory), 0);
		ASSERT_EQ_INT(sessd_uuid_v7(second.event_id), 0);
		ASSERT_EQ_INT(join_path(byte_directory, "big.state", big_path, sizeof(big_path)),
		              0);
		fd = open(big_path, O_CREAT | O_WRONLY, 0600);
		ASSERT_TRUE(fd >= 0);
		ASSERT_EQ_INT(ftruncate(fd, (off_t)SESSD_SPOOL_MAX_BYTES), 0);
		ASSERT_EQ_INT(close(fd), 0);
		ASSERT_EQ_INT(sessd_spool_write(&byte_spool, &second), -ENOSPC);
		ASSERT_EQ_INT(unlink(big_path), 0);
		remove_directory(byte_directory);
	}

	ASSERT_EQ_INT(sessd_spool_replay(&spool, success_dispatch, NULL, &stats), 0);
	ASSERT_TRUE(stats.truncated);
	ASSERT_EQ_INT((int)stats.processed, (int)SESSD_SPOOL_MAX_FILES);
	ASSERT_EQ_INT((int)count_json(directory), 1);
	remove_directory(directory);
	return 0;
}

static size_t
count_temp_files(const char *directory)
{
	DIR           *dir = opendir(directory);
	struct dirent *entry;
	size_t         count = 0;

	if (dir == NULL) {
		return 0;
	}
	while ((entry = readdir(dir)) != NULL) {
		if (strstr(entry->d_name, ".tmp.") != NULL) {
			count += 1U;
		}
	}
	(void)closedir(dir);
	return count;
}

static int
test_atomic_event_write(void)
{
	struct sessd_spool       spool;
	struct sessd_spool_event event = { 0 };
	char                     template[] = "/tmp/sessd-spool-atomic-XXXXXX";
	char                    *directory = mkdtemp(template);
	char                     final_path[SESSD_MAX_PATH_LEN];
	char                     name[64];

	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
	ASSERT_EQ_INT(sessd_uuid_v7(event.event_id), 0);
	event.version = SESSD_SPOOL_EVENT_VERSION;
	event.kind = SESSD_SPOOL_LOGIN_CONFIRMED;
	event.user[0] = 'a';
	event.user[1] = '\0';

	(void)snprintf(name, sizeof(name), "%s.json", event.event_id);
	ASSERT_EQ_INT(join_path(directory, name, final_path, sizeof(final_path)), 0);

	/* Force a publish failure after the temp file was fully written: link()
	 * fails, and the temp file must be removed. */
	fake_link_failure = true;
	ASSERT_EQ_INT(sessd_spool_write(&spool, &event), -EIO);
	ASSERT_EQ_INT((int)count_temp_files(directory), 0);
	ASSERT_TRUE(access(final_path, F_OK) != 0);
	fake_link_failure = false;

	/* An existing non-regular destination is rejected before writing. */
	ASSERT_EQ_INT(mkdir(final_path, 0700), 0);
	ASSERT_EQ_INT(sessd_spool_write(&spool, &event), -EINVAL);
	ASSERT_EQ_INT((int)count_temp_files(directory), 0);
	ASSERT_EQ_INT(rmdir(final_path), 0);

	ASSERT_EQ_INT(sessd_spool_write(&spool, &event), 0);
	ASSERT_EQ_INT((int)count_temp_files(directory), 0);
	ASSERT_EQ_INT((int)count_json(directory), 1);
	{
		struct stat info;

		ASSERT_EQ_INT(stat(final_path, &info), 0);
		ASSERT_EQ_INT((int)(info.st_mode & (mode_t)0777U), 0640);
	}

	/* A transient replay writes the state sidecar via the same temp pattern.
	 * If rename fails, the state temp must also be removed. */
	fake_rename_failure = true;
	ASSERT_EQ_INT(sessd_spool_replay(&spool, transient_other_dispatch, NULL, NULL), 0);
	ASSERT_EQ_INT((int)count_temp_files(directory), 0);
	fake_rename_failure = false;
	ASSERT_EQ_INT(sessd_spool_replay(&spool, transient_other_dispatch, NULL, NULL), 0);
	ASSERT_EQ_INT((int)count_temp_files(directory), 0);

	remove_directory(directory);
	return 0;
}

/* A logout referring to a session created by a later (UUIDv7-greater) spool
 * login must be kept for another pass, not deleted as permanent. */
static int
test_early_logout_kept_for_later_login(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	struct sessd_spool           spool;
	char                         template[] = "/tmp/sessd-spool-early-XXXXXX";
	char                        *directory = mkdtemp(template);
	char                         logout[SESSD_UUID_STR_LEN];
	char                         login[SESSD_UUID_STR_LEN];
	char                         session_id[SESSD_UUID_STR_LEN];
	int64_t                      now_us = 0;
	size_t                       count = 0;
	struct sessd_session_t      *active = NULL;

	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(sessd_db_open(":memory:", &db), 0);
	ASSERT_EQ_INT(sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US), 0);
	ASSERT_EQ_INT(sessd_time_now_us(&now_us), 0);
	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
	ASSERT_EQ_INT(sessd_uuid_v7(logout), 0);
	ASSERT_EQ_INT(sessd_uuid_v7(login), 0);
	if (strcmp(logout, login) > 0) {
		char swap[SESSD_UUID_STR_LEN];

		memcpy(swap, logout, sizeof(swap));
		memcpy(logout, login, sizeof(swap));
		memcpy(login, swap, sizeof(swap));
	}
	/* The logout's session_id equals the login's event_id (the PAM
	 * no-session-id convention). */
	for (size_t index = 0; index <= strlen(login); ++index) {
		session_id[index] = login[index];
	}
	ASSERT_EQ_INT(write_event(&spool, logout, SESSD_SPOOL_LOGOUT, session_id, "alice", "pts/a",
	                          now_us),
	              0);
	ASSERT_EQ_INT(write_event(&spool, login, SESSD_SPOOL_LOGIN_CONFIRMED, "", "alice", "pts/a",
	                          now_us),
	              0);
	ASSERT_EQ_INT((int)count_json(directory), 2);

	ASSERT_EQ_INT(sessd_daemon_spool_replay(db, &manager, NULL, directory), 0);
	ASSERT_EQ_INT((int)count_json(directory), 1);
	ASSERT_EQ_INT(sessd_db_session_list_active(db, &active, &count), 0);
	ASSERT_EQ_INT((int)count, 1);
	sessd_db_sessions_free(active);

	remove_directory(directory);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_early_logout_kept_for_later_login),
	RUN_TEST(test_startup_replay),
	RUN_TEST(test_startup_replay_login_failed_keeps_session),
	RUN_TEST(test_startup_replay_login_pid_zero),
	RUN_TEST(test_spool_read_error_keeps_event),
	RUN_TEST(test_spool_init_creates_shared_directory),
	RUN_TEST(test_empty_spool_directory),
	RUN_TEST(test_ten_logins_replay),
	RUN_TEST(test_corrupt_between_valid),
	RUN_TEST(test_idempotent_event_id),
	RUN_TEST(test_replay_file_cap),
	RUN_TEST(test_atomic_event_write),
	RUN_TEST(test_missing_directory),
	RUN_TEST(test_replay_does_not_duplicate_shadow),
	RUN_TEST(test_malformed_spool),
	RUN_TEST(test_spool_read_errors),
	RUN_TEST(test_permanent_and_state_failure),
	RUN_TEST(test_event_time_parsing),
};

TEST_MAIN(cases)
