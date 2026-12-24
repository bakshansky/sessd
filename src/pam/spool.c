/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "sessd/spool.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <syslog.h>

#include <jansson.h>
#include <unistd.h>

#include "sessd/common.h"
#include "sessd/log.h"
#include "sessd/util_string.h"
#include "sessd/util_time.h"

#define SESSD_SPOOL_SUFFIX ".json"
#define SESSD_SPOOL_STATE_SUFFIX ".state"
#define SESSD_SPOOL_TMP_SUFFIX ".tmp"
#define SESSD_SPOOL_STATE_ATTEMPTED "replay_attempted"
#define SESSD_SPOOL_STATE_RESULT "last_result"
#define SESSD_SPOOL_STATE_TRANSIENT_DOWN "transient_down"
#define SESSD_SPOOL_STATE_TRANSIENT_OTHER "transient_other"

static bool
is_hex_digit(char value)
{
	return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f') ||
	       (value >= 'A' && value <= 'F');
}

/**
 * spool_event_id_valid() - require the canonical 36-character UUID shape.
 *
 * The event id is a file name and the end-to-end idempotency key at once. An
 * arbitrary string would let a caller escape the spool directory with "../"
 * or collide with another id in the daemon's idempotency lookup on replay,
 * so checking the exact shape up front is cheaper than sanitizing later.
 */
static bool
spool_event_id_valid(const char *event_id)
{
	if (event_id == NULL || strnlen(event_id, SESSD_UUID_STR_LEN) != SESSD_UUID_STR_LEN - 1U) {
		return false;
	}
	for (size_t index = 0; index < SESSD_UUID_STR_LEN - 1U; ++index) {
		if (index == 8U || index == 13U || index == 18U || index == 23U) {
			if (event_id[index] != '-') {
				return false;
			}
		} else if (!is_hex_digit(event_id[index])) {
			return false;
		}
	}
	return true;
}

/**
 * spool_name_safe() - reject path separators in a file stem.
 *
 * Removal must accept arbitrary stems found by readdir (a corrupt
 * "cap-00000.json" still has to be deletable), but it must never join an
 * attacker-controlled path component to the spool dir, hence this check only
 * rejects '/' and not the odd file name.
 */
static bool
spool_name_safe(const char *name)
{
	return name != NULL && name[0] != '\0' && strchr(name, '/') == NULL;
}

static bool
name_has_json_suffix(const char *name)
{
	size_t length = strlen(name);
	size_t suffix_length = strlen(SESSD_SPOOL_SUFFIX);

	return length > suffix_length &&
	       strcmp(name + length - suffix_length, SESSD_SPOOL_SUFFIX) == 0;
}

static int
make_path(const struct sessd_spool *spool, const char *name, const char *suffix, char *out,
          size_t size)
{
	size_t directory_length = strlen(spool->directory);
	size_t name_length = strlen(name);
	size_t suffix_length = strlen(suffix);
	size_t position = 0;

	if (directory_length + 1U + name_length + suffix_length + 1U > size) {
		return -ENAMETOOLONG;
	}
	for (size_t index = 0; index < directory_length; ++index) {
		out[position++] = spool->directory[index];
	}
	out[position++] = '/';
	for (size_t index = 0; index < name_length; ++index) {
		out[position++] = name[index];
	}
	for (size_t index = 0; index < suffix_length; ++index) {
		out[position++] = suffix[index];
	}
	out[position] = '\0';
	return 0;
}

int
sessd_spool_calculate_usage(const struct sessd_spool *spool, size_t *out_files, uint64_t *out_bytes)
{
	DIR           *directory;
	struct dirent *entry;
	size_t         files = 0;
	uint64_t       bytes = 0;

	if (spool == NULL || spool->directory[0] == '\0') {
		return -EINVAL;
	}
	directory = opendir(spool->directory);
	if (directory == NULL) {
		return -errno;
	}
	while ((entry = readdir(directory)) != NULL) {
		char        path[SESSD_MAX_PATH_LEN];
		struct stat info;

		if (name_has_json_suffix(entry->d_name)) {
			files += 1U;
		}
		if (make_path(spool, entry->d_name, "", path, sizeof(path)) != 0) {
			continue;
		}
		if (lstat(path, &info) != 0 || !S_ISREG(info.st_mode) || info.st_size < 0) {
			continue;
		}
		if ((uint64_t)info.st_size > UINT64_MAX - bytes) {
			bytes = UINT64_MAX;
		} else {
			bytes += (uint64_t)info.st_size;
		}
	}
	(void)closedir(directory);
	if (out_files != NULL) {
		*out_files = files;
	}
	if (out_bytes != NULL) {
		*out_bytes = bytes;
	}
	return 0;
}

static int
fsync_directory(const struct sessd_spool *spool)
{
	int fd = open(spool->directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	int rc = 0;

	if (fd < 0) {
		return -errno;
	}
	if (fsync(fd) != 0) {
		rc = -errno;
	}
	(void)close(fd);
	return rc;
}

static int
write_all(int fd, const char *buffer, size_t length)
{
	size_t written = 0;

	while (written < length) {
		ssize_t count = write(fd, buffer + written, length - written);

		if (count < 0) {
			if (errno == EINTR) {
				continue;
			}
			return -errno;
		}
		if (count == 0) {
			return -EIO;
		}
		written += (size_t)count;
	}
	return 0;
}

static int
create_temp_file(char *path_template, const char *data, size_t length)
{
	int fd = mkstemp(path_template);
	int flags;
	int rc;

	if (fd < 0) {
		return -errno;
	}
	flags = fcntl(fd, F_GETFD);
	if (flags < 0) {
		rc = -errno;
		(void)close(fd);
		(void)unlink(path_template);
		return rc;
	}
	if (fcntl(fd, F_SETFD, (int)((unsigned int)flags | (unsigned int)FD_CLOEXEC)) != 0) {
		rc = -errno;
		(void)close(fd);
		(void)unlink(path_template);
		return rc;
	}
	/* PAM writes spool records as root, but the sessd daemon runs unprivileged
	 * and reads them through the shared group. 0640 + a setgid directory makes
	 * that work; a private 0600 file would just be invisible to the daemon. */
	if (fchmod(fd, 0640) != 0) {
		rc = -errno;
		(void)close(fd);
		(void)unlink(path_template);
		return rc;
	}
	rc = write_all(fd, data, length);
	if (rc == 0 && fsync(fd) != 0) {
		rc = -errno;
	}
	if (close(fd) != 0 && rc == 0) {
		rc = -errno;
	}
	if (rc != 0) {
		(void)unlink(path_template);
	}
	return rc;
}

/**
 * write_event_file() - publish a complete event with an atomic link.
 *
 * rename() is tempting, but it would silently replace a concurrent duplicate
 * and lose the O_EXCL guarantee. link() is atomic create-if-absent, so the
 * complete (fsync'ed) temp file shows up as `<event_id>`.json only once and a
 * duplicate keeps the existing WAL record. Any failure removes the temp file;
 * a crash at the wrong moment can leave a ".tmp.XXXXXX" name, which replay
 * ignores because it does not match the event id pattern.
 */
static int
write_event_file(const struct sessd_spool *spool, const char *event_id, const char *final_path,
                 const char *data, size_t length)
{
	char tmp[SESSD_MAX_PATH_LEN];
	int  rc = make_path(spool, event_id, SESSD_SPOOL_SUFFIX SESSD_SPOOL_TMP_SUFFIX ".XXXXXX",
	                    tmp, sizeof(tmp));

	if (rc != 0) {
		return rc;
	}
	rc = create_temp_file(tmp, data, length);
	if (rc != 0) {
		return rc;
	}
	if (link(tmp, final_path) != 0) {
		int         link_error = errno;
		struct stat info;

		(void)unlink(tmp);
		if (link_error != EEXIST) {
			return -link_error;
		}
		if (lstat(final_path, &info) == 0 && S_ISREG(info.st_mode)) {
			return 0;
		}
		return -EINVAL;
	}
	(void)unlink(tmp);
	return 0;
}

static json_t *
event_to_json(const struct sessd_spool_event *event)
{
	json_t *object = json_object();

	if (object == NULL) {
		return NULL;
	}
	if (json_object_set_new(object, "version", json_integer(event->version)) != 0 ||
	    json_object_set_new(object, "kind",
	                        json_string(event->kind == SESSD_SPOOL_LOGIN_CONFIRMED
						    ? "login_confirmed"
						    : (event->kind == SESSD_SPOOL_LOGOUT
							       ? "logout"
							       : "login_failed"))) != 0 ||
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
	return object;
}

static int
event_to_buffer(const struct sessd_spool_event *event, char **out, size_t *out_length)
{
	json_t *object = event_to_json(event);
	char   *dump;
	size_t  length;

	if (object == NULL) {
		return -ENOMEM;
	}
	dump = json_dumps(object, JSON_COMPACT);
	json_decref(object);
	if (dump == NULL) {
		return -ENOMEM;
	}
	length = strlen(dump);
	if (length > SESSD_SPOOL_MAX_FILE_SIZE) {
		free(dump);
		return -E2BIG;
	}
	*out = dump;
	*out_length = length;
	return 0;
}

int
sessd_spool_init(struct sessd_spool *spool, const char *directory)
{
	struct stat info;
	bool        created = false;

	if (spool == NULL || directory == NULL || directory[0] == '\0') {
		return -EINVAL;
	}
	if (sessd_strlcpy(spool->directory, sizeof(spool->directory), directory) != 0) {
		return -ENAMETOOLONG;
	}
	if (mkdir(directory, 0770) == 0) {
		created = true;
	} else if (errno != EEXIST) {
		return -errno;
	}
	if (created) {
		/* Root PAM creates the shared spool for the unprivileged daemon. It
		 * has to be root:sessd 2770: the daemon keeps read access through the
		 * group, and setgid makes new event files inherit that group. A
		 * plain 0700 dir would lock the daemon out completely. */
		if (geteuid() == 0) {
			struct group *group = getgrnam("sessd");

			if (group == NULL) {
				(void)rmdir(directory);
				return -EACCES;
			}
			if (chown(directory, 0, group->gr_gid) != 0) {
				int saved_errno = errno;

				(void)rmdir(directory);
				return -saved_errno;
			}
		}
		if (chmod(directory, 02770) != 0) {
			int saved_errno = errno;

			(void)rmdir(directory);
			return -saved_errno;
		}
	}
	/* Open the directory with O_NOFOLLOW and inspect it through the fd:
	 * lstat(directory) followed by chmod(directory) would be a TOCTOU race,
	 * letting an attacker swap the path between the check and the mode change.
	 * The spool is shared by root PAM writers and the unprivileged daemon,
	 * so either owner or group may match, but a directory writable by "other"
	 * must never be adopted. */
	int dirfd = open(directory, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);

	if (dirfd < 0) {
		return -errno;
	}
	if (fstat(dirfd, &info) != 0) {
		int saved_errno = errno;

		(void)close(dirfd);
		return -saved_errno;
	}
	if (!S_ISDIR(info.st_mode)) {
		(void)close(dirfd);
		return -ENOTDIR;
	}
	{
		bool owner_match = info.st_uid == geteuid();
		bool group_match = info.st_gid == getegid();
		int  rc = 0;

		if (!owner_match && !group_match) {
			rc = -EACCES;
			goto out;
		}
		if ((info.st_mode & (mode_t)0007U) != 0U) {
			mode_t tightened;

			if (!owner_match) {
				rc = -EACCES;
				goto out;
			}
			tightened = (mode_t)(info.st_mode & ~(mode_t)0007U);
			if (fchmod(dirfd, tightened) != 0) {
				rc = -errno;
				goto out;
			}
			info.st_mode = tightened;
		}
		if (owner_match && group_match) {
			/* Shared spool created above is 2770 and must stay group
			 * accessible, while a private daemon dir is tightened to 0700.
			 * Mixing those two cases up breaks either sharing or isolation. */
			if ((info.st_mode & (mode_t)S_ISGID) != 0U &&
			    (info.st_mode & (mode_t)0070U) == (mode_t)0070U) {
				goto out;
			}
			if ((info.st_mode & (mode_t)0077U) != 0U && fchmod(dirfd, 0700) != 0) {
				rc = -errno;
			}
			goto out;
		}
		if (owner_match) {
			/* Root PAM sharing the dir with the sessd group: the daemon
			 * needs rwx on the group bits, and setgid makes new files inherit
			 * the group. Without setgid the daemon can read but files land in
			 * root's group and the next writer cannot manage them. */
			if ((info.st_mode & (mode_t)0070U) != (mode_t)0070U) {
				rc = -EACCES;
				goto out;
			}
			if ((info.st_mode & (mode_t)S_ISGID) == 0U) {
				mode_t shared =
					(mode_t)((info.st_mode & (mode_t)0777U) | (mode_t)S_ISGID);

				if (fchmod(dirfd, shared) != 0) {
					rc = -errno;
				}
			}
			goto out;
		}
		/* Daemon is admitted through its group here; the dir must already be
		 * group-writable and setgid. We are not root and cannot chmod it, so
		 * refuse instead of proceeding with a spool we cannot share. */
		if ((info.st_mode & (mode_t)0070U) != (mode_t)0070U ||
		    (info.st_mode & (mode_t)S_ISGID) == 0U) {
			rc = -EACCES;
		}
out:
		(void)close(dirfd);
		return rc;
	}
}

int
sessd_spool_write(struct sessd_spool *spool, const struct sessd_spool_event *event)
{
	char        path[SESSD_MAX_PATH_LEN];
	char       *buffer = NULL;
	struct stat info;
	size_t      files = 0;
	uint64_t    bytes = 0;
	size_t      length = 0;
	int         rc;

	if (spool == NULL || event == NULL || spool->directory[0] == '\0' ||
	    !spool_event_id_valid(event->event_id)) {
		return -EINVAL;
	}
	rc = make_path(spool, event->event_id, SESSD_SPOOL_SUFFIX, path, sizeof(path));
	if (rc != 0) {
		return rc;
	}
	/* An existing event is already the WAL record, so a duplicate write is a
	 * no-op. Check it before the quota check on purpose: an event that is
	 * already spooled must not get rejected just because the dir filled up
	 * since it was written. */
	if (lstat(path, &info) == 0) {
		return S_ISREG(info.st_mode) ? 0 : -EINVAL;
	}
	if (errno != ENOENT) {
		return -errno;
	}
	rc = sessd_spool_calculate_usage(spool, &files, &bytes);
	if (rc != 0) {
		return rc;
	}
	if (files >= SESSD_SPOOL_MAX_FILES) {
		sessd_log_security(LOG_WARNING, "sessd-pam: spool file quota reached (%zu files)\n",
		                   (size_t)SESSD_SPOOL_MAX_FILES);
		return -ENOSPC;
	}
	rc = event_to_buffer(event, &buffer, &length);
	if (rc != 0) {
		return rc;
	}
	if ((uint64_t)length > (uint64_t)SESSD_SPOOL_MAX_BYTES ||
	    bytes > (uint64_t)SESSD_SPOOL_MAX_BYTES - (uint64_t)length) {
		sessd_log_security(LOG_WARNING,
		                   "sessd-pam: spool byte quota reached (%llu + %zu > %u bytes)\n",
		                   (unsigned long long)bytes, length,
		                   (unsigned int)SESSD_SPOOL_MAX_BYTES);
		free(buffer);
		return -ENOSPC;
	}
	rc = write_event_file(spool, event->event_id, path, buffer, length);
	free(buffer);
	if (rc == 0) {
		(void)fsync_directory(spool);
	}
	return rc;
}

static int
read_spool_file(const char *path, char **out, uid_t *out_uid)
{
	struct stat info;
	int         fd;
	char       *buffer;
	size_t      total = 0;
	int         rc = 0;

	fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
	if (fd < 0) {
		return -errno;
	}
	if (fstat(fd, &info) != 0) {
		rc = -errno;
		(void)close(fd);
		return rc;
	}
	if (!S_ISREG(info.st_mode)) {
		(void)close(fd);
		return -EINVAL;
	}
	/* Trust boundary: replay only files written by root, or by our own uid in
	 * a private test spool. A file planted by some other unprivileged uid has
	 * no business being dispatched as a signed-off audit event, no matter
	 * what the JSON inside says. */
	if (info.st_uid != 0 && info.st_uid != geteuid()) {
		(void)close(fd);
		return -EACCES;
	}
	if (out_uid != NULL) {
		*out_uid = info.st_uid;
	}
	buffer = malloc(SESSD_SPOOL_MAX_FILE_SIZE + 2U);
	if (buffer == NULL) {
		(void)close(fd);
		return -ENOMEM;
	}
	while (total < SESSD_SPOOL_MAX_FILE_SIZE) {
		ssize_t count = read(fd, buffer + total, SESSD_SPOOL_MAX_FILE_SIZE - total);

		if (count < 0) {
			if (errno == EINTR) {
				continue;
			}
			rc = -errno;
			break;
		}
		if (count == 0) {
			break;
		}
		total += (size_t)count;
	}
	if (rc == 0 && total == SESSD_SPOOL_MAX_FILE_SIZE) {
		char extra;

		if (read(fd, &extra, 1U) != 0) {
			rc = -EFBIG;
		}
	}
	(void)close(fd);
	if (rc != 0) {
		free(buffer);
		return rc;
	}
	if (total > SESSD_SPOOL_MAX_FILE_SIZE) {
		total = SESSD_SPOOL_MAX_FILE_SIZE;
	}
	buffer[total] = '\0';
	*out = buffer;
	return 0;
}

static int
json_string_field(json_t *object, const char *key, char *out, size_t size, bool required)
{
	json_t *value = json_object_get(object, key);

	if (value == NULL) {
		if (required) {
			return -EINVAL;
		}
		return sessd_strlcpy(out, size, "") == 0 ? 0 : -ENAMETOOLONG;
	}
	if (!json_is_string(value)) {
		return -EINVAL;
	}
	return sessd_strlcpy(out, size, json_string_value(value)) == 0 ? 0 : -ENAMETOOLONG;
}

static int
json_int64_field(json_t *object, const char *key, int64_t *out, bool required)
{
	json_t *value = json_object_get(object, key);

	if (value == NULL) {
		if (required) {
			return -EINVAL;
		}
		*out = 0;
		return 0;
	}
	if (!json_is_integer(value)) {
		return -EINVAL;
	}
	*out = (int64_t)json_integer_value(value);
	return 0;
}

int
sessd_spool_parse_event(const char *buffer, struct sessd_spool_event *event)
{
	json_error_t error;
	json_t      *object;
	json_t      *version;
	json_t      *kind;
	int          rc = 0;

	object = json_loads(buffer, JSON_REJECT_DUPLICATES, &error);
	if (object == NULL) {
		return -EINVAL;
	}
	if (!json_is_object(object)) {
		json_decref(object);
		return -EINVAL;
	}
	version = json_object_get(object, "version");
	if (!json_is_integer(version)) {
		json_decref(object);
		return -EINVAL;
	}
	if (json_integer_value(version) > SESSD_SPOOL_EVENT_VERSION) {
		json_decref(object);
		return -ENOTSUP;
	}
	if (json_integer_value(version) != SESSD_SPOOL_EVENT_VERSION) {
		json_decref(object);
		return -EINVAL;
	}
	kind = json_object_get(object, "kind");
	if (!json_is_string(kind)) {
		json_decref(object);
		return -EINVAL;
	}
	event->version = SESSD_SPOOL_EVENT_VERSION;
	if (strcmp(json_string_value(kind), "login_confirmed") == 0) {
		event->kind = SESSD_SPOOL_LOGIN_CONFIRMED;
	} else if (strcmp(json_string_value(kind), "logout") == 0) {
		event->kind = SESSD_SPOOL_LOGOUT;
	} else if (strcmp(json_string_value(kind), "login_failed") == 0) {
		event->kind = SESSD_SPOOL_LOGIN_FAILED;
	} else {
		json_decref(object);
		return -EINVAL;
	}
	if (json_string_field(object, "event_id", event->event_id, sizeof(event->event_id), true) !=
	            0 ||
	    json_string_field(object, "session_id", event->session_id, sizeof(event->session_id),
	                      false) != 0 ||
	    json_string_field(object, "user", event->user, sizeof(event->user), true) != 0 ||
	    json_string_field(object, "tty", event->tty, sizeof(event->tty), false) != 0 ||
	    json_string_field(object, "host", event->host, sizeof(event->host), false) != 0 ||
	    json_string_field(object, "service", event->service, sizeof(event->service), false) !=
	            0 ||
	    json_string_field(object, "source_ip", event->source_ip, sizeof(event->source_ip),
	                      false) != 0 ||
	    json_string_field(object, "container", event->container, sizeof(event->container),
	                      false) != 0 ||
	    json_string_field(object, "boot_id", event->boot_id, sizeof(event->boot_id), false) !=
	            0) {
		json_decref(object);
		return -EINVAL;
	}
	{
		int64_t pid = 0;

		if (!spool_event_id_valid(event->event_id)) {
			json_decref(object);
			return -EINVAL;
		}
		rc = json_int64_field(object, "pid", &pid, false);
		if (rc == 0 && (pid < 0 || pid > INT_MAX)) {
			rc = -EINVAL;
		}
		if (rc == 0) {
			event->pid = (pid_t)pid;
			rc = json_int64_field(object, "pid_start_ticks", &event->pid_start_ticks,
			                      false);
			if (rc == 0 && event->pid_start_ticks < 0) {
				rc = -EINVAL;
			}
		}
		if (rc == 0) {
			int64_t now_us = 0;

			rc = json_int64_field(object, "timestamp_us", &event->timestamp_us, false);
			if (rc == 0 && event->timestamp_us < 0) {
				rc = -EINVAL;
			}
			if (rc == 0 && sessd_time_now_us(&now_us) == 0 &&
			    event->timestamp_us > now_us + SESSD_SPOOL_MAX_FUTURE_SKEW_US) {
				/* A wall-clock step is not corruption: keep the event for
				 * later replay instead of deleting it as malformed. */
				rc = -EAGAIN;
			}
		}
	}
	if (rc == 0) {
		json_t *use_peer_pid = json_object_get(object, "use_peer_pid");

		if (use_peer_pid != NULL && !json_is_boolean(use_peer_pid)) {
			rc = -EINVAL;
		} else {
			event->use_peer_pid = json_is_true(use_peer_pid);
		}
	}
	json_decref(object);
	return rc;
}

static int
write_state(const struct sessd_spool *spool, const char *event_id, enum sessd_spool_result result)
{
	struct stat info;
	char        path[SESSD_MAX_PATH_LEN];
	char        tmp[SESSD_MAX_PATH_LEN];
	const char *name = result == SESSD_SPOOL_TRANSIENT_DOWN ? SESSD_SPOOL_STATE_TRANSIENT_DOWN
	                                                        : SESSD_SPOOL_STATE_TRANSIENT_OTHER;
	json_t     *state;
	char       *data;
	int         rc;

	state = json_pack("{s:b,s:s}", SESSD_SPOOL_STATE_ATTEMPTED, 1, SESSD_SPOOL_STATE_RESULT,
	                  name);
	if (state == NULL) {
		return -ENOMEM;
	}
	data = json_dumps(state, JSON_COMPACT);
	json_decref(state);
	if (data == NULL) {
		return -ENOMEM;
	}
	rc = make_path(spool, event_id, SESSD_SPOOL_STATE_SUFFIX, path, sizeof(path));
	if (rc != 0) {
		free(data);
		return rc;
	}
	/* A sidecar planted by a foreign uid is a cleanup hint we must not trust
	 * or take ownership of: read_state() ignores it, and overwriting it here
	 * would promote it to root-owned and make the event eligible for TTL
	 * deletion. */
	if (lstat(path, &info) == 0 && info.st_uid != 0 && info.st_uid != geteuid()) {
		free(data);
		return -EACCES;
	}
	rc = make_path(spool, event_id, SESSD_SPOOL_STATE_SUFFIX SESSD_SPOOL_TMP_SUFFIX ".XXXXXX",
	               tmp, sizeof(tmp));
	if (rc != 0) {
		free(data);
		return rc;
	}
	rc = create_temp_file(tmp, data, strlen(data));
	free(data);
	if (rc != 0) {
		return rc;
	}
	if (rename(tmp, path) != 0) {
		rc = -errno;
		(void)unlink(tmp);
		return rc;
	}
	(void)fsync_directory(spool);
	return 0;
}

/**
 * read_state() - decode the replay state sidecar for cleanup.
 *
 * The sidecar is a cleanup hint, not proof of delivery: a missing, corrupt, or
 * foreign-uid sidecar must never by itself delete a valid event. Parse it as
 * JSON (never strstr) so key order, whitespace, and string values cannot forge
 * "attempted" or silently extend the 24-hour TTL to the 7-day outage TTL.
 */
static void
read_state(const struct sessd_spool *spool, const char *event_id, bool *attempted,
           bool *transient_down)
{
	char        path[SESSD_MAX_PATH_LEN];
	char        buffer[512];
	struct stat info;
	json_t     *object;
	json_t     *value;
	int         fd;
	ssize_t     count;

	*attempted = false;
	*transient_down = false;
	if (make_path(spool, event_id, SESSD_SPOOL_STATE_SUFFIX, path, sizeof(path)) != 0) {
		return;
	}
	fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
	if (fd < 0) {
		return;
	}
	if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) ||
	    (info.st_uid != 0 && info.st_uid != geteuid())) {
		/* A state sidecar written by another unprivileged uid must never
		 * influence cleanup of a root- or self-owned event. */
		(void)close(fd);
		return;
	}
	count = read(fd, buffer, sizeof(buffer) - 1U);
	(void)close(fd);
	if (count <= 0) {
		return;
	}
	buffer[count] = '\0';
	object = json_loads(buffer, JSON_REJECT_DUPLICATES, NULL);
	if (object == NULL || !json_is_object(object)) {
		json_decref(object);
		return;
	}
	value = json_object_get(object, SESSD_SPOOL_STATE_ATTEMPTED);
	if (json_is_true(value)) {
		*attempted = true;
	}
	value = json_object_get(object, SESSD_SPOOL_STATE_RESULT);
	*transient_down = json_is_string(value) &&
	                  strcmp(json_string_value(value), SESSD_SPOOL_STATE_TRANSIENT_DOWN) == 0;
	json_decref(object);
}

int
sessd_spool_remove(struct sessd_spool *spool, const char *event_id)
{
	char path[SESSD_MAX_PATH_LEN];

	if (spool == NULL || !spool_name_safe(event_id) || spool->directory[0] == '\0') {
		return -EINVAL;
	}
	if (make_path(spool, event_id, SESSD_SPOOL_SUFFIX, path, sizeof(path)) == 0) {
		(void)unlink(path);
	}
	if (make_path(spool, event_id, SESSD_SPOOL_STATE_SUFFIX, path, sizeof(path)) == 0) {
		(void)unlink(path);
	}
	return 0;
}

int
sessd_spool_event_time_us(const char *event_id, int64_t *out_us)
{
	uint64_t milliseconds = 0;
	size_t   position = 0;

	if (out_us == NULL || !spool_event_id_valid(event_id)) {
		return -EINVAL;
	}
	for (size_t index = 0; index < 12U; ++index) {
		char         character;
		unsigned int value;

		if (position == 8U || position == 13U) {
			position += 1U;
		}
		character = event_id[position];
		position += 1U;
		if (character >= '0' && character <= '9') {
			value = (unsigned int)(character - '0');
		} else if (character >= 'a' && character <= 'f') {
			value = (unsigned int)(character - 'a') + 10U;
		} else if (character >= 'A' && character <= 'F') {
			value = (unsigned int)(character - 'A') + 10U;
		} else {
			return -EINVAL;
		}
		milliseconds = (milliseconds << 4U) | value;
	}
	if (event_id[8] != '-' || event_id[13] != '-' || event_id[18] != '-' ||
	    event_id[23] != '-') {
		return -EINVAL;
	}
	*out_us = (int64_t)milliseconds * INT64_C(1000);
	return 0;
}

static int
compare_names(const void *left, const void *right)
{
	const char *const *a = (const char *const *)left;
	const char *const *b = (const char *const *)right;

	return strcmp(*a, *b);
}

static int
collect_names(const struct sessd_spool *spool, char ***out_names, size_t *out_count,
              bool *out_truncated)
{
	DIR           *directory;
	struct dirent *entry;
	char         **names = NULL;
	size_t         count = 0;
	size_t         capacity = 0;

	if (out_truncated != NULL) {
		*out_truncated = false;
	}
	directory = opendir(spool->directory);
	if (directory == NULL) {
		return -errno;
	}
	while ((entry = readdir(directory)) != NULL) {
		size_t length = strlen(entry->d_name);

		if (!name_has_json_suffix(entry->d_name)) {
			continue;
		}
		if (count >= SESSD_SPOOL_MAX_FILES) {
			if (out_truncated != NULL) {
				*out_truncated = true;
			}
			break;
		}
		if (count == capacity) {
			size_t new_capacity = capacity == 0U ? 16U : capacity * 2U;
			char **grown =
				(char **)realloc((void *)names, new_capacity * sizeof(*names));

			if (grown == NULL) {
				closedir(directory);
				for (size_t index = 0; index < count; ++index) {
					free(names[index]);
				}
				free((void *)names);
				return -ENOMEM;
			}
			names = grown;
			capacity = new_capacity;
		}
		names[count] = malloc(length + 1U);
		if (names[count] == NULL) {
			closedir(directory);
			for (size_t index = 0; index < count; ++index) {
				free(names[index]);
			}
			free((void *)names);
			return -ENOMEM;
		}
		for (size_t index = 0; index <= length; ++index) {
			names[count][index] = entry->d_name[index];
		}
		count += 1U;
	}
	closedir(directory);
	if (count > 1U) {
		qsort((void *)names, count, sizeof(*names), compare_names);
	}
	*out_names = names;
	*out_count = count;
	return 0;
}

static void
free_names(char **names, size_t count)
{
	for (size_t index = 0; index < count; ++index) {
		free(names[index]);
	}
	free((void *)names);
}

static void
strip_suffix(const char *name, char *out, size_t size)
{
	size_t length = strlen(name);
	size_t suffix_length = strlen(SESSD_SPOOL_SUFFIX);

	if (length <= suffix_length) {
		out[0] = '\0';
		return;
	}
	length -= suffix_length;
	if (length >= size) {
		length = size - 1U;
	}
	for (size_t index = 0; index < length; ++index) {
		out[index] = name[index];
	}
	out[length] = '\0';
}

int
sessd_spool_replay(struct sessd_spool *spool, sessd_spool_dispatch_fn dispatch, void *ctx,
                   struct sessd_spool_replay_stats *out)
{
	char                          **names = NULL;
	size_t                          count = 0;
	struct sessd_spool_replay_stats stats = { 0 };
	int                             rc;

	if (spool == NULL || dispatch == NULL) {
		return -EINVAL;
	}
	bool truncated = false;

	rc = collect_names(spool, &names, &count, &truncated);
	if (rc != 0) {
		return rc;
	}
	stats.truncated = truncated;
	for (size_t index = 0; index < count; ++index) {
		char                     path[SESSD_MAX_PATH_LEN];
		char                     event_id[SESSD_UUID_STR_LEN] = { 0 };
		struct sessd_spool_event event;
		char                    *buffer = NULL;
		enum sessd_spool_result  result;

		strip_suffix(names[index], event_id, sizeof(event_id));
		if (make_path(spool, event_id, SESSD_SPOOL_SUFFIX, path, sizeof(path)) != 0) {
			continue;
		}
		rc = read_spool_file(path, &buffer, NULL);
		if (rc == -ENOENT) {
			continue;
		}
		if (rc != 0) {
			syslog(LOG_AUTH | LOG_WARNING, "sessd-pam: cannot read spool %s: %s",
			       event_id, strerror(-rc));
			if (rc == -EINVAL || rc == -EFBIG || rc == -ELOOP) {
				/* These mean a non-regular file, an oversized event, or a
				 * symlink caught by O_NOFOLLOW; none will ever get valid,
				 * so drop them or they block replay forever. */
				(void)sessd_spool_remove(spool, event_id);
				stats.processed += 1U;
			} else {
				/* EACCES/EIO/ENOMEM are not corruption, just a bad moment.
				 * Keep the durable event so the next pass can try again. */
				stats.kept += 1U;
			}
			continue;
		}
		rc = sessd_spool_parse_event(buffer, &event);
		free(buffer);
		if (rc == -ENOTSUP) {
			/* A newer format version may be understood by a later daemon:
			 * keep the event and continue with the remaining v1 events. */
			stats.kept += 1U;
			continue;
		}
		if (rc == -EAGAIN) {
			/* Future timestamp after a clock step: never dispatch (that
			 * would write an out-of-window event into history) and never
			 * delete; replay once the local clock catches up. */
			stats.kept += 1U;
			continue;
		}
		if (rc != 0 || strcmp(event.event_id, event_id) != 0) {
			/* The in-file id must match the file name: otherwise one file
			 * could impersonate another session and poison idempotency on replay.
			 * There is no safe way to fix it, so drop it as corrupt. */
			syslog(LOG_AUTH | LOG_WARNING, "sessd-pam: corrupt spool %s, dropping",
			       event_id);
			(void)sessd_spool_remove(spool, event_id);
			stats.processed += 1U;
			continue;
		}
		stats.processed += 1U;
		result = dispatch(ctx, &event);
		if (result == SESSD_SPOOL_SUCCESS || result == SESSD_SPOOL_PERMANENT) {
			if (result == SESSD_SPOOL_PERMANENT) {
				syslog(LOG_AUTH | LOG_WARNING,
				       "sessd-pam: permanent failure for %s, dropping", event_id);
			}
			(void)sessd_spool_remove(spool, event_id);
			stats.removed += 1U;
			continue;
		}
		(void)write_state(spool, event_id, result);
		stats.kept += 1U;
		if (result == SESSD_SPOOL_TRANSIENT_DOWN) {
			/* Only an unreachable daemon stalls the pass: TRANSIENT_OTHER
			 * keeps this event for a later pass but lets later events run. */
			stats.truncated = true;
			break;
		}
	}
	free_names(names, count);
	if (out != NULL) {
		*out = stats;
	}
	return 0;
}

int
sessd_spool_cleanup(struct sessd_spool *spool, int64_t now_us, size_t *out_removed)
{
	char **names = NULL;
	size_t count = 0;
	size_t removed = 0;
	int    rc;

	if (spool == NULL) {
		return -EINVAL;
	}
	rc = collect_names(spool, &names, &count, NULL);
	if (rc != 0) {
		return rc;
	}
	for (size_t index = 0; index < count; ++index) {
		char                     path[SESSD_MAX_PATH_LEN];
		char                     event_id[SESSD_UUID_STR_LEN] = { 0 };
		struct sessd_spool_event event;
		char                    *buffer = NULL;
		int64_t                  event_us = 0;
		int64_t                  age_us;
		bool                     attempted = false;
		bool                     transient_down = false;
		int64_t                  limit;

		strip_suffix(names[index], event_id, sizeof(event_id));
		if (make_path(spool, event_id, SESSD_SPOOL_SUFFIX, path, sizeof(path)) != 0) {
			continue;
		}
		rc = read_spool_file(path, &buffer, NULL);
		if (rc != 0) {
			continue;
		}
		rc = sessd_spool_parse_event(buffer, &event);
		free(buffer);
		if (rc == -ENOTSUP || rc == -EAGAIN) {
			continue;
		}
		if (rc != 0 || sessd_spool_event_time_us(event.event_id, &event_us) != 0) {
			(void)sessd_spool_remove(spool, event_id);
			removed += 1U;
			continue;
		}
		age_us = now_us - event_us;
		read_state(spool, event_id, &attempted, &transient_down);
		if (!attempted || age_us <= 0) {
			continue;
		}
		limit = transient_down ? SESSD_SPOOL_DOWN_TTL_US : SESSD_SPOOL_TTL_US;
		if (age_us > limit) {
			if (event.kind == SESSD_SPOOL_LOGOUT) {
				syslog(LOG_AUTH | LOG_WARNING,
				       "sessd-pam: dropping orphaned logout %s after %lld seconds",
				       event_id, (long long)(age_us / INT64_C(1000000)));
			}
			/* sessd_spool_remove() also unlinks the .state sidecar: leaving
			 * it would count against the byte quota and could re-anchor the
			 * 7-day TTL if an event with the same id were ever replayed. */
			(void)sessd_spool_remove(spool, event_id);
			removed += 1U;
		}
	}
	free_names(names, count);
	if (out_removed != NULL) {
		*out_removed = removed;
	}
	return 0;
}
