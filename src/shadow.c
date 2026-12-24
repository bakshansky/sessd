/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "sessd/shadow.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <utmp.h>

#include "sessd/log.h"
#include "sessd/util_string.h"
#include "sessd/util_time.h"
#include "sessd/util_wtmp.h"

/*
 * The legacy wtmp/btmp record is 384 bytes on the Linux x86_64 ABI. Do not
 * use the host's struct utmp directly: musl's struct utmpx is 400 bytes and is
 * not wire-compatible with glibc. This explicit layout is the on-disk format
 * consumed by util-linux last/lastb and by glibc updwtmp().
 */
struct sessd_utmp_record {
	int16_t ut_type;
	int32_t ut_pid;
	char    ut_line[UT_LINESIZE];
	char    ut_id[4];
	char    ut_user[UT_NAMESIZE];
	char    ut_host[UT_HOSTSIZE];
	struct {
		int16_t e_termination;
		int16_t e_exit;
	} ut_exit;
	int32_t ut_session;
	/* Legacy on-disk time is an unsigned 32-bit count; interpreting it as
	 * signed would turn a post-2038 timestamp into a pre-1970 one. */
	uint32_t tv_sec;
	int32_t  tv_usec;
	int32_t  ut_addr_v6[4];
	char     reserved[20];
};

_Static_assert(sizeof(struct sessd_utmp_record) == SESSD_SHADOW_RECORD_SIZE,
               "legacy utmp record must be 384 bytes");
_Static_assert(SESSD_SHADOW_RECORD_SIZE == SESSD_WTMP_RECORD_SIZE,
               "shadow and wtmp readers must agree on the legacy record size");
_Static_assert(offsetof(struct sessd_utmp_record, ut_pid) == 4U, "legacy utmp pid offset");
_Static_assert(offsetof(struct sessd_utmp_record, ut_line) == 8U, "legacy utmp line offset");
_Static_assert(offsetof(struct sessd_utmp_record, ut_user) == 44U, "legacy utmp user offset");
_Static_assert(offsetof(struct sessd_utmp_record, ut_host) == 76U, "legacy utmp host offset");
_Static_assert(offsetof(struct sessd_utmp_record, ut_session) == 336U,
               "legacy utmp session offset");
_Static_assert(offsetof(struct sessd_utmp_record, tv_sec) == 340U, "legacy utmp time offset");
_Static_assert(_Generic(((struct sessd_utmp_record *)0)->tv_sec, uint32_t: 1, default: 0),
               "legacy utmp tv_sec must be uint32_t (unsigned)");

/**
 * struct sessd_shadow - open legacy wtmp/btmp writers.
 *
 * Owned by main() and created by sessd_shadow_init(); released with
 * sessd_shadow_destroy(). wtmp_path/btmp_path are NUL-terminated copies of the
 * configured paths. wtmp_fd/btmp_fd are -1 when that writer is disabled or
 * failed to open. inotify_fd watches both files for logrotate replacement;
 * wtmp_wd/btmp_wd are the watch descriptors. *_warned suppress repeated
 * post-2038 warnings. The struct is single-threaded.
 */
struct sessd_shadow {
	bool wtmp_enabled;
	bool btmp_enabled;
	char wtmp_path[SESSD_MAX_PATH_LEN];
	char btmp_path[SESSD_MAX_PATH_LEN];
	int  wtmp_fd;
	int  btmp_fd;
	int  inotify_fd;
	int  wtmp_wd;
	int  btmp_wd;
	bool wtmp_warned;
	bool btmp_warned;
};

static void
zero_bytes(void *data, size_t size)
{
	unsigned char *bytes = (unsigned char *)data;

	for (size_t index = 0; index < size; ++index) {
		bytes[index] = 0U;
	}
}

/**
 * copy_legacy_field() - write a PAM value into a fixed legacy field.
 *
 * A value wider than the wtmp/btmp field is truncated and logged; the record
 * is still written so the login event is not lost. Dropping the whole record
 * would make last/lastb disagree with the PAM log, which is worse than a short
 * hostname.
 */
static int
copy_legacy_field(char *destination, size_t size, const char *source, const char *label)
{
	const char *text = source == NULL ? "" : source;

	if (strlen(text) >= size) {
		sessd_log_warn("shadow: %s truncated to %zu bytes for the legacy record\n", label,
		               size - 1U);
	}
	return sessd_copy_fixed(destination, size, text);
}
static const char *
strip_dev_prefix(const char *tty)
{
	if (tty != NULL && strncmp(tty, "/dev/", 5U) == 0) {
		return tty + 5;
	}
	return tty;
}

static void
add_watch(struct sessd_shadow *shadow, int fd, const char *path, int *watch)
{
	int added;

	*watch = -1;
	if (shadow->inotify_fd < 0 || fd < 0) {
		return;
	}
	added = inotify_add_watch(shadow->inotify_fd, path, IN_MOVE_SELF | IN_DELETE_SELF);
	if (added >= 0) {
		*watch = added;
	}
}

static int
open_target(const char *path, bool warned)
{
	int fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW,
	              0664);
	struct stat info;

	if (fd < 0) {
		if (!warned) {
			sessd_log_warn("shadow: cannot open %s: %s\n", path, strerror(errno));
		}
		return -1;
	}
	/* O_NONBLOCK prevents a FIFO from blocking open(); reject any
	 * non-regular target so writes never hang the single-threaded loop. */
	if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode)) {
		int saved = errno;

		(void)close(fd);
		if (!warned) {
			sessd_log_warn("shadow: refusing non-regular target %s: %s\n", path,
			               strerror(saved == 0 ? EIO : saved));
		}
		return -1;
	}
	return fd;
}

static void
close_target(struct sessd_shadow *shadow, int *fd, int *watch)
{
	if (*watch >= 0 && shadow->inotify_fd >= 0) {
		(void)inotify_rm_watch(shadow->inotify_fd, *watch);
	}
	*watch = -1;
	if (*fd >= 0) {
		(void)close(*fd);
	}
	*fd = -1;
}

static void
open_outputs(struct sessd_shadow *shadow)
{
	if (shadow->wtmp_enabled && shadow->wtmp_fd < 0) {
		shadow->wtmp_fd = open_target(shadow->wtmp_path, shadow->wtmp_warned);
		if (shadow->wtmp_fd >= 0) {
			shadow->wtmp_warned = false;
			add_watch(shadow, shadow->wtmp_fd, shadow->wtmp_path, &shadow->wtmp_wd);
		} else {
			shadow->wtmp_warned = true;
		}
	}
	if (shadow->btmp_enabled && shadow->btmp_fd < 0) {
		shadow->btmp_fd = open_target(shadow->btmp_path, shadow->btmp_warned);
		if (shadow->btmp_fd >= 0) {
			shadow->btmp_warned = false;
			add_watch(shadow, shadow->btmp_fd, shadow->btmp_path, &shadow->btmp_wd);
		} else {
			shadow->btmp_warned = true;
		}
	}
}

int
sessd_shadow_init(const struct sessd_shadow_config *config, struct sessd_shadow **out)
{
	struct sessd_shadow *shadow;

	if (config == NULL || out == NULL) {
		return -EINVAL;
	}
	*out = NULL;
	if (!config->wtmp_enabled && !config->btmp_enabled) {
		return 0;
	}
	shadow = calloc(1, sizeof(*shadow));
	if (shadow == NULL) {
		return -ENOMEM;
	}
	shadow->wtmp_enabled = config->wtmp_enabled;
	shadow->btmp_enabled = config->btmp_enabled;
	shadow->wtmp_fd = -1;
	shadow->btmp_fd = -1;
	shadow->inotify_fd = -1;
	shadow->wtmp_wd = -1;
	shadow->btmp_wd = -1;
	if (sessd_strlcpy(shadow->wtmp_path, sizeof(shadow->wtmp_path), config->wtmp_path) != 0 ||
	    sessd_strlcpy(shadow->btmp_path, sizeof(shadow->btmp_path), config->btmp_path) != 0) {
		free(shadow);
		return -EINVAL;
	}

	shadow->inotify_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
	if (shadow->inotify_fd < 0) {
		sessd_log_warn("shadow: inotify unavailable: %s\n", strerror(errno));
	}
	open_outputs(shadow);
	*out = shadow;
	return 0;
}

void
sessd_shadow_destroy(struct sessd_shadow *shadow)
{
	if (shadow == NULL) {
		return;
	}
	close_target(shadow, &shadow->wtmp_fd, &shadow->wtmp_wd);
	close_target(shadow, &shadow->btmp_fd, &shadow->btmp_wd);
	if (shadow->inotify_fd >= 0) {
		(void)close(shadow->inotify_fd);
	}
	free(shadow);
}

int
sessd_shadow_reopen(struct sessd_shadow *shadow)
{
	if (shadow == NULL) {
		return -EINVAL;
	}
	close_target(shadow, &shadow->wtmp_fd, &shadow->wtmp_wd);
	close_target(shadow, &shadow->btmp_fd, &shadow->btmp_wd);
	open_outputs(shadow);
	return 0;
}

int
sessd_shadow_inotify_fd(const struct sessd_shadow *shadow)
{
	return shadow == NULL ? -1 : shadow->inotify_fd;
}

int
sessd_shadow_process_events(struct sessd_shadow *shadow, int revents)
{
	/* Inotify_event contains an int plus alignment padding; casting a
	 * merely char-aligned buffer to it is UB under UBSan. */
	_Alignas(struct inotify_event) char buffer[4096];
	bool                                reopen = false;

	if (shadow == NULL || shadow->inotify_fd < 0 || revents == 0) {
		return 0;
	}
	/* A poll error on the inotify fd means its watch state may be gone even
	 * when no event is readable; reopen is best-effort and keeps the legacy
	 * writer harmless. */
	if (((unsigned int)revents & (unsigned int)(POLLERR | POLLHUP | POLLNVAL)) != 0U) {
		reopen = true;
	}
	for (;;) {
		ssize_t count = read(shadow->inotify_fd, buffer, sizeof(buffer));

		if (count < 0) {
			if (errno == EINTR) {
				continue;
			}
			if (errno == EAGAIN || errno == EWOULDBLOCK) {
				break;
			}
			return -errno;
		}
		if (count == 0) {
			break;
		}
		for (size_t offset = 0; offset < (size_t)count;) {
			const struct inotify_event *event;
			size_t                      event_size;

			/* A malformed/short read can leave a truncated header or a
			 * bogus length. Reject it before dereferencing so ASan/UBSan stay
			 * clean and the loop cannot be steered past the buffer. */
			if ((size_t)count - offset < sizeof(struct inotify_event)) {
				break;
			}
			event = (const struct inotify_event *)(const void *)(buffer + offset);
			event_size = sizeof(*event) + event->len;
			/* event->len is unsigned, so event_size cannot wrap below the
			 * header size; the remaining bound is the only check needed. */
			if (event_size > (size_t)count - offset) {
				break;
			}
			{
				unsigned int mask =
					(unsigned int)event->mask &
					((unsigned int)IN_MOVE_SELF | (unsigned int)IN_DELETE_SELF |
					 (unsigned int)IN_IGNORED | (unsigned int)IN_Q_OVERFLOW);

				if (mask != 0U) {
					reopen = true;
				}
			}
			offset += event_size;
		}
	}
	if (reopen) {
		/* Reopen is best-effort: a hostile or unwritable target must not
		 * turn into an error that aborts the daemon's poll loop. */
		(void)sessd_shadow_reopen(shadow);
	}
	return 0;
}

static int
write_record(int *fd, const char *path, bool *warned, const struct sessd_utmp_record *record)
{
	const char *cursor = (const char *)record;
	size_t      remaining = sizeof(*record);

	if (*fd < 0) {
		*fd = open_target(path, *warned);
		if (*fd < 0) {
			*warned = true;
			return 0;
		}
		*warned = false;
	}
	while (remaining > 0U) {
		ssize_t count = write(*fd, cursor, remaining);

		if (count < 0) {
			int saved_errno;

			if (errno == EINTR) {
				continue;
			}
			saved_errno = errno;
			sessd_log_warn("shadow: write %s: %s\n", path, strerror(saved_errno));
			(void)close(*fd);
			*fd = -1;
			return -saved_errno;
		}
		if (count == 0) {
			/* A zero-length write on a regular file would otherwise
			 * spin forever in this loop. */
			sessd_log_warn("shadow: write %s returned 0 bytes\n", path);
			(void)close(*fd);
			*fd = -1;
			return -EIO;
		}
		cursor += count;
		remaining -= (size_t)count;
	}
	return 0;
}

static int
record_entry(int *fd, const char *path, bool *warned, bool enabled, bool logout,
             const struct sessd_shadow_entry *entry)
{
	struct sessd_utmp_record record;
	int64_t                  now_us = entry->timestamp_us;
	int64_t                  seconds;
	int                      rc;

	if (!enabled) {
		return 0;
	}
	if (now_us == 0) {
		rc = sessd_time_now_us(&now_us);
		if (rc != 0) {
			return rc;
		}
	}
	seconds = now_us / INT64_C(1000000);
	if (seconds < 0 || seconds > (int64_t)UINT32_MAX) {
		sessd_log_warn("shadow: timestamp beyond the legacy 32-bit range, skipping %s\n",
		               path);
		return 0;
	}
	zero_bytes(&record, sizeof(record));
	record.ut_type = (int16_t)(logout ? DEAD_PROCESS : USER_PROCESS);
	record.ut_pid = (int32_t)entry->pid;
	if (copy_legacy_field(record.ut_line, sizeof(record.ut_line), strip_dev_prefix(entry->tty),
	                      "tty") != 0 ||
	    copy_legacy_field(record.ut_user, sizeof(record.ut_user), entry->user, "user") != 0 ||
	    copy_legacy_field(record.ut_host, sizeof(record.ut_host), entry->host, "host") != 0) {
		return -EINVAL;
	}
	record.tv_sec = (uint32_t)seconds;
	record.tv_usec = (int32_t)(now_us % INT64_C(1000000));
	return write_record(fd, path, warned, &record);
}

int
sessd_shadow_record_login(struct sessd_shadow *shadow, const struct sessd_shadow_entry *entry)
{
	if (shadow == NULL) {
		return 0;
	}
	if (entry == NULL) {
		return -EINVAL;
	}
	return record_entry(&shadow->wtmp_fd, shadow->wtmp_path, &shadow->wtmp_warned,
	                    shadow->wtmp_enabled, false, entry);
}

int
sessd_shadow_record_logout(struct sessd_shadow *shadow, const struct sessd_shadow_entry *entry)
{
	if (shadow == NULL) {
		return 0;
	}
	if (entry == NULL) {
		return -EINVAL;
	}
	return record_entry(&shadow->wtmp_fd, shadow->wtmp_path, &shadow->wtmp_warned,
	                    shadow->wtmp_enabled, true, entry);
}

int
sessd_shadow_record_failed(struct sessd_shadow *shadow, const struct sessd_shadow_entry *entry)
{
	if (shadow == NULL) {
		return 0;
	}
	if (entry == NULL) {
		return -EINVAL;
	}
	return record_entry(&shadow->btmp_fd, shadow->btmp_path, &shadow->btmp_warned,
	                    shadow->btmp_enabled, false, entry);
}
