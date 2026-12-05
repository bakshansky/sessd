/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_SHADOW_H
#define SESSD_SHADOW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "sessd/common.h"

#define SESSD_SHADOW_DEFAULT_WTMP_PATH "/var/log/wtmp"
#define SESSD_SHADOW_DEFAULT_BTMP_PATH "/var/log/btmp"
/* Must match SESSD_WTMP_RECORD_SIZE; shadow.c pins both the size and offsets
 * against the explicit legacy layout. */
#define SESSD_SHADOW_RECORD_SIZE 384U

/**
 * struct sessd_shadow_config - legacy writer configuration.
 *
 * Paths are fixed NUL-terminated buffers owned by the caller; they are copied
 * by sessd_shadow_init(). A disabled writer is not opened at all.
 */
struct sessd_shadow_config {
	bool wtmp_enabled;
	bool btmp_enabled;
	char wtmp_path[SESSD_MAX_PATH_LEN];
	char btmp_path[SESSD_MAX_PATH_LEN];
};

/**
 * struct sessd_shadow_entry - one record to append.
 *
 * Strings are borrowed for the call and may be NULL (treated as empty). tty is
 * written without a leading "/dev/". timestamp_us is microseconds since the
 * epoch; values after the signed 32-bit 2038 boundary are skipped with a
 * warning. pid is stored in the legacy ut_pid field.
 */
struct sessd_shadow_entry {
	const char *user;
	const char *tty;
	const char *host;
	pid_t       pid;
	int64_t     timestamp_us;
};

/**
 * struct sessd_shadow - opaque legacy wtmp/btmp writer handle.
 *
 * Created by sessd_shadow_init() and released with sessd_shadow_destroy().
 * The writer owns its file descriptors and path copies; callers only pass it
 * back to the sessd_shadow_* functions.
 */
struct sessd_shadow;

#ifdef HAVE_SHADOW

/**
 * sessd_shadow_init() - open the optional legacy wtmp/btmp writers.
 *
 * @param config writer configuration; paths are copied.
 * @param out receives the writer, or NULL when both outputs are disabled. The
 *        caller releases it with sessd_shadow_destroy().
 *
 * Both outputs are disabled by default. A file that cannot be opened is
 * logged and left inactive; a shadow failure must never stop daemon.
 *
 * @return 0 on success, -EINVAL for invalid arguments, another negative errno
 *         on allocation failure.
 */
int sessd_shadow_init(const struct sessd_shadow_config *config, struct sessd_shadow **out);

/**
 * sessd_shadow_destroy() - close the watched files and free the writer.
 * @param shadow writer to destroy; NULL is a no-op.
 *
 * The configured paths are copied into the writer and are not freed here.
 */
void sessd_shadow_destroy(struct sessd_shadow *shadow);

/**
 * sessd_shadow_record_login() - append a USER_PROCESS record to wtmp.
 * @param shadow writer, or NULL when disabled.
 * @param entry record fields borrowed for the call.
 *
 * @return 0 on success, -EINVAL for NULL entry, or a negative errno on write
 *         failure.
 */
int sessd_shadow_record_login(struct sessd_shadow *shadow, const struct sessd_shadow_entry *entry);

/**
 * sessd_shadow_record_logout() - append a DEAD_PROCESS record to wtmp.
 * @param shadow writer, or NULL when disabled.
 * @param entry record fields borrowed for the call.
 *
 * @return 0 on success, -EINVAL for NULL entry, or a negative errno on write
 *         failure.
 */
int sessd_shadow_record_logout(struct sessd_shadow *shadow, const struct sessd_shadow_entry *entry);

/**
 * sessd_shadow_record_failed() - append a failed login record to btmp.
 * @param shadow writer, or NULL when disabled.
 * @param entry record fields borrowed for the call.
 *
 * @return 0 on success, -EINVAL for NULL entry, or a negative errno on write
 *         failure.
 */
int sessd_shadow_record_failed(struct sessd_shadow *shadow, const struct sessd_shadow_entry *entry);

/**
 * sessd_shadow_inotify_fd() - inotify descriptor for logrotate detection.
 * @param shadow writer, or NULL when disabled.
 *
 * @return a non-negative fd, or -1 when inotify is unavailable/disabled.
 */
int sessd_shadow_inotify_fd(const struct sessd_shadow *shadow);

/**
 * sessd_shadow_process_events() - drain inotify and reopen rotated files.
 * @param shadow writer.
 * @param revents poll(2) revents mask.
 *
 * @return 0 on success (including NULL/disabled or no events), another
 *         negative errno on an inotify failure.
 */
int sessd_shadow_process_events(struct sessd_shadow *shadow, int revents);

/**
 * sessd_shadow_reopen() - close and reopen both outputs (SIGUSR1 equivalent).
 * @param shadow writer.
 *
 * @return 0 on success, -EINVAL for NULL.
 */
int sessd_shadow_reopen(struct sessd_shadow *shadow);

#else /* !HAVE_SHADOW */

/* A -Dshadow=disabled build has no shadow symbols and no call sites that
 * mutate the legacy files. Keep the call sites type-checked as no-ops. */
#	define sessd_shadow_init(config, out) (-1)
#	define sessd_shadow_destroy(shadow) ((void)(shadow))
#	define sessd_shadow_record_login(shadow, entry) ((void)(shadow), (void)(entry), 0)
#	define sessd_shadow_record_logout(shadow, entry) ((void)(shadow), (void)(entry), 0)
#	define sessd_shadow_record_failed(shadow, entry) ((void)(shadow), (void)(entry), 0)
#	define sessd_shadow_inotify_fd(shadow) ((void)(shadow), -1)
#	define sessd_shadow_process_events(shadow, revents) ((void)(shadow), (void)(revents), 0)
#	define sessd_shadow_reopen(shadow) ((void)(shadow), 0)

#endif /* HAVE_SHADOW */

#endif /* SESSD_SHADOW_H */
