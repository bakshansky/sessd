/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_SPOOL_H
#define SESSD_SPOOL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "sessd/common.h"

/* The spool file must fit one Varlink frame (64 KiB). The file cap and TTL
 * bound disk usage during a long daemon outage; 10,000 events is far above
 * the observed PAM burst rate, and 24 hours/7 days distinguish a normal
 * outage from a longer one. */
#define SESSD_SPOOL_EVENT_VERSION 1
#define SESSD_SPOOL_MAX_FILE_SIZE 65536U
#define SESSD_SPOOL_MAX_FILES 10000U
#define SESSD_SPOOL_MAX_BYTES (50U * 1024U * 1024U)
#define SESSD_SPOOL_DEFAULT_DIR "/var/lib/sessd/spool"
#define SESSD_SPOOL_TTL_US SESSD_USEC_PER_DAY
#define SESSD_SPOOL_DOWN_TTL_US (INT64_C(7) * SESSD_USEC_PER_DAY)
/* Future-timestamp tolerance shared by the spool parser, daemon replay, and
 * the session layer's failed-login window. */
#define SESSD_SPOOL_MAX_FUTURE_SKEW_US (INT64_C(60) * SESSD_USEC_PER_SECOND)

/**
 * enum sessd_spool_kind - operation stored in a spool file.
 *
 * NONE is the zero value and is never written. LOGIN_CONFIRMED records an
 * atomic PAM login. LOGOUT records a logout and carries session_id when known.
 * LOGIN_FAILED records one failed authentication attempt.
 */
enum sessd_spool_kind {
	SESSD_SPOOL_KIND_NONE = 0,
	SESSD_SPOOL_LOGIN_CONFIRMED = 1,
	SESSD_SPOOL_LOGOUT = 2,
	SESSD_SPOOL_LOGIN_FAILED = 3,
};

/**
 * enum sessd_spool_result - replay outcome for one event.
 *
 * SUCCESS removes the event. PERMANENT removes it (the daemon rejected it
 * definitively). TRANSIENT_DOWN keeps it and stops the pass (daemon
 * unreachable). TRANSIENT_OTHER keeps it but may continue with later events
 * (version skew, degraded database, clock skew).
 */
enum sessd_spool_result {
	SESSD_SPOOL_SUCCESS = 0,
	SESSD_SPOOL_PERMANENT = 1,
	SESSD_SPOOL_TRANSIENT_DOWN = 2,
	SESSD_SPOOL_TRANSIENT_OTHER = 3,
};

/**
 * struct sessd_spool_event - on-disk PAM event.
 *
 * All strings are fixed NUL-terminated buffers owned by the struct.
 * version must equal SESSD_SPOOL_EVENT_VERSION; kind selects the operation.
 * event_id is the UUIDv7 idempotency key and the file name; session_id is set
 * for LOGOUT when known, empty otherwise. user/tty/host/service/source_ip/
 * container come from the PAM identity and may be empty. pid and
 * pid_start_ticks identify the session leader (0 when unknown). use_peer_pid
 * records that a live login/failure relied on SO_PEERCRED; replay always sends
 * false because the original peer process is gone. boot_id is the boot at login
 * time. timestamp_us is the original login time in microseconds, preserved so
 * replay does not rewrite history.
 */
struct sessd_spool_event {
	int                   version;
	enum sessd_spool_kind kind;
	char                  event_id[SESSD_UUID_STR_LEN];
	char                  session_id[SESSD_UUID_STR_LEN];
	char                  user[SESSD_MAX_USER_LEN];
	char                  tty[SESSD_MAX_TTY_LEN];
	char                  host[SESSD_MAX_HOST_LEN];
	char                  service[SESSD_MAX_SERVICE_LEN];
	char                  source_ip[SESSD_MAX_SOURCE_IP_LEN];
	char                  container[SESSD_MAX_CONTAINER_LEN];
	pid_t                 pid;
	int64_t               pid_start_ticks;
	bool                  use_peer_pid;
	char                  boot_id[SESSD_MAX_BOOT_ID_LEN];
	int64_t               timestamp_us;
};

/**
 * struct sessd_spool - initialized spool directory handle.
 *
 * directory is the NUL-terminated path validated/created by
 * sessd_spool_init(). The struct is caller-owned and holds no file descriptor;
 * every operation opens files by path.
 */
struct sessd_spool {
	char directory[SESSD_MAX_PATH_LEN];
};

/**
 * struct sessd_spool_replay_stats - one replay-pass summary.
 *
 * processed counts files examined, removed counts files deleted, kept counts
 * files left for a later pass. truncated is true when the pass stopped early
 * at a transient failure or the file cap.
 */
struct sessd_spool_replay_stats {
	size_t processed;
	size_t removed;
	size_t kept;
	bool   truncated;
};

typedef enum sessd_spool_result (*sessd_spool_dispatch_fn)(void                           *ctx,
                                                           const struct sessd_spool_event *event);

/**
 * sessd_spool_init() - validate or create the spool directory.
 *
 * The spool may contain usernames and authentication failures. The packaged
 * layout is `/var/lib/sessd/spool` mode `2770 root:sessd`: root PAM services
 * write it and the unprivileged sessd daemon reads it through the group. An
 * existing directory must be owned by the caller or accessible through the
 * caller's group and must not be writable by "other"; a private directory is
 * tightened to 0700.
 *
 * @param spool caller-owned spool handle.
 * @param directory spool directory path; created with 0700 when absent.
 *
 * @return 0 on success, -EINVAL for invalid arguments, -ENAMETOOLONG when the
 *         path does not fit, another negative errno on filesystem failure.
 */
int sessd_spool_init(struct sessd_spool *spool, const char *directory);

/**
 * sessd_spool_calculate_usage() - count event files and total bytes.
 *
 * The count is the number of `*.json` event files; bytes include every regular
 * file in the spool directory (events, state sidecars, and leftover temp
 * files) so the 50 MiB quota cannot be bypassed with sidecars.
 *
 * @param spool initialized spool.
 * @param out_files optional; receives the event-file count.
 * @param out_bytes optional; receives the total regular-file bytes.
 *
 * @return 0 on success, -EINVAL for invalid arguments, another negative errno
 *         when the directory cannot be scanned.
 */
int sessd_spool_calculate_usage(const struct sessd_spool *spool, size_t *out_files,
                                uint64_t *out_bytes);

/**
 * sessd_spool_write() - write one event as \<event_id\>.json with O_EXCL.
 *
 * The write is durable (fsync on file and directory) and is a no-op when the
 * event already exists.
 *
 * @param spool initialized spool.
 * @param event event to serialize; strings are borrowed for the call.
 *
 * @return 0 on success (including an existing event), -EINVAL for invalid
 *         arguments, -ENOMEM on allocation failure, another negative errno on
 *         write failure.
 */
int sessd_spool_write(struct sessd_spool *spool, const struct sessd_spool_event *event);

/**
 * sessd_spool_remove() - remove an event and its state file.
 *
 * Missing files are not an error, because replay and cleanup can race with
 * another PAM process removing the same event. Treating ENOENT as failure here
 * would turn a normal race into a spurious warning.
 *
 * @param spool initialized spool.
 * @param event_id event UUID; also the file stem.
 *
 * @return 0 on success (including an already missing event), -EINVAL for
 *         invalid arguments.
 */
int sessd_spool_remove(struct sessd_spool *spool, const char *event_id);

/**
 * sessd_spool_replay() - process *.json in UUIDv7 order.
 *
 * Success and permanent results remove the file. Transient results update the
 * \<event_id\>.state sidecar and keep the event; only TRANSIENT_DOWN stops the
 * pass, while TRANSIENT_OTHER continues with later events. Corrupt files are
 * removed; events written by a newer format version and files with a timestamp
 * ahead of the local clock are skipped without dispatch and kept until a newer
 * daemon or the clock catches up.
 *
 * @param spool initialized spool.
 * @param dispatch callback that classifies one event.
 * @param ctx opaque pointer passed to @p dispatch.
 * @param out optional; receives per-pass counters.
 *
 * @return 0 on success, -EINVAL for invalid arguments, another negative errno
 *         when the spool directory cannot be scanned.
 */
int sessd_spool_replay(struct sessd_spool *spool, sessd_spool_dispatch_fn dispatch, void *ctx,
                       struct sessd_spool_replay_stats *out);

/**
 * sessd_spool_cleanup() - remove aged events.
 *
 * Age comes from the UUIDv7 timestamp, never mtime. A file is removed when it
 * was attempted and is older than 24 hours, or older than 7 days when the last
 * result was a transport outage. Orphaned Logout events are logged.
 *
 * @param spool initialized spool.
 * @param now_us current CLOCK_REALTIME microseconds.
 * @param out_removed optional; receives the number of removed events.
 *
 * @return 0 on success, -EINVAL for invalid arguments, another negative errno
 *         when the spool directory cannot be scanned.
 */
int sessd_spool_cleanup(struct sessd_spool *spool, int64_t now_us, size_t *out_removed);

/**
 * sessd_spool_parse_event() - parse one spool JSON object.
 *
 * The buffer must be NUL-terminated. This is the same parser used by
 * sessd_spool_replay() and the fuzz harness; it validates version, kind,
 * required fields, and field widths without touching the filesystem.
 *
 * @param buffer NUL-terminated JSON text.
 * @param event receives the parsed event; zeroed fields are caller-owned.
 *
 * @return 0 on success, -EINVAL for malformed input, -ENOTSUP for a newer
 *         event version, -EAGAIN when timestamp_us is ahead of the local
 *         clock (a wall-clock step: keep for later replay, not corrupt).
 */
int sessd_spool_parse_event(const char *buffer, struct sessd_spool_event *event);

/**
 * sessd_spool_event_time_us() - extract the UUIDv7 timestamp in microseconds.
 *
 * Cleanup uses the embedded timestamp instead of mtime so a copied or restored
 * spool file keeps its original age.
 *
 * @param event_id event UUID.
 * @param out_us receives the embedded timestamp in microseconds.
 *
 * @return 0 on success, -EINVAL for malformed input.
 */
int sessd_spool_event_time_us(const char *event_id, int64_t *out_us);

#endif /* SESSD_SPOOL_H */
