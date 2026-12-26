/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_PID_MONITOR_H
#define SESSD_PID_MONITOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "sessd/common.h"
#include "sessd/db.h"
#include "sessd/maintenance.h"
#include "sessd/session.h"
#include "sessd/varlink.h"

/* One fixed pidfd slot per Varlink connection: each accepted socket owns at
 * most one peer pidfd, obtained with SO_PEERPIDFD at accept(2). */
#define SESSD_MAX_PIDFDS SESSD_MAX_CONNECTIONS
/* A Varlink call closes its socket immediately while a PAM session can stay
 * alive for minutes. Keep its peer pidfd for this bounded grace period so a
 * short-lived process exit is still observed via poll(pidfd), without letting
 * the fixed pidfd table fill up with descriptors from long-lived sessions. */
#define SESSD_PIDFD_RETAIN_MS INT64_C(500)

struct sessd_pid_monitor;

/**
 * struct sessd_pidfd_slot - one registered peer pidfd and its bound session.
 *
 * pidfd is -1 for a free slot. pid is the log-only peer PID from SO_PEERCRED
 * and is never used to identify or close a session. session_id is the most
 * recently bound UUIDv7 session id for this pidfd; an empty string means no
 * session has been bound yet. A single Varlink connection can confirm more
 * than one session; binding a new id replaces the previous one, so the latest
 * session is the one closed when the pidfd becomes readable.
 */
struct sessd_pidfd_slot {
	int     pidfd;
	char    session_id[SESSD_UUID_STR_LEN];
	pid_t   pid;
	int64_t retire_due_ms;
	int64_t retained_at_ms;
};

/**
 * struct sessd_pid_monitor - pidfd-based PID monitor state owned by main().
 *
 * db and session are borrowed and must outlive the monitor. boot_id is the
 * current boot at initialization. The fixed pidfd table holds up to
 * SESSD_MAX_PIDFDS registered peer descriptors; count is the number of live
 * slots. next_maintenance_ms and next_abort_ms are absolute CLOCK_MONOTONIC
 * deadlines. The struct is single-threaded and not safe for concurrent use.
 */
struct sessd_pid_monitor {
	struct sessd_db              *db;
	struct sessd_session_manager *session;
	char                          boot_id[SESSD_MAX_BOOT_ID_LEN];
	struct sessd_pidfd_slot       pidfds[SESSD_MAX_PIDFDS];
	size_t                        count;
	int64_t                       next_maintenance_ms;
	int64_t                       next_abort_ms;
};

/**
 * sessd_pid_monitor_init() - initialize the monitor and arm its timers.
 * @param monitor caller-owned monitor.
 * @param db open database.
 * @param session session state machine.
 * @param now_ms CLOCK_MONOTONIC milliseconds, or 0 to read the clock.
 *
 * All pidfd slots are initialized to -1 and the current boot id is cached.
 * Pidfds are registered later, one per accepted Varlink connection.
 *
 * @return 0 on success, -EINVAL on invalid arguments.
 */
int sessd_pid_monitor_init(struct sessd_pid_monitor *monitor, struct sessd_db *db,
                           struct sessd_session_manager *session, int64_t now_ms);

/**
 * sessd_pid_monitor_destroy() - close every registered pidfd and clear state.
 * @param monitor initialized monitor; NULL is a no-op.
 */
void sessd_pid_monitor_destroy(struct sessd_pid_monitor *monitor);

/**
 * sessd_pid_monitor_boot_id() - cached boot id.
 * @param monitor initialized monitor, or NULL.
 * @return the NUL-terminated boot id, or "" when unknown.
 */
const char *sessd_pid_monitor_boot_id(const struct sessd_pid_monitor *monitor);

/**
 * sessd_pid_monitor_timeout_ms() - milliseconds until the next due action.
 * @param monitor initialized monitor.
 * @param now_ms CLOCK_MONOTONIC milliseconds.
 *
 * @return the wait in milliseconds (0 when already due), or -1 for NULL.
 */
int sessd_pid_monitor_timeout_ms(const struct sessd_pid_monitor *monitor, int64_t now_ms);

/**
 * sessd_pid_monitor_register_pidfd() - add a peer pidfd to the poll table.
 * @param monitor initialized monitor.
 * @param pidfd peer pidfd from SO_PEERPIDFD, must be >= 0.
 * @param pid log-only peer PID from SO_PEERCRED.
 *
 * The monitor takes ownership of @p pidfd and closes it in destroy() or
 * handle_pidfd_exit(). A duplicate descriptor or a full table is rejected
 * without taking ownership, so the caller still closes @p pidfd on failure.
 *
 * @return 0 on success, -EINVAL for invalid arguments, -EEXIST when @p pidfd
 *         is already registered, -ENOSPC when the table is full.
 */
int sessd_pid_monitor_register_pidfd(struct sessd_pid_monitor *monitor, int pidfd, pid_t pid);

/**
 * sessd_pid_monitor_bind_session() - associate a session id with a pidfd.
 * @param monitor initialized monitor.
 * @param pidfd registered peer pidfd.
 * @param session_id NUL-terminated UUIDv7 session id.
 *
 * A single connection can log in more than one session; the most recently
 * bound session id wins and is the one closed when the pidfd becomes readable.
 *
 * @return 0 on success, -EINVAL for invalid arguments, -ENOENT when @p pidfd
 *         is not registered.
 */
int sessd_pid_monitor_bind_session(struct sessd_pid_monitor *monitor, int pidfd,
                                   const char *session_id);

/**
 * sessd_pid_monitor_unbind_session() - clear the pidfd binding for a session
 * that was closed explicitly via io.sessd.Logout, and retire its descriptor.
 * @param monitor pidfd monitor.
 * @param session_id session id that was closed.
 *
 * @return 0 on success (including when no slot was bound), -EINVAL on bad args.
 */
int sessd_pid_monitor_unbind_session(struct sessd_pid_monitor *monitor, const char *session_id);

/**
 * sessd_pid_monitor_unregister_pidfd() - remove a pidfd without closing sessions.
 * @param monitor initialized monitor.
 * @param pidfd registered peer pidfd.
 *
 * Used when a client slot is reset before the pidfd has signaled exit. The
 * descriptor is closed and removed from the poll set.
 *
 * @return 0 on success, -EINVAL for invalid arguments, -ENOENT when @p pidfd
 *         is not registered.
 */
int sessd_pid_monitor_unregister_pidfd(struct sessd_pid_monitor *monitor, int pidfd);

/**
 * sessd_pid_monitor_retain_pidfd() - keep a peer pidfd after its Varlink
 * socket closes, until its process exits or the retention deadline passes.
 * @param monitor pidfd monitor.
 * @param pidfd registered peer pidfd.
 * @param deadline_ms CLOCK_MONOTONIC deadline in milliseconds.
 *
 * A VARLINK call closes its socket immediately while the PAM process (and its
 * session) may stay alive; retaining the pidfd lets poll(pidfd) close the
 * session when the process eventually exits. A bounded deadline keeps the
 * fixed table from filling up if a peer never exits.
 *
 * @return 0 on success, -ENOENT when the pidfd is not registered.
 */
int sessd_pid_monitor_retain_pidfd(struct sessd_pid_monitor *monitor, int pidfd,
                                   int64_t deadline_ms);

/**
 * sessd_pid_monitor_retire_due() - retire retained pidfds past their deadline.
 * @param monitor pidfd monitor.
 * @param now_ms current CLOCK_MONOTONIC milliseconds.
 *
 * @return 0 on success, a negative errno on a monitor error.
 */
int sessd_pid_monitor_retire_due(struct sessd_pid_monitor *monitor, int64_t now_ms);

/**
 * sessd_pid_monitor_pidfd_at() - descriptor at one table index.
 * @param monitor initialized monitor.
 * @param index slot index below sessd_pid_monitor_pidfd_count().
 *
 * @return the descriptor, or -1 for an invalid or out-of-range index.
 */
int sessd_pid_monitor_pidfd_at(const struct sessd_pid_monitor *monitor, size_t index);

/**
 * sessd_pid_monitor_pidfd_count() - number of registered pidfds.
 * @param monitor initialized monitor, or NULL.
 *
 * @return the number of live slots, 0 for NULL.
 */
size_t sessd_pid_monitor_pidfd_count(const struct sessd_pid_monitor *monitor);

/**
 * sessd_pid_monitor_handle_pidfd_exit() - close the session bound to a pidfd.
 * @param monitor initialized monitor.
 * @param pidfd registered peer pidfd that became readable.
 * @param out_closed optional; receives the number of closed sessions.
 *
 * The session is closed by session_id, never by host PID; the pidfd pins the
 * exact peer process instance, so PID reuse cannot close an unrelated session.
 * The pidfd is always retired and closed, even when no session was bound or the
 * database close fails.
 *
 * @return 0 on success, -EINVAL for invalid arguments, -ENOENT when @p pidfd
 *         is not registered, another negative errno on a database failure.
 */
int sessd_pid_monitor_handle_pidfd_exit(struct sessd_pid_monitor *monitor, int pidfd,
                                        int64_t *out_closed);

/**
 * sessd_pid_monitor_run_due() - run deadline-driven work when due.
 *
 * Full daily maintenance and the 60-second PENDING abort timer are serviced
 * here; PENDING expiry has its own deadline (next_abort_ms) so it is never
 * stretched to the maintenance interval and runs even when full maintenance is
 * skipped on a degraded database.
 *
 * @param monitor initialized monitor.
 * @param now_ms CLOCK_MONOTONIC milliseconds.
 * @param now_us CLOCK_REALTIME microseconds.
 * @param out_maintenance optional maintenance counts.
 *
 * @return 0 on success, negative errno on failure.
 */
int sessd_pid_monitor_run_due(struct sessd_pid_monitor *monitor, int64_t now_ms, int64_t now_us,
                              struct sessd_maintenance_result *out_maintenance);

#endif /* SESSD_PID_MONITOR_H */
