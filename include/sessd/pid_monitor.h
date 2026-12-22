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

/* Polling is a fallback for lost netlink events; 30 seconds bounds the
 * recovery latency without busy-looping. 4096 bytes fits the kernel's
 * connector message plus a small batch of exit records. */
#define SESSD_PID_POLL_INTERVAL_MS 30000
#define SESSD_PID_NETLINK_BUFFER_SIZE 4096U

struct sessd_pid_monitor;

/**
 * struct sessd_pid_monitor_ops - injectable kernel and /proc operations.
 *
 * Tests replace these to simulate exits, PID reuse, EPERM, and netlink
 * backpressure without privileges.
 */
struct sessd_pid_monitor_ops {
	int (*read_boot_id)(char *out, size_t size);
	int (*read_start_ticks)(pid_t pid, int64_t *out);
	int (*probe_alive)(pid_t pid);
	int (*netlink_open)(void);
	int (*netlink_recv)(int fd, pid_t *pid, int64_t *start_ticks, bool *has_start_ticks);
	void (*netlink_close)(int fd);
};

/**
 * struct sessd_pid_monitor - PID monitor state owned by main().
 *
 * db and session are borrowed and must outlive the monitor; ops is the
 * injectable /proc and netlink surface. boot_id is the current boot at
 * initialization. netlink_fd is -1 when the connector is unavailable.
 * next_poll_ms, next_maintenance_ms, and next_abort_ms are absolute
 * CLOCK_MONOTONIC deadlines. The struct is single-threaded and not safe for
 * concurrent use.
 */
struct sessd_pid_monitor {
	struct sessd_db                    *db;
	struct sessd_session_manager       *session;
	const struct sessd_pid_monitor_ops *ops;
	char                                boot_id[SESSD_MAX_BOOT_ID_LEN];
	int                                 netlink_fd;
	int64_t                             next_poll_ms;
	int64_t                             next_maintenance_ms;
	int64_t                             next_abort_ms;
};

/**
 * sessd_pid_monitor_default_ops() - production /proc and netlink operations.
 *
 * @return a static operations table; never NULL.
 */
const struct sessd_pid_monitor_ops *sessd_pid_monitor_default_ops(void);

/**
 * sessd_pid_monitor_init() - initialize the monitor and arm its timers.
 * @param monitor caller-owned monitor.
 * @param db open database.
 * @param session session state machine.
 * @param ops optional operations table; NULL selects the production implementation.
 * @param now_ms CLOCK_MONOTONIC milliseconds, or 0 to read the clock.
 *
 * Netlink failure (for example EPERM without CAP_NET_ADMIN) is logged and is
 * not fatal: the fallback /proc poll still runs.
 *
 * @return 0 on success, -EINVAL on invalid arguments.
 */
int sessd_pid_monitor_init(struct sessd_pid_monitor *monitor, struct sessd_db *db,
                           struct sessd_session_manager       *session,
                           const struct sessd_pid_monitor_ops *ops, int64_t now_ms);

/**
 * sessd_pid_monitor_destroy() - close the netlink socket and clear state.
 * @param monitor initialized monitor; NULL is a no-op.
 */
void sessd_pid_monitor_destroy(struct sessd_pid_monitor *monitor);

/**
 * sessd_pid_monitor_netlink_fd() - netlink descriptor.
 * @param monitor initialized monitor.
 * @return the descriptor, or -1 when unavailable or the monitor is NULL.
 */
int sessd_pid_monitor_netlink_fd(const struct sessd_pid_monitor *monitor);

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
 * sessd_pid_monitor_handle_exit() - close sessions matching one exited process.
 * @param monitor initialized monitor.
 * @param pid exited process id; values <= 0 match nothing.
 * @param start_ticks process start time when known.
 * @param has_start_ticks false for netlink exits, true for /proc-derived events.
 * @param out_closed optional count of closed sessions.
 *
 * @return 0 on success, negative errno on failure.
 */
int sessd_pid_monitor_handle_exit(struct sessd_pid_monitor *monitor, pid_t pid, int64_t start_ticks,
                                  bool has_start_ticks, int64_t *out_closed);

/**
 * sessd_pid_monitor_netlink_drain() - consume queued exit events until EAGAIN.
 *
 * ENOBUFS is logged and swallowed: the kernel dropped events under load, and
 * the next /proc poll closes whatever is left. EINTR retries.
 *
 * The loop is bounded to 256 iterations so a fork storm cannot starve the
 * event loop: remaining datagrams stay queued and wake the next poll().
 *
 * @param monitor initialized monitor.
 * @param out_closed optional; receives the number of closed sessions.
 *
 * @return 0 on success. ENOBUFS does not fail the call.
 */
int sessd_pid_monitor_netlink_drain(struct sessd_pid_monitor *monitor, int64_t *out_closed);

/**
 * sessd_pid_monitor_poll_dead() - /proc fallback scan for dead or reused PIDs.
 *
 * ESRCH closes the session. EPERM means the process exists but belongs to
 * another user/namespace: it is logged at debug and left open. A changed
 * pid_start_ticks means the PID was reused and the old session is closed.
 *
 * @param monitor initialized monitor.
 * @param out_closed optional; receives the number of closed sessions.
 *
 * @return 0 on success, -EINVAL for NULL, another negative errno on failure.
 */
int sessd_pid_monitor_poll_dead(struct sessd_pid_monitor *monitor, int64_t *out_closed);

/**
 * sessd_pid_monitor_run_due() - run fallback polling and timed work when due.
 *
 * Fallback /proc polling and full daily maintenance remain coupled here, but
 * PENDING expiry has its own 60-second deadline (next_abort_ms) so it is never
 * stretched to the maintenance interval. It runs even when full maintenance
 * is skipped on a degraded database.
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

/**
 * sessd_pid_monitor_read_start_ticks() - read field 22 from /proc/\<pid\>/stat.
 *
 * Used by the Varlink dispatcher after SO_PEERCRED to validate a peer PID
 * against PID reuse. Returns -ESRCH when the process is already gone, or
 * another negative errno when the stat file cannot be read or parsed.
 *
 * @param pid process id to inspect.
 * @param out_start_ticks receives field 22 (starttime in clock ticks).
 *
 * @return 0 on success, -EINVAL for NULL output, -ESRCH when the process is
 *         gone, another negative errno on read/parse failure.
 */
int sessd_pid_monitor_read_start_ticks(pid_t pid, int64_t *out_start_ticks);

/**
 * sessd_pid_monitor_parse_stat() - parse /proc/\<pid\>/stat.
 * @param content whole stat file contents.
 * @param out_pid receives field 1.
 * @param out_start_ticks receives field 22 (starttime in clock ticks).
 *
 * The comm field can contain spaces and ')', so a whitespace split from the
 * beginning lands in the middle of the process name and shifts every field
 * after it. Parsing therefore starts after the last ')', which is the only
 * reliable boundary between the comm field and the numeric fields that follow.
 *
 * @return 0 on success, -EINVAL on malformed input.
 */
int sessd_pid_monitor_parse_stat(const char *content, pid_t *out_pid, int64_t *out_start_ticks);

#endif /* SESSD_PID_MONITOR_H */
