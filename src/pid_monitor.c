/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "sessd/pid_monitor.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include "sessd/common.h"
#include "sessd/db.h"
#include "sessd/log.h"
#include "sessd/maintenance.h"
#include "sessd/session.h"
#include "sessd/util_string.h"
#include "sessd/util_time.h"

#define SESSD_BOOT_ID_PATH "/proc/sys/kernel/random/boot_id"
#define SESSD_MS_PER_SECOND INT64_C(1000)

static int
default_read_boot_id(char *out, size_t size)
{
	char    buffer[SESSD_MAX_BOOT_ID_LEN];
	ssize_t count;
	size_t  length;
	int     fd;

	if (out == NULL || size == 0U) {
		return -EINVAL;
	}
	fd = open(SESSD_BOOT_ID_PATH, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		return -errno;
	}
	count = read(fd, buffer, sizeof(buffer) - 1U);
	if (count < 0) {
		int saved_errno = errno;

		(void)close(fd);
		return -saved_errno;
	}
	(void)close(fd);
	length = (size_t)count;
	while (length > 0U && (buffer[length - 1U] == '\n' || buffer[length - 1U] == '\r')) {
		length -= 1U;
	}
	buffer[length] = '\0';
	if (length == 0U) {
		return -EIO;
	}
	return sessd_strlcpy(out, size, buffer);
}

/* Saturating addition for millisecond deadlines: a clock near INT64_MAX must
 * not invoke signed integer overflow (UB) when scheduling future timers. */
static int64_t
saturating_add_ms(int64_t base, int64_t delta)
{
	if (base >= INT64_MAX - delta) {
		return INT64_MAX;
	}
	return base + delta;
}

static size_t
find_pidfd_slot(const struct sessd_pid_monitor *monitor, int pidfd)
{
	for (size_t index = 0; index < monitor->count; ++index) {
		if (monitor->pidfds[index].pidfd == pidfd) {
			return index;
		}
	}
	return SESSD_MAX_PIDFDS;
}

static void
retire_pidfd_slot(struct sessd_pid_monitor *monitor, size_t index)
{
	if (index >= monitor->count) {
		return;
	}
	(void)close(monitor->pidfds[index].pidfd);
	/* Compact the table so the poll region has no holes and every registered
	 * pidfd remains addressable by index < count(). Clear the vacated tail so
	 * a recycled numeric descriptor can never match a stale slot. */
	for (size_t next = index + 1U; next < monitor->count; ++next) {
		monitor->pidfds[next - 1U] = monitor->pidfds[next];
	}
	monitor->count -= 1U;
	monitor->pidfds[monitor->count] = (struct sessd_pidfd_slot){
		.pidfd = -1,
	};
}

int
sessd_pid_monitor_init(struct sessd_pid_monitor *monitor, struct sessd_db *db,
                       struct sessd_session_manager *session, int64_t now_ms)
{
	int rc;

	if (monitor == NULL || db == NULL || session == NULL) {
		return -EINVAL;
	}
	monitor->db = db;
	monitor->session = session;
	monitor->boot_id[0] = '\0';
	for (size_t index = 0; index < SESSD_MAX_PIDFDS; ++index) {
		monitor->pidfds[index] = (struct sessd_pidfd_slot){
			.pidfd = -1,
		};
	}
	monitor->count = 0U;
	if (now_ms <= 0) {
		rc = sessd_time_now_ms(&now_ms);
		if (rc != 0) {
			return rc;
		}
	}

	rc = default_read_boot_id(monitor->boot_id, sizeof(monitor->boot_id));
	if (rc != 0) {
		sessd_log_warn("pid monitor: cannot read boot id: %s\n", strerror(-rc));
		monitor->boot_id[0] = '\0';
	}

	monitor->next_maintenance_ms = saturating_add_ms(
		now_ms, (int64_t)SESSD_MAINTENANCE_FIRST_DELAY_SEC * SESSD_MS_PER_SECOND);
	/* PENDING expiry is deliberately independent of the daily maintenance
	 * timer: a 60-second window must stay 60 seconds. */
	monitor->next_abort_ms = saturating_add_ms(now_ms, (int64_t)SESSD_MAINTENANCE_ABORT_SEC *
	                                                           SESSD_MS_PER_SECOND);
	return 0;
}

void
sessd_pid_monitor_destroy(struct sessd_pid_monitor *monitor)
{
	if (monitor == NULL) {
		return;
	}
	for (size_t index = 0; index < SESSD_MAX_PIDFDS; ++index) {
		if (monitor->pidfds[index].pidfd >= 0) {
			(void)close(monitor->pidfds[index].pidfd);
		}
		monitor->pidfds[index] = (struct sessd_pidfd_slot){
			.pidfd = -1,
		};
	}
	monitor->count = 0U;
	monitor->boot_id[0] = '\0';
}

const char *
sessd_pid_monitor_boot_id(const struct sessd_pid_monitor *monitor)
{
	return monitor == NULL ? "" : monitor->boot_id;
}

int
sessd_pid_monitor_timeout_ms(const struct sessd_pid_monitor *monitor, int64_t now_ms)
{
	int64_t wait_ms;

	if (monitor == NULL) {
		return -1;
	}
	wait_ms = monitor->next_maintenance_ms - now_ms;
	if (monitor->next_abort_ms - now_ms < wait_ms) {
		wait_ms = monitor->next_abort_ms - now_ms;
	}
	if (wait_ms < 0) {
		return 0;
	}
	if (wait_ms > (int64_t)INT_MAX) {
		return INT_MAX;
	}
	return (int)wait_ms;
}

int
sessd_pid_monitor_register_pidfd(struct sessd_pid_monitor *monitor, int pidfd, pid_t pid)
{
	if (monitor == NULL || pidfd < 0) {
		return -EINVAL;
	}
	if (find_pidfd_slot(monitor, pidfd) < SESSD_MAX_PIDFDS) {
		return -EEXIST;
	}
	if (monitor->count >= SESSD_MAX_PIDFDS) {
		/* Evict the oldest retained descriptor from a closed socket.
		 * Slots bound to a live session are never evicted: losing their
		 * pidfd would leave an open session with no exit notification. */
		size_t oldest = SESSD_MAX_PIDFDS;

		for (size_t index = 0; index < monitor->count; ++index) {
			if (monitor->pidfds[index].retire_due_ms > 0 &&
			    (oldest == SESSD_MAX_PIDFDS ||
			     monitor->pidfds[index].retained_at_ms <
			             monitor->pidfds[oldest].retained_at_ms)) {
				oldest = index;
			}
		}
		if (oldest == SESSD_MAX_PIDFDS) {
			return -ENOSPC;
		}
		retire_pidfd_slot(monitor, oldest);
	}
	monitor->pidfds[monitor->count] = (struct sessd_pidfd_slot){
		.pidfd = pidfd,
		.pid = pid,
		.retire_due_ms = 0,
		.retained_at_ms = 0,
	};
	monitor->count += 1U;
	return 0;
}

int
sessd_pid_monitor_bind_session(struct sessd_pid_monitor *monitor, int pidfd, const char *session_id)
{
	size_t index;

	if (monitor == NULL || pidfd < 0 || session_id == NULL || session_id[0] == '\0' ||
	    strlen(session_id) >= SESSD_UUID_STR_LEN) {
		return -EINVAL;
	}
	index = find_pidfd_slot(monitor, pidfd);
	if (index >= SESSD_MAX_PIDFDS) {
		return -ENOENT;
	}
	return sessd_strlcpy(monitor->pidfds[index].session_id, SESSD_UUID_STR_LEN, session_id);
}

int
sessd_pid_monitor_unbind_session(struct sessd_pid_monitor *monitor, const char *session_id)
{
	if (monitor == NULL || session_id == NULL || session_id[0] == '\0') {
		return -EINVAL;
	}
	for (size_t index = monitor->count; index > 0U; --index) {
		size_t slot = index - 1U;

		if (strcmp(monitor->pidfds[slot].session_id, session_id) == 0) {
			int saved_errno = errno;

			retire_pidfd_slot(monitor, slot);
			errno = saved_errno;
		}
	}
	return 0;
}

int
sessd_pid_monitor_unregister_pidfd(struct sessd_pid_monitor *monitor, int pidfd)
{
	size_t index;

	if (monitor == NULL || pidfd < 0) {
		return -EINVAL;
	}
	index = find_pidfd_slot(monitor, pidfd);
	if (index >= SESSD_MAX_PIDFDS) {
		return -ENOENT;
	}
	retire_pidfd_slot(monitor, index);
	return 0;
}

int
sessd_pid_monitor_retain_pidfd(struct sessd_pid_monitor *monitor, int pidfd, int64_t deadline_ms)
{
	size_t index;

	if (monitor == NULL || pidfd < 0 || deadline_ms <= 0) {
		return -EINVAL;
	}
	index = find_pidfd_slot(monitor, pidfd);
	if (index >= SESSD_MAX_PIDFDS) {
		return -ENOENT;
	}
	monitor->pidfds[index].retire_due_ms = deadline_ms;
	if (monitor->pidfds[index].retained_at_ms == 0) {
		int64_t now_ms = 0;

		if (sessd_time_now_ms(&now_ms) != 0) {
			now_ms = deadline_ms - SESSD_PIDFD_RETAIN_MS;
		}
		monitor->pidfds[index].retained_at_ms = now_ms;
	}
	return 0;
}

int
sessd_pid_monitor_retire_due(struct sessd_pid_monitor *monitor, int64_t now_ms)
{
	if (monitor == NULL || now_ms <= 0) {
		return -EINVAL;
	}
	/* Walk backwards because retire_pidfd_slot() compacts the table. */
	for (size_t index = monitor->count; index > 0U; --index) {
		size_t slot = index - 1U;

		if (monitor->pidfds[slot].retire_due_ms > 0 &&
		    monitor->pidfds[slot].retire_due_ms <= now_ms) {
			int saved_errno = errno;

			retire_pidfd_slot(monitor, slot);
			errno = saved_errno;
		}
	}
	return 0;
}

int
sessd_pid_monitor_pidfd_at(const struct sessd_pid_monitor *monitor, size_t index)
{
	if (monitor == NULL || index >= monitor->count || index >= SESSD_MAX_PIDFDS) {
		return -1;
	}
	return monitor->pidfds[index].pidfd;
}

size_t
sessd_pid_monitor_pidfd_count(const struct sessd_pid_monitor *monitor)
{
	return monitor == NULL ? 0U : monitor->count;
}

int
sessd_pid_monitor_handle_pidfd_exit(struct sessd_pid_monitor *monitor, int pidfd,
                                    int64_t *out_closed)
{
	char    session_id[SESSD_UUID_STR_LEN];
	size_t  index;
	int64_t closed = 0;
	int     rc;

	if (out_closed != NULL) {
		*out_closed = 0;
	}
	if (monitor == NULL || monitor->db == NULL || pidfd < 0) {
		return -EINVAL;
	}
	index = find_pidfd_slot(monitor, pidfd);
	if (index >= SESSD_MAX_PIDFDS) {
		return -ENOENT;
	}
	(void)sessd_strlcpy(session_id, sizeof(session_id), monitor->pidfds[index].session_id);
	/* Retire the pidfd before touching the database: the descriptor must leave
	 * the poll set even if the close fails or the slot is re-entered. */
	retire_pidfd_slot(monitor, index);
	if (session_id[0] == '\0') {
		return 0;
	}
	rc = sessd_db_session_close_by_session_id(monitor->db, session_id, &closed);
	if (out_closed != NULL) {
		*out_closed = closed;
	}
	if (rc != 0) {
		sessd_log_warn("pid monitor: close session %s failed: %s\n", session_id,
		               strerror(-rc));
		return rc;
	}
	if (closed > 0) {
		sessd_log_info("pid monitor: closed %lld session(s) via pidfd\n",
		               (long long)closed);
	}
	return 0;
}

/**
 * sessd_pid_monitor_run_due() - service all deadline-driven work.
 *
 * next_abort_ms is included in the poll timeout so the 60-second PENDING
 * expiry is never collapsed into the daily maintenance deadline. PENDING
 * expiry runs first and is not skipped when full maintenance would be skipped
 * on a degraded database.
 */
int
sessd_pid_monitor_run_due(struct sessd_pid_monitor *monitor, int64_t now_ms, int64_t now_us,
                          struct sessd_maintenance_result *out_maintenance)
{
	int rc;

	if (monitor == NULL) {
		return -EINVAL;
	}
	if (out_maintenance != NULL) {
		*out_maintenance = (struct sessd_maintenance_result){ 0 };
	}
	if (now_ms >= monitor->next_abort_ms) {
		int64_t aborted = 0;

		rc = sessd_maintenance_abort_expired(monitor->session, now_us, &aborted);
		if (rc != 0) {
			return rc;
		}
		if (aborted > 0 && out_maintenance != NULL) {
			out_maintenance->aborted += aborted;
		}
		monitor->next_abort_ms = saturating_add_ms(
			now_ms, (int64_t)SESSD_MAINTENANCE_ABORT_SEC * SESSD_MS_PER_SECOND);
	}
	if (now_ms >= monitor->next_maintenance_ms) {
		struct sessd_maintenance_result result = { 0 };

		rc = sessd_maintenance_run(monitor->db, monitor->session, monitor->boot_id, now_us,
		                           &result);
		if (rc != 0) {
			return rc;
		}
		if (out_maintenance != NULL) {
			/* A full pass also aborts PENDING rows; accumulate rather than
			 * overwrite the count from the short abort timer above. */
			out_maintenance->aborted += result.aborted;
			out_maintenance->pruned += result.pruned;
			out_maintenance->recovered += result.recovered;
		}
		monitor->next_maintenance_ms = saturating_add_ms(
			now_ms, SESSD_MAINTENANCE_INTERVAL_SEC * SESSD_MS_PER_SECOND);
		sessd_log_info("maintenance: aborted=%lld pruned=%lld recovered=%lld\n",
		               (long long)result.aborted, (long long)result.pruned,
		               (long long)result.recovered);
	}
	return 0;
}
