/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "sessd/pid_monitor.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/cn_proc.h>
#include <linux/connector.h>
#include <linux/netlink.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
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
#define SESSD_STAT_BUFFER_SIZE 4096U
#define SESSD_MS_PER_SECOND INT64_C(1000)
/* Bound one netlink drain so a fork storm cannot monopolize the event loop.
 * Excess datagrams stay queued and wake the next poll() iteration; trying to
 * read them all in one go could of blocked shutdown for a long time. */
#define SESSD_NETLINK_DRAIN_LIMIT 256

/**
 * set_fd_flags_or_close() - make a netlink socket close-on-exec and nonblocking.
 *
 * Despite the name, failure does not close the descriptor here: a blocking
 * socket would be worse than a leaked CLOEXEC flag, since it could stall the
 * whole event loop. Callers that fail a subsequent step close it explicitly,
 * which keeps the cleanup in one place.
 */
static void
set_fd_flags_or_close(int fd)
{
	int flags;

	(void)fcntl(fd, F_SETFD, FD_CLOEXEC);
	flags = fcntl(fd, F_GETFL);
	if (flags >= 0) {
		unsigned int updated = (unsigned int)flags | (unsigned int)O_NONBLOCK;

		(void)fcntl(fd, F_SETFL, (int)updated);
	}
}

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

int
sessd_pid_monitor_parse_stat(const char *content, pid_t *out_pid, int64_t *out_start_ticks)
{
	const char *open_paren;
	const char *close_paren;
	const char *cursor;
	char       *end = NULL;
	long        pid_value;
	long long   ticks;
	int         field;

	if (content == NULL || out_pid == NULL || out_start_ticks == NULL) {
		return -EINVAL;
	}
	errno = 0;
	pid_value = strtol(content, &end, 10);
	if (end == content || errno != 0 || pid_value <= 0) {
		return -EINVAL;
	}
	open_paren = strchr(content, '(');
	close_paren = strrchr(content, ')');
	if (open_paren == NULL || close_paren == NULL || close_paren < open_paren) {
		return -EINVAL;
	}

	cursor = close_paren + 1;
	while (*cursor == ' ') {
		++cursor;
	}
	/* cursor is at field 3 (state); advance to field 22 (starttime). The proc
	 * stat comm field can contain spaces, which is why fields are walked from
	 * after the last ')' instead of counted from the start of the line. */
	for (field = 3; field < 22; ++field) {
		while (*cursor != '\0' && *cursor != ' ') {
			++cursor;
		}
		while (*cursor == ' ') {
			++cursor;
		}
		if (*cursor == '\0') {
			return -EINVAL;
		}
	}
	errno = 0;
	ticks = strtoll(cursor, &end, 10);
	if (end == cursor || errno != 0 || ticks < 0) {
		return -EINVAL;
	}
	*out_pid = (pid_t)pid_value;
	*out_start_ticks = (int64_t)ticks;
	return 0;
}

/**
 * build_stat_path() - compose `/proc/<pid>/stat` without snprintf.
 *
 * The pid is a positive integer, so decimal digits are emitted directly into
 * the caller's buffer. The size check includes the suffix's NUL terminator;
 * an undersized buffer is rejected before any byte is written.
 */
static int
build_stat_path(pid_t pid, char *out, size_t size)
{
	static const char prefix[] = "/proc/";
	static const char suffix[] = "/stat";
	char              digits[32];
	size_t            digit_count = 0;
	size_t            position = 0;
	size_t            index;
	unsigned long     value;

	if (pid <= 0 || out == NULL) {
		return -EINVAL;
	}
	value = (unsigned long)pid;
	do {
		digits[digit_count] = (char)('0' + (int)(value % 10U));
		digit_count += 1U;
		value /= 10U;
	} while (value > 0U && digit_count < sizeof(digits));
	if (sizeof(prefix) - 1U + digit_count + sizeof(suffix) > size) {
		return -ENAMETOOLONG;
	}
	for (index = 0; index < sizeof(prefix) - 1U; ++index) {
		out[position++] = prefix[index];
	}
	for (index = 0; index < digit_count; ++index) {
		out[position++] = digits[digit_count - 1U - index];
	}
	for (index = 0; index < sizeof(suffix); ++index) {
		out[position++] = suffix[index];
	}
	return 0;
}

static int
default_read_start_ticks(pid_t pid, int64_t *out)
{
	char    path[64];
	char    buffer[SESSD_STAT_BUFFER_SIZE];
	ssize_t count;
	int     fd;
	pid_t   parsed_pid = 0;
	int64_t ticks = 0;

	if (pid <= 0 || out == NULL) {
		return -EINVAL;
	}
	if (build_stat_path(pid, path, sizeof(path)) != 0) {
		return -EINVAL;
	}
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		if (errno == ENOENT || errno == ESRCH) {
			return -ESRCH;
		}
		if (errno == EACCES) {
			return -EPERM;
		}
		return -errno;
	}
	count = read(fd, buffer, sizeof(buffer) - 1U);
	if (count < 0) {
		int saved_errno = errno;

		(void)close(fd);
		return -saved_errno;
	}
	(void)close(fd);
	buffer[count] = '\0';
	if (sessd_pid_monitor_parse_stat(buffer, &parsed_pid, &ticks) != 0 || parsed_pid != pid) {
		return -EIO;
	}
	*out = ticks;
	return 0;
}

int
sessd_pid_monitor_read_start_ticks(pid_t pid, int64_t *out_start_ticks)
{
	return default_read_start_ticks(pid, out_start_ticks);
}

static int
default_probe_alive(pid_t pid)
{
	if (pid <= 0) {
		return -ESRCH;
	}
	if (kill(pid, 0) == 0) {
		return 0;
	}
	if (errno == ESRCH) {
		return -ESRCH;
	}
	if (errno == EPERM) {
		return -EPERM;
	}
	return -errno;
}

static int
default_netlink_open(void)
{
	struct sockaddr_nl address = { 0 };
	union {
		struct nlmsghdr alignment;
		unsigned char
			bytes[NLMSG_SPACE(sizeof(struct cn_msg) + sizeof(enum proc_cn_mcast_op))];
	} request = { 0 };
	struct nlmsghdr       *header = (struct nlmsghdr *)request.bytes;
	struct cn_msg         *message = (struct cn_msg *)NLMSG_DATA(header);
	enum proc_cn_mcast_op *operation = (enum proc_cn_mcast_op *)message->data;
	int                    fd;
	ssize_t                sent;

	fd = socket(AF_NETLINK, SOCK_DGRAM, NETLINK_CONNECTOR);
	if (fd < 0) {
		return -errno;
	}
	set_fd_flags_or_close(fd);

	address.nl_family = AF_NETLINK;
	address.nl_pid = (uint32_t)getpid();
	address.nl_groups = CN_IDX_PROC;
	if (bind(fd, (const struct sockaddr *)&address, sizeof(address)) != 0) {
		int rc = -errno;

		(void)close(fd);
		return rc;
	}

	header->nlmsg_len = NLMSG_LENGTH(sizeof(struct cn_msg) + sizeof(enum proc_cn_mcast_op));
	header->nlmsg_type = NLMSG_DONE;
	header->nlmsg_pid = (uint32_t)getpid();
	message->id.idx = CN_IDX_PROC;
	message->id.val = CN_VAL_PROC;
	message->len = (uint16_t)sizeof(enum proc_cn_mcast_op);
	*operation = PROC_CN_MCAST_LISTEN;

	sent = send(fd, request.bytes, header->nlmsg_len, 0);
	if (sent < 0) {
		int rc = -errno;

		(void)close(fd);
		return rc;
	}
	return fd;
}

static int
default_netlink_recv(int fd, pid_t *pid, int64_t *start_ticks, bool *has_start_ticks)
{
	union {
		struct nlmsghdr alignment;
		unsigned char   bytes[SESSD_PID_NETLINK_BUFFER_SIZE];
	} buffer;
	struct nlmsghdr *header;
	ssize_t          length;

	if (fd < 0 || pid == NULL || start_ticks == NULL || has_start_ticks == NULL) {
		return -EINVAL;
	}
	length = recv(fd, buffer.bytes, sizeof(buffer.bytes), 0);
	if (length < 0) {
		if (errno == EINTR) {
			return -EINTR;
		}
		if (errno == EAGAIN || errno == EWOULDBLOCK) {
			return 0;
		}
		if (errno == ENOBUFS) {
			return -ENOBUFS;
		}
		return -errno;
	}

	header = (struct nlmsghdr *)buffer.bytes;
	for (; NLMSG_OK(header, (unsigned int)length); header = NLMSG_NEXT(header, length)) {
		struct cn_msg    *message;
		struct proc_event event = { 0 };

		/* The connector data messages use NLMSG_DONE as their type; only
		 * NLMSG_ERROR and NLMSG_NOOP are control frames here. */
		if (header->nlmsg_type == NLMSG_ERROR || header->nlmsg_type == NLMSG_NOOP) {
			continue;
		}
		/* The header length, not the connector's claimed length, bounds what
		 * was actually received. A truncated frame must never be parsed from
		 * leftover stack bytes. */
		if (header->nlmsg_len <
		    NLMSG_LENGTH(sizeof(struct cn_msg) + sizeof(struct proc_event))) {
			continue;
		}
		message = (struct cn_msg *)NLMSG_DATA(header);
		if (message->id.idx != CN_IDX_PROC || message->id.val != CN_VAL_PROC) {
			continue;
		}
		if (message->len < sizeof(event)) {
			continue;
		}
		/* cn_msg.data is only 4-byte aligned; proc_event requires 8. Copy the
		 * payload into an aligned, zero-initialized local struct. */
		for (size_t index = 0; index < sizeof(event); ++index) {
			((unsigned char *)&event)[index] = message->data[index];
		}
		/* PROC_EVENT_NONZERO_EXIT is an enum value, not a preprocessor macro;
		 * an #ifdef on it was always false and made the branch dead code. */
		if (event.what != PROC_EVENT_EXIT) {
			continue;
		}
		*pid = (pid_t)event.event_data.exit.process_pid;
		*start_ticks = 0;
		*has_start_ticks = false;
		return 1;
	}
	return 0;
}

static void
default_netlink_close(int fd)
{
	if (fd >= 0) {
		(void)close(fd);
	}
}

static const struct sessd_pid_monitor_ops default_ops = {
	.read_boot_id = default_read_boot_id,
	.read_start_ticks = default_read_start_ticks,
	.probe_alive = default_probe_alive,
	.netlink_open = default_netlink_open,
	.netlink_recv = default_netlink_recv,
	.netlink_close = default_netlink_close,
};

const struct sessd_pid_monitor_ops *
sessd_pid_monitor_default_ops(void)
{
	return &default_ops;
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

int
sessd_pid_monitor_init(struct sessd_pid_monitor *monitor, struct sessd_db *db,
                       struct sessd_session_manager       *session,
                       const struct sessd_pid_monitor_ops *ops, int64_t now_ms)
{
	int rc;

	if (monitor == NULL || db == NULL || session == NULL) {
		return -EINVAL;
	}
	monitor->db = db;
	monitor->session = session;
	monitor->ops = ops == NULL ? sessd_pid_monitor_default_ops() : ops;
	monitor->netlink_fd = -1;
	monitor->boot_id[0] = '\0';
	if (now_ms <= 0) {
		rc = sessd_time_now_ms(&now_ms);
		if (rc != 0) {
			return rc;
		}
	}

	rc = monitor->ops->read_boot_id(monitor->boot_id, sizeof(monitor->boot_id));
	if (rc != 0) {
		sessd_log_warn("pid monitor: cannot read boot id: %s\n", strerror(-rc));
		monitor->boot_id[0] = '\0';
	}

	monitor->netlink_fd = monitor->ops->netlink_open();
	if (monitor->netlink_fd < 0) {
		if (monitor->netlink_fd == -EPERM || monitor->netlink_fd == -EACCES) {
			sessd_log_warn("pid monitor: netlink unavailable without CAP_NET_ADMIN, "
			               "using /proc poll\n");
		} else {
			sessd_log_warn("pid monitor: netlink open failed: %s, using /proc poll\n",
			               strerror(-monitor->netlink_fd));
		}
		monitor->netlink_fd = -1;
	}

	monitor->next_poll_ms = saturating_add_ms(now_ms, (int64_t)SESSD_PID_POLL_INTERVAL_MS);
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
	if (monitor->netlink_fd >= 0 && monitor->ops != NULL) {
		monitor->ops->netlink_close(monitor->netlink_fd);
	}
	monitor->netlink_fd = -1;
	monitor->boot_id[0] = '\0';
}

int
sessd_pid_monitor_netlink_fd(const struct sessd_pid_monitor *monitor)
{
	return monitor == NULL ? -1 : monitor->netlink_fd;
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
	wait_ms = monitor->next_poll_ms - now_ms;
	if (monitor->next_maintenance_ms - now_ms < wait_ms) {
		wait_ms = monitor->next_maintenance_ms - now_ms;
	}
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
sessd_pid_monitor_handle_exit(struct sessd_pid_monitor *monitor, pid_t pid, int64_t start_ticks,
                              bool has_start_ticks, int64_t *out_closed)
{
	if (monitor == NULL || monitor->db == NULL) {
		return -EINVAL;
	}
	return sessd_db_session_close_by_pid(monitor->db, pid, start_ticks,
	                                     has_start_ticks && start_ticks > 0, out_closed);
}

/**
 * sessd_pid_monitor_netlink_drain() - consume queued exit events, bounded.
 *
 * Iterations are capped at SESSD_NETLINK_DRAIN_LIMIT (256). Under a fork
 * storm the socket stays readable, so returning here leaves the rest queued
 * for the next poll() instead of blocking signal handling and shutdown.
 */
int
sessd_pid_monitor_netlink_drain(struct sessd_pid_monitor *monitor, int64_t *out_closed)
{
	int64_t      total = 0;
	unsigned int iterations = 0U;

	if (monitor == NULL || monitor->netlink_fd < 0) {
		return 0;
	}
	if (out_closed != NULL) {
		*out_closed = 0;
	}
	while (iterations < SESSD_NETLINK_DRAIN_LIMIT) {
		pid_t   pid = 0;
		int64_t start_ticks = 0;
		bool    has_start_ticks = false;
		int64_t closed = 0;
		int     rc;

		iterations += 1U;
		rc = monitor->ops->netlink_recv(monitor->netlink_fd, &pid, &start_ticks,
		                                &has_start_ticks);
		if (rc == 0) {
			break;
		}
		if (rc == -EINTR) {
			continue;
		}
		if (rc == -ENOBUFS) {
			sessd_log_warn("pid monitor: netlink dropped events (ENOBUFS)\n");
			break;
		}
		if (rc < 0) {
			sessd_log_warn(
				"pid monitor: netlink receive failed: %s, using /proc poll\n",
				strerror(-rc));
			monitor->ops->netlink_close(monitor->netlink_fd);
			monitor->netlink_fd = -1;
			break;
		}
		rc = sessd_pid_monitor_handle_exit(monitor, pid, start_ticks, has_start_ticks,
		                                   &closed);
		if (rc != 0) {
			return rc;
		}
		total += closed;
	}
	if (out_closed != NULL) {
		*out_closed = total;
	}
	return 0;
}

int
sessd_pid_monitor_poll_dead(struct sessd_pid_monitor *monitor, int64_t *out_closed)
{
	struct sessd_open_session_t *sessions = NULL;
	size_t                       count = 0;
	size_t                       index;
	int64_t                      total = 0;
	int                          rc;

	if (monitor == NULL || monitor->db == NULL) {
		return -EINVAL;
	}
	if (out_closed != NULL) {
		*out_closed = 0;
	}
	rc = sessd_db_session_list_open(monitor->db, &sessions, &count);
	if (rc != 0) {
		return rc;
	}
	for (index = 0; index < count; ++index) {
		struct sessd_open_session_t *session = &sessions[index];
		int64_t                      closed = 0;
		int64_t                      ticks = 0;
		int                          probe;

		if (session->pid <= 0) {
			continue;
		}
		probe = monitor->ops->probe_alive(session->pid);
		if (probe == -EPERM) {
			sessd_log_debug("pid monitor: pid %ld alive but not ours\n",
			                (long)session->pid);
			continue;
		}
		if (probe == -ESRCH) {
			rc = sessd_db_session_close_by_pid(monitor->db, session->pid,
			                                   session->pid_start_ticks,
			                                   session->pid_start_ticks > 0, &closed);
			if (rc != 0) {
				free(sessions);
				return rc;
			}
			total += closed;
			continue;
		}
		if (probe != 0) {
			sessd_log_warn("pid monitor: probe pid %ld failed: %s\n",
			               (long)session->pid, strerror(-probe));
			continue;
		}
		rc = monitor->ops->read_start_ticks(session->pid, &ticks);
		if (rc == -ESRCH) {
			rc = sessd_db_session_close_by_pid(monitor->db, session->pid,
			                                   session->pid_start_ticks,
			                                   session->pid_start_ticks > 0, &closed);
			if (rc != 0) {
				free(sessions);
				return rc;
			}
			total += closed;
		} else if (rc == 0 && session->pid_start_ticks > 0 &&
		           ticks != session->pid_start_ticks) {
			rc = sessd_db_session_close_by_pid(monitor->db, session->pid,
			                                   session->pid_start_ticks, true, &closed);
			if (rc != 0) {
				free(sessions);
				return rc;
			}
			total += closed;
		} else if (rc == -EPERM) {
			sessd_log_debug("pid monitor: pid %ld alive but not readable\n",
			                (long)session->pid);
		} else if (rc != 0) {
			sessd_log_warn("pid monitor: cannot read start time for pid %ld: %s\n",
			               (long)session->pid, strerror(-rc));
		}
	}
	sessd_db_open_sessions_free(sessions);
	if (out_closed != NULL) {
		*out_closed = total;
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
	int64_t closed = 0;
	int     rc;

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
		monitor->next_abort_ms =
			now_ms + (int64_t)SESSD_MAINTENANCE_ABORT_SEC * SESSD_MS_PER_SECOND;
	}
	if (now_ms >= monitor->next_poll_ms) {
		rc = sessd_pid_monitor_poll_dead(monitor, &closed);
		if (rc != 0) {
			return rc;
		}
		if (closed > 0) {
			sessd_log_info("pid monitor: closed %lld session(s) via /proc poll\n",
			               (long long)closed);
		}
		monitor->next_poll_ms = now_ms + (int64_t)SESSD_PID_POLL_INTERVAL_MS;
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
		monitor->next_maintenance_ms =
			now_ms + SESSD_MAINTENANCE_INTERVAL_SEC * SESSD_MS_PER_SECOND;
		sessd_log_info("maintenance: aborted=%lld pruned=%lld recovered=%lld\n",
		               (long long)result.aborted, (long long)result.pruned,
		               (long long)result.recovered);
	}
	return 0;
}
