/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "sessd/pid_monitor.h"

static void
sleep_milliseconds(long milliseconds)
{
	struct timespec request;

	request.tv_sec = milliseconds / 1000L;
	request.tv_nsec = (milliseconds % 1000L) * 1000000L;
	while (nanosleep(&request, &request) != 0 && errno == EINTR) {
	}
}

static bool
has_net_admin(void)
{
	static const char path[] = "/proc/self/status";
	char              buffer[4096];
	char             *cursor;
	FILE             *stream;
	size_t            count;

	stream = fopen(path, "r");
	if (stream == NULL) {
		return false;
	}
	count = fread(buffer, 1U, sizeof(buffer) - 1U, stream);
	(void)fclose(stream);
	buffer[count] = '\0';
	cursor = strstr(buffer, "CapEff:");
	if (cursor == NULL) {
		return false;
	}
	cursor += strlen("CapEff:");
	{
		unsigned long long capabilities = strtoull(cursor, NULL, 16);

		return (capabilities & (UINT64_C(1) << 12U)) != 0U;
	}
}

int
main(void)
{
	const struct sessd_pid_monitor_ops *ops = sessd_pid_monitor_default_ops();
	pid_t                               child;
	int                                 fd;

	if (!has_net_admin()) {
		printf("1..1\n");
		printf("ok 1 - netlink exit event # SKIP requires rootful runner "
		       "(CAP_NET_ADMIN)\n");
		// 77 is Meson's SKIP status: a capability-gated test must not be
		// counted as a PASS on a rootless runner.
		return 77;
	}

	fd = ops->netlink_open();
	if (fd < 0) {
		if (fd == -EPERM || fd == -EACCES) {
			printf("1..1\n");
			printf("ok 1 - netlink exit event # SKIP requires rootful runner "
			       "(CAP_NET_ADMIN)\n");
			return 77;
		}
		printf("1..1\n");
		printf("not ok 1 - netlink open failed: %s\n", strerror(-fd));
		return 1;
	}

	child = fork();
	if (child < 0) {
		ops->netlink_close(fd);
		printf("1..1\n");
		printf("not ok 1 - fork failed\n");
		return 1;
	}
	if (child == 0) {
		_exit(0);
	}

	for (int attempt = 0; attempt < 200; ++attempt) {
		pid_t   pid = 0;
		int64_t start_ticks = 0;
		bool    has_start_ticks = false;
		int     rc = ops->netlink_recv(fd, &pid, &start_ticks, &has_start_ticks);

		if (rc == 1 && pid == child) {
			(void)waitpid(child, NULL, 0);
			ops->netlink_close(fd);
			printf("1..1\n");
			printf("ok 1 - netlink exit event\n");
			return 0;
		}
		if (rc < 0 && rc != -EINTR && rc != -ENOBUFS) {
			break;
		}
		sleep_milliseconds(10L);
	}

	(void)waitpid(child, NULL, 0);
	ops->netlink_close(fd);
	printf("1..1\n");
	printf("not ok 1 - no netlink exit event for child\n");
	return 1;
}
