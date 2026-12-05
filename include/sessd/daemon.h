/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_DAEMON_H
#define SESSD_DAEMON_H

#include <stdint.h>

#include "sessd/common.h"

struct sessd_varlink_server;
struct sessd_pid_monitor;
struct sessd_live_state;
struct sessd_shadow;
struct sessd_db;
struct sessd_session_manager;

/**
 * struct daemon_ctx - pointers owned by main() and borrowed by the event loop.
 *
 * daemon_run() fills signal_pipe with a self-pipe and polls the varlink server,
 * PID monitor, live-state bus, and shadow inotify descriptors. It never frees
 * or take ownership of any pointer; main() destroys them after daemon_run()
 * returns.
 *
 * PENDING expiry has its own timer (next_abort_ms) because a 60-second window
 * must not stretch to the daily maintenance interval. When a pid monitor is
 * present it services that timer; otherwise daemon_run() falls back to the
 * standalone timer below so degraded/lost-monitor states never stall all
 * maintenance. db and session are borrowed only for that fallback.
 */
struct daemon_ctx {
	int                           signal_pipe[SESSD_SIGNAL_PIPE_FDS];
	struct sessd_varlink_server  *varlink;
	struct sessd_pid_monitor     *pid_monitor;
	struct sessd_live_state      *live_state;
	struct sessd_shadow          *shadow;
	struct sessd_db              *db;
	struct sessd_session_manager *session;
	int64_t                       next_abort_ms;
	int (*reload)(void *userdata);
	void *reload_userdata;
};

/**
 * daemon_detach() - detach the daemon with a parent/child handshake.
 *
 * The original process reads a two-byte "OK" handshake and calls _exit(0) on
 * success; it does not return. On handshake failure the original process
 * returns -EIO, or -ETIMEDOUT when the handshake deadline expires. Only the
 * grandchild returns 0 and continues as the daemon.
 *
 * @return 0 in the grandchild, -errno in the original process on setup or
 * handshake failure.
 */
int daemon_detach(void);

/**
 * daemon_run() - run the signal-driven event loop until shutdown.
 * @param ctx daemon context; signal_pipe is filled by this function.
 *
 * The loop handles SIGTERM, SIGINT, and SIGHUP. SIGTERM/SIGINT set the
 * shutdown flag; SIGHUP invokes ctx->reload (when set) without stopping the
 * daemon. A full signal pipe cannot drop SIGHUP: an OR flag is serviced on
 * the next wakeup.
 *
 * @return 0 after a graceful shutdown, -errno on setup or poll failure.
 */
int daemon_run(struct daemon_ctx *ctx);

#endif /* SESSD_DAEMON_H */
