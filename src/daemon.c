/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "sessd/daemon.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "sessd-version.h"
#include "sessd/common.h"
#include "sessd/live_state.h"
#include "sessd/log.h"
#include "sessd/maintenance.h"
#include "sessd/pid_monitor.h"
#include "sessd/shadow.h"
#include "sessd/util_time.h"
#include "sessd/varlink.h"

#define SESSD_HANDSHAKE_OK "OK"
#define SESSD_HANDSHAKE_OK_LEN 2U
#define SESSD_HANDSHAKE_FAIL "FAIL"
#define SESSD_HANDSHAKE_FAIL_LEN 4U
#define SESSD_SIGNAL_BUFFER_SIZE 16U
#define SESSD_POLL_TIMEOUT_INFINITE (-1)
#define SESSD_DETACH_HANDSHAKE_TIMEOUT_MS 5000

/* All three variables are accessed from a signal handler. sig_atomic_t is the
 * only type the C standard permits for asynchronous access. See ADR-0005;
 * they are initialized and reset by daemon_run(). g_reload_pending is an OR
 * flag, not a queued count: if the self-pipe is full, a SIGHUP must never be
 * dropped just because there is no room for one more byte. */
static volatile sig_atomic_t g_signal_pipe_write_fd = -1;
static volatile sig_atomic_t g_shutdown_requested = 0;
static volatile sig_atomic_t g_reload_pending = 0;

/**
 * close_fd() - close a descriptor without disturbing the caller's errno.
 *
 * Cleanup paths call this after a failed syscall and then return -errno. A
 * successful close() may leave errno untouched, but a failing close() would
 * overwrite the primary error, so the caller would report the wrong cause.
 * Save and restore it unconditionally.
 */
static void
close_fd(int fd)
{
	if (fd >= 0) {
		int saved_errno = errno;

		(void)close(fd);
		errno = saved_errno;
	}
}

/**
 * on_signal() - async-signal-safe handler for TERM, INT, and HUP.
 *
 * Only assignments and write(2) are used. errno is preserved because the
 * handler may interrupt arbitrary libc code in the main thread.
 */
static void
on_signal(int signo)
{
	int saved_errno = errno;

	if (signo == SIGTERM || signo == SIGINT) {
		g_shutdown_requested = 1;
	} else if (signo == SIGHUP) {
		/* Record the reload before touching the pipe. A full pipe must never
		 * lose SIGHUP; handle_signal_pipe() services this flag on every
		 * wakeup, not just when a byte arrives. */
		g_reload_pending = 1;
	}

	{
		int fd = (int)g_signal_pipe_write_fd;

		if (fd >= 0) {
			unsigned char byte = (unsigned char)signo;
			ssize_t       written = write(fd, &byte, sizeof(byte));

			if (written < 0) {
				/* EAGAIN/EINTR are safe to ignore: the atomic flags above
				 * carry the signal regardless of pipe capacity. */
				errno = saved_errno;
				return;
			}
		}
	}

	errno = saved_errno;
}

/**
 * set_cloexec() - keep daemon descriptors out of exec'd children.
 *
 * PAM and the legacy tools spawn helpers; if a listener or database fd leaks
 * across exec, the socket stays bound and the file stays locked. The helper
 * then keeps the daemon's resources alive long after shutdown.
 */
static int
set_cloexec(int fd)
{
	if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
		return -errno;
	}
	return 0;
}

/**
 * set_nonblocking() - keep one slow client from stalling the poll loop.
 *
 * The daemon is single-threaded (ADR-0005); a blocking read or write on a
 * client fd would stop signal handling and every other connection.
 */
static int
set_nonblocking(int fd)
{
	int          flags = fcntl(fd, F_GETFL);
	unsigned int updated;

	if (flags < 0) {
		return -errno;
	}
	updated = (unsigned int)flags | (unsigned int)O_NONBLOCK;
	if (fcntl(fd, F_SETFL, (int)updated) < 0) {
		return -errno;
	}
	return 0;
}

/**
 * install_handler() - install one signal handler without SA_RESTART.
 *
 * SA_RESTART is deliberately absent so poll(2) returns EINTR and the loop can
 * recheck g_shutdown_requested. With SA_RESTART a signal arriving during a
 * long poll would not wake us up, because the flag survive but nobody checks
 * it until the next client shows up.
 */
static int
install_handler(int signo, void (*handler)(int))
{
	struct sigaction action = { 0 };

	action.sa_handler = handler;
	action.sa_flags = 0;
	if (sigemptyset(&action.sa_mask) != 0) {
		return -errno;
	}
	if (sigaction(signo, &action, NULL) != 0) {
		return -errno;
	}
	return 0;
}

static int
detach_handshake_ok(int pipe_fd[2])
{
	if (write(pipe_fd[1], SESSD_HANDSHAKE_OK, SESSD_HANDSHAKE_OK_LEN) !=
	    (ssize_t)SESSD_HANDSHAKE_OK_LEN) {
		close_fd(pipe_fd[1]);
		return -EIO;
	}
	close_fd(pipe_fd[1]);
	return 0;
}

static void
detach_handshake_fail(int pipe_fd[2])
{
	/* A write error here needs no recovery: the parent treats both EOF and a
	 * short handshake as failure and tears the child down. The return value
	 * only needs consuming because write() is warn_unused_result. */
	ssize_t written = write(pipe_fd[1], SESSD_HANDSHAKE_FAIL, SESSD_HANDSHAKE_FAIL_LEN);

	(void)written;
	close_fd(pipe_fd[1]);
}

static int
detach_redirect_stdio(void)
{
	int devnull;

	umask((mode_t)SESSD_DAEMON_UMASK);
	devnull = open(SESSD_DEV_NULL, O_RDWR);
	if (devnull < 0) {
		return -errno;
	}
	if (dup2(devnull, STDIN_FILENO) < 0 || dup2(devnull, STDOUT_FILENO) < 0 ||
	    dup2(devnull, STDERR_FILENO) < 0) {
		close_fd(devnull);
		return -errno;
	}
	if (devnull > STDERR_FILENO) {
		close_fd(devnull);
	}
	return 0;
}

static void
terminate_and_reap(pid_t child)
{
	if (child <= 0) {
		return;
	}
	/* The first child called setsid, so its pid is the process-group id and
	 * the grandchild inherits that group. Kill the group as well as the direct
	 * child: killing only the direct child on a failed handshake would leave
	 * a detached daemon running with no parent to reap it. */
	(void)kill(-child, SIGKILL);
	(void)kill(child, SIGKILL);
	while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {
		/* retry */
	}
}

static int
detach_fork_parent(int pipe_fd[2], pid_t child)
{
	char          response[SESSD_HANDSHAKE_OK_LEN];
	struct pollfd handshake = {
		.fd = pipe_fd[0],
		.events = POLLIN,
	};
	size_t received = 0;
	int    ready;

	close_fd(pipe_fd[1]);
	do {
		ready = poll(&handshake, 1, SESSD_DETACH_HANDSHAKE_TIMEOUT_MS);
	} while (ready < 0 && errno == EINTR);
	if (ready <= 0) {
		close_fd(pipe_fd[0]);
		terminate_and_reap(child);
		return ready == 0 ? -ETIMEDOUT : -EIO;
	}
	while (received < SESSD_HANDSHAKE_OK_LEN) {
		ssize_t count =
			read(pipe_fd[0], response + received, SESSD_HANDSHAKE_OK_LEN - received);

		if (count < 0) {
			if (errno == EINTR) {
				continue;
			}
			close_fd(pipe_fd[0]);
			terminate_and_reap(child);
			return -EIO;
		}
		if (count == 0) {
			break;
		}
		received += (size_t)count;
	}
	close_fd(pipe_fd[0]);
	if (received == SESSD_HANDSHAKE_OK_LEN &&
	    memcmp(response, SESSD_HANDSHAKE_OK, SESSD_HANDSHAKE_OK_LEN) == 0) {
		_exit(0);
	}
	terminate_and_reap(child);
	return -EIO;
}

static int
protect_handshake_fd(int pipe_fd[2])
{
	int moved;

	if (pipe_fd[1] > STDERR_FILENO) {
		return 0;
	}
	moved = fcntl(pipe_fd[1], F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
	if (moved < 0) {
		return -errno;
	}
	close_fd(pipe_fd[1]);
	pipe_fd[1] = moved;
	return 0;
}

static int
detach_fork_child(int pipe_fd[2])
{
	pid_t pid;

	close_fd(pipe_fd[0]);
	if (setsid() < 0) {
		detach_handshake_fail(pipe_fd);
		_exit(1);
	}

	pid = fork();
	if (pid < 0) {
		detach_handshake_fail(pipe_fd);
		_exit(1);
	}
	if (pid > 0) {
		_exit(0);
	}

	if (protect_handshake_fd(pipe_fd) != 0 || detach_redirect_stdio() != 0) {
		detach_handshake_fail(pipe_fd);
		_exit(1);
	}
	if (detach_handshake_ok(pipe_fd) != 0) {
		_exit(1);
	}

	/* Do not chdir("/"): a relative --config and the relative paths it
	 * contains must keep resolving against the caller's working directory. */
	return 0;
}

/* This function returns int, does not return, and returns in a different
 * process than the one that called it. Whether you get an int back depends on
 * which fork() you personally are. Perfectly normal, just keep a PID chart
 * next to the header. Welcome to UNIX. */
int
daemon_detach(void)
{
	int   pipe_fd[2];
	int   rc;
	pid_t pid;

	if (pipe(pipe_fd) != 0) {
		return -errno;
	}
	if (set_cloexec(pipe_fd[0]) != 0 || set_cloexec(pipe_fd[1]) != 0) {
		rc = -errno;
		close_fd(pipe_fd[0]);
		close_fd(pipe_fd[1]);
		return rc;
	}

	pid = fork();
	if (pid < 0) {
		rc = -errno;
		close_fd(pipe_fd[0]);
		close_fd(pipe_fd[1]);
		return rc;
	}
	if (pid > 0) {
		return detach_fork_parent(pipe_fd, pid);
	}
	return detach_fork_child(pipe_fd);
}

static void
notify_ready(void)
{
	const char *value = getenv("SESSD_READY_FD");
	char       *end = NULL;
	long        fd;
	char        byte = 'R';

	if (value == NULL) {
		return;
	}
	fd = strtol(value, &end, 10);
	if (end == value || *end != '\0' || fd < 0 || fd > INT_MAX) {
		return;
	}
	{
		ssize_t ignored = write((int)fd, &byte, 1U);

		(void)ignored;
	}
	(void)close((int)fd);
}

struct poll_state {
	size_t count;
	size_t client_indices[SESSD_MAX_CONNECTIONS];
	size_t client_count;
	int    netlink_index;
	int    live_index;
	int    shadow_index;
	int    timeout_ms;
};

/**
 * setup_signals() - create the self-pipe and install handlers.
 *
 * Returns negative errno on failure; daemon_run closes whatever was created.
 */
static int
setup_signals(struct daemon_ctx *ctx)
{
	int rc;

	g_shutdown_requested = 0;
	g_reload_pending = 0;
	g_signal_pipe_write_fd = -1;
	ctx->signal_pipe[0] = -1;
	ctx->signal_pipe[1] = -1;

	if (pipe(ctx->signal_pipe) != 0) {
		return -errno;
	}
	rc = set_cloexec(ctx->signal_pipe[0]);
	if (rc == 0) {
		rc = set_cloexec(ctx->signal_pipe[1]);
	}
	if (rc == 0) {
		rc = set_nonblocking(ctx->signal_pipe[0]);
	}
	if (rc == 0) {
		rc = set_nonblocking(ctx->signal_pipe[1]);
	}
	if (rc != 0) {
		return rc;
	}
	g_signal_pipe_write_fd = ctx->signal_pipe[1];
	rc = install_handler(SIGTERM, on_signal);
	if (rc == 0) {
		rc = install_handler(SIGINT, on_signal);
	}
	if (rc == 0) {
		rc = install_handler(SIGHUP, on_signal);
	}
	if (rc != 0) {
		return rc;
	}
	if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
		return -errno;
	}
	{
		sigset_t unblock;

		(void)sigemptyset(&unblock);
		(void)sigaddset(&unblock, SIGTERM);
		(void)sigaddset(&unblock, SIGINT);
		(void)sigaddset(&unblock, SIGHUP);
		if (sigprocmask(SIG_UNBLOCK, &unblock, NULL) != 0) {
			return -errno;
		}
	}
	return 0;
}

/**
 * build_poll_fds() - fill the poll set and its per-iteration indexes.
 *
 * The signal pipe is always fds[0] so the wakeup check needs no search. When a
 * varlink server is present, the listener is fds[1] and clients follow; the
 * other optional subsystems append their descriptors. timeout_ms is the
 * minimum of the idle and PID-monitor deadlines, or -1 when neither applies
 * (poll then sleeps until something actually arrives).
 */
static void
add_varlink_fds(struct daemon_ctx *ctx, struct pollfd *fds, struct poll_state *state)
{
	int64_t now_ms = 0;

	if (ctx->varlink == NULL) {
		return;
	}
	fds[1].fd = sessd_varlink_server_listener_fd(ctx->varlink);
	fds[1].events = POLLIN;
	fds[1].revents = 0;
	state->count = 2;
	for (size_t index = 0; index < sessd_varlink_server_max_clients(); ++index) {
		int client_fd = sessd_varlink_server_client_fd(ctx->varlink, index);

		if (client_fd >= 0) {
			fds[state->count].fd = client_fd;
			fds[state->count].events =
				(short)sessd_varlink_server_client_events(ctx->varlink, index);
			fds[state->count].revents = 0;
			state->client_indices[state->client_count] = index;
			state->client_count += 1U;
			state->count += 1U;
		}
	}
	if (sessd_time_now_ms(&now_ms) == 0) {
		int idle_timeout = sessd_varlink_server_next_timeout_ms(ctx->varlink, now_ms);

		if (idle_timeout >= 0) {
			state->timeout_ms = idle_timeout;
		}
	}
}

static void
add_pid_monitor_fds(struct daemon_ctx *ctx, struct pollfd *fds, struct poll_state *state)
{
	int64_t now_ms = 0;

	if (ctx->pid_monitor == NULL) {
		return;
	}
	{
		int netlink_fd = sessd_pid_monitor_netlink_fd(ctx->pid_monitor);

		if (netlink_fd >= 0) {
			fds[state->count].fd = netlink_fd;
			fds[state->count].events = POLLIN;
			fds[state->count].revents = 0;
			state->netlink_index = (int)state->count;
			state->count += 1U;
		}
	}
	if (sessd_time_now_ms(&now_ms) == 0) {
		int pid_timeout = sessd_pid_monitor_timeout_ms(ctx->pid_monitor, now_ms);

		if (state->timeout_ms < 0 || pid_timeout < state->timeout_ms) {
			state->timeout_ms = pid_timeout;
		}
	}
}

static void
add_shadow_fds(struct daemon_ctx *ctx, struct pollfd *fds, struct poll_state *state)
{
	int shadow_fd;

	if (ctx->shadow == NULL) {
		return;
	}
	shadow_fd = sessd_shadow_inotify_fd(ctx->shadow);
	if (shadow_fd >= 0) {
		fds[state->count].fd = shadow_fd;
		fds[state->count].events = POLLIN;
		fds[state->count].revents = 0;
		state->shadow_index = (int)state->count;
		state->count += 1U;
	}
}

static void
add_live_state_fds(struct daemon_ctx *ctx, struct pollfd *fds, struct poll_state *state)
{
	int live_fd;

	if (ctx->live_state == NULL) {
		return;
	}
	live_fd = sessd_live_state_bus_fd(ctx->live_state);
	if (live_fd >= 0) {
		int live_events = sessd_live_state_bus_events(ctx->live_state);

		fds[state->count].fd = live_fd;
		fds[state->count].events = (short)(live_events <= 0 ? POLLIN : live_events);
		fds[state->count].revents = 0;
		state->live_index = (int)state->count;
		state->count += 1U;
	}
}

static void
build_poll_fds(struct daemon_ctx *ctx, struct pollfd *fds, struct poll_state *state)
{
	int64_t now_ms = 0;

	*state = (struct poll_state){ 0 };
	state->netlink_index = -1;
	state->live_index = -1;
	state->shadow_index = -1;
	state->timeout_ms = -1;
	state->count = 1;

	fds[0].fd = ctx->signal_pipe[0];
	fds[0].events = POLLIN;
	fds[0].revents = 0;
	add_varlink_fds(ctx, fds, state);
	add_pid_monitor_fds(ctx, fds, state);
	add_shadow_fds(ctx, fds, state);
	add_live_state_fds(ctx, fds, state);
	/* Without a pid monitor nobody else drives PENDING expiry, so the
	 * standalone abort timer must still wake the loop; otherwise expired
	 * pending sessions would sit in the database forever. */
	if (ctx->pid_monitor == NULL && ctx->db != NULL && ctx->session != NULL &&
	    sessd_time_now_ms(&now_ms) == 0) {
		int64_t wait_ms = ctx->next_abort_ms - now_ms;

		if (wait_ms < 0) {
			wait_ms = 0;
		}
		if (wait_ms > INT_MAX) {
			wait_ms = INT_MAX;
		}
		if (state->timeout_ms < 0 || wait_ms < state->timeout_ms) {
			state->timeout_ms = (int)wait_ms;
		}
	}
}

/**
 * handle_signal_pipe() - drain and log queued signals.
 *
 * The handler itself sets g_shutdown_requested/g_reload_pending; this only
 * records what arrived for the log. A short read is fine because the pipe is
 * level-triggered and unread bytes wake the next poll. The g_reload_pending
 * OR flag is serviced even when no byte was read (a full pipe), because the
 * flag, not the byte, is what actually carries the reload.
 *
 * @return true when a reload callback ran - its shadow inotify fd may have
 * been replaced, so this iteration's poll results are stale.
 */
static bool
handle_signal_pipe(struct daemon_ctx *ctx, short revents)
{
	unsigned char buffer[SESSD_SIGNAL_BUFFER_SIZE];
	ssize_t       signal_count;
	bool          reloaded = false;
	bool          pending;

	if (((unsigned int)revents & (unsigned int)POLLIN) != 0U) {
		signal_count = read(ctx->signal_pipe[0], buffer, sizeof(buffer));
	} else {
		signal_count = 0;
	}
	if (signal_count > 0) {
		for (ssize_t index = 0; index < signal_count; ++index) {
			int         signo = (int)buffer[index];
			const char *name = strsignal(signo);

			if (signo == SIGTERM || signo == SIGINT) {
				sessd_log_info("received %s, shutting down\n",
				               name != NULL ? name : "signal");
			} else if (signo == SIGHUP) {
				sessd_log_info("received %s, reloading configuration\n",
				               name != NULL ? name : "signal");
			}
		}
	}

	/* The atomic flag ORs multiple SIGHUPs into one service call. Clear it
	 * before invoking the callback so a SIGHUP arriving during reload sets
	 * the flag again and gets a second pass; clearing after would lose it. */
	pending = g_reload_pending != 0;
	g_reload_pending = 0;
	if (pending) {
		if (ctx->reload != NULL) {
			(void)ctx->reload(ctx->reload_userdata);
			reloaded = true;
		} else {
			sessd_log_warn("SIGHUP reload is not configured\n");
		}
	}
	return reloaded;
}

/**
 * handle_varlink_events() - accept, process clients, and expire idle ones.
 *
 * Returns a negative errno when accepting a connection fails; client-level
 * errors are already contained by the server.
 */
static int
handle_varlink_events(struct daemon_ctx *ctx, const struct pollfd *fds,
                      const size_t *client_indices, size_t client_count)
{
	if (ctx->varlink == NULL) {
		return 0;
	}
	if (((unsigned int)fds[1].revents & (unsigned int)POLLIN) != 0U) {
		int rc = sessd_varlink_server_accept_all(ctx->varlink);

		if (rc != 0) {
			return rc;
		}
	}
	for (size_t index = 0; index < client_count; ++index) {
		if (fds[2U + index].revents != 0) {
			(void)sessd_varlink_server_handle_client(
				ctx->varlink, client_indices[index], fds[2U + index].revents);
		}
	}
	sessd_varlink_server_expire_idle(ctx->varlink);
	return 0;
}

static void
handle_netlink_event(struct daemon_ctx *ctx, int index, const struct pollfd *fds)
{
	int64_t closed = 0;
	int     rc;

	if (index < 0 ||
	    (((unsigned int)fds[(size_t)index].revents & (unsigned int)POLLIN) == 0U)) {
		return;
	}
	rc = sessd_pid_monitor_netlink_drain(ctx->pid_monitor, &closed);
	if (closed > 0) {
		sessd_log_info("pid monitor: closed %lld session(s) via netlink\n",
		               (long long)closed);
	}
	if (rc != 0) {
		sessd_log_warn("pid monitor: netlink drain: %s\n", strerror(-rc));
	}
}

static void
handle_shadow_event(struct daemon_ctx *ctx, int index, const struct pollfd *fds)
{
	int rc;

	if (index < 0 || fds[(size_t)index].revents == 0) {
		return;
	}
	rc = sessd_shadow_process_events(ctx->shadow, (int)fds[(size_t)index].revents);
	if (rc != 0) {
		sessd_log_warn("shadow reopen: %s\n", strerror(-rc));
	}
}

static void
handle_live_event(struct daemon_ctx *ctx, int index, const struct pollfd *fds)
{
	int rc;

	if (index < 0 || fds[(size_t)index].revents == 0) {
		return;
	}
	rc = sessd_live_state_process_events(ctx->live_state, fds[(size_t)index].revents);
	if (rc != 0) {
		sessd_log_warn("live-state bus: %s\n", strerror(-rc));
	}
}

/**
 * run_periodic_work() - run deadline-driven work on every loop iteration.
 *
 * Full maintenance used to be gated on a non-NULL pid_monitor: losing the
 * monitor (netlink unavailable and /proc fallback disabled) stalled all
 * maintenance, including the 60-second PENDING expiry. The monitor owns the
 * timers when present; otherwise this fallback services expiry on an
 * independent deadline, because a missing monitor is not a reason to stop
 * doing maintenance.
 */
static void
run_periodic_work(struct daemon_ctx *ctx)
{
	struct sessd_maintenance_result maintenance = { 0 };
	int64_t                         now_ms = 0;
	int64_t                         now_us = 0;

	if (sessd_time_now_ms(&now_ms) != 0 || sessd_time_now_us(&now_us) != 0) {
		return;
	}
	if (ctx->pid_monitor != NULL) {
		int rc = sessd_pid_monitor_run_due(ctx->pid_monitor, now_ms, now_us, &maintenance);

		if (rc != 0) {
			sessd_log_warn("pid monitor: periodic work failed: %s\n", strerror(-rc));
		}
		return;
	}
	if (ctx->db != NULL && ctx->session != NULL && now_ms >= ctx->next_abort_ms) {
		int64_t aborted = 0;
		int     rc = sessd_maintenance_abort_expired(ctx->session, now_us, &aborted);

		if (rc != 0) {
			sessd_log_warn("maintenance: PENDING abort failed: %s\n", strerror(-rc));
		} else if (aborted > 0) {
			sessd_log_info("maintenance: aborted %lld expired PENDING session(s)\n",
			               (long long)aborted);
		}
		ctx->next_abort_ms = now_ms + (int64_t)SESSD_MAINTENANCE_ABORT_SEC * 1000;
	}
}

static void
cleanup_daemon(struct daemon_ctx *ctx)
{
	if (ctx->varlink != NULL) {
		(void)sessd_varlink_server_drain(ctx->varlink, 5000);
	}
	/* Disarm the handler first: closing the write end while it still holds
	 * the fd could make a late signal write to a reused descriptor. */
	g_signal_pipe_write_fd = -1;
	close_fd(ctx->signal_pipe[0]);
	close_fd(ctx->signal_pipe[1]);
	ctx->signal_pipe[0] = -1;
	ctx->signal_pipe[1] = -1;
	g_shutdown_requested = 0;
}

int
daemon_run(struct daemon_ctx *ctx)
{
	int rc;

	if (ctx == NULL) {
		return -EINVAL;
	}
	rc = setup_signals(ctx);
	if (rc != 0) {
		goto out;
	}

	notify_ready();
	sessd_log_info("sessd %s started\n", SESSD_VERSION_STRING);

	/* The standalone PENDING timer starts only when there is no pid monitor
	 * to own it; with a monitor, sessd_pid_monitor_init() arms its own timer.
	 * Two owners would abort the same sessions twice. */
	if (ctx->next_abort_ms == 0) {
		int64_t now_ms = 0;

		if (sessd_time_now_ms(&now_ms) == 0) {
			ctx->next_abort_ms = now_ms + (int64_t)SESSD_MAINTENANCE_ABORT_SEC * 1000;
		}
	}

	while (!g_shutdown_requested) {
		/* Fixed layout: fds[0] signal pipe, fds[1] listener, then up to
		 * SESSD_MAX_CONNECTIONS clients and three optional descriptors
		 * (netlink, shadow inotify, live-state bus). The handlers index by
		 * these positions, so reordering the additions would silently wire
		 * events to the wrong subsystem. */
		struct pollfd     fds[1U + 1U + SESSD_MAX_CONNECTIONS + 3U];
		struct poll_state state;
		int               ret;

		build_poll_fds(ctx, fds, &state);
		ret = poll(fds, (nfds_t)state.count, state.timeout_ms);
		if (ret < 0) {
			if (errno == EINTR) {
				continue;
			}
			{
				int saved_errno = errno;

				sessd_log_error("poll: %s\n", strerror(saved_errno));
				rc = -saved_errno;
			}
			goto out;
		}

		/* A reload may swap the shadow inotify descriptor. The remaining
		 * handlers in this iteration hold stale poll results (including a
		 * closed fd), so restart the loop and rebuild the poll set. */
		if (handle_signal_pipe(ctx, fds[0].revents)) {
			continue;
		}

		{
			int varlink_rc = handle_varlink_events(ctx, fds, state.client_indices,
			                                       state.client_count);

			if (varlink_rc != 0) {
				sessd_log_error("varlink accept: %s\n", strerror(-varlink_rc));
				rc = varlink_rc;
				goto out;
			}
		}

		handle_netlink_event(ctx, state.netlink_index, fds);
		if (g_shutdown_requested) {
			/* A TERM/INT that arrived during a bounded netlink drain must end
			 * the loop here instead of waiting for another poll wakeup. */
			break;
		}
		handle_shadow_event(ctx, state.shadow_index, fds);
		handle_live_event(ctx, state.live_index, fds);
		run_periodic_work(ctx);
	}

	sessd_log_info("sessd shutting down\n");

out:
	cleanup_daemon(ctx);
	return rc;
}
