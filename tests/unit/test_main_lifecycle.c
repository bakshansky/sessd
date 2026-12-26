/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <stdarg.h>
#include <fcntl.h>
#include <sys/prctl.h>

#include "sessd/common.h"
#include "sessd/config.h"
#include "sessd/daemon.h"
#include "sessd/db.h"
#include "sessd/live_state.h"
#include "sessd/log.h"
#include "sessd/pid_monitor.h"
#include "sessd/session.h"
#include "sessd/spool_replay.h"
#include "sessd/varlink.h"

// NOLINTBEGIN(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

/* Simulate an unprivileged service account with zero capability sets. */
#if defined(__GLIBC__)
int __real_open64(const char *path, int flags, ...);
#endif
int __real_getresuid(uid_t *ruid, uid_t *euid, uid_t *suid);
int __real_getresgid(gid_t *rgid, gid_t *egid, gid_t *sgid);

#if defined(__GLIBC__)
int
__wrap_open64(const char *path, int flags, ...)
{
	if (strcmp(path, "/proc/self/status") == 0) {
		return __real_open64("/dev/null", O_RDONLY | O_CLOEXEC);
	}
	if ((((unsigned int)flags & (unsigned int)O_CREAT) != 0U)) {
		va_list ap;
		int     mode;

		va_start(ap, flags);
		mode = va_arg(ap, int);
		va_end(ap);
		return __real_open64(path, flags, mode);
	}
	return __real_open64(path, flags, 0);
}
#endif

ssize_t
__wrap_read(int fd, void *buffer, size_t count)
{
	(void)fd;
	static const char zero_caps[] = "CapInh:\t0000000000000000\n"
					"CapPrm:\t0000000000000000\n"
					"CapEff:\t0000000000000000\n"
					"CapAmb:\t0000000000000000\n";
	size_t            available = sizeof(zero_caps) - 1U;

	if (count > available) {
		count = available;
	}
	memcpy(buffer, zero_caps, count);
	return (ssize_t)count;
}

ssize_t
__wrap___read_chk(int fd, void *buffer, size_t count, size_t buffer_size)
{
	(void)buffer_size;
	return __wrap_read(fd, buffer, count);
}

int
__wrap_getresuid(uid_t *ruid, uid_t *euid, uid_t *suid)
{
	int rc = __real_getresuid(ruid, euid, suid);

	if (rc == 0) {
		if (*ruid == 0) {
			*ruid = 1000;
		}
		if (*euid == 0) {
			*euid = 1000;
		}
		if (*suid == 0) {
			*suid = 1000;
		}
	}
	return rc;
}

int
__wrap_getresgid(gid_t *rgid, gid_t *egid, gid_t *sgid)
{
	int rc = __real_getresgid(rgid, egid, sgid);

	if (rc == 0) {
		if (*rgid == 0) {
			*rgid = 1000;
		}
		if (*egid == 0) {
			*egid = 1000;
		}
		if (*sgid == 0) {
			*sgid = 1000;
		}
	}
	return rc;
}

int __real_prctl(int option, unsigned long arg2, unsigned long arg3, unsigned long arg4,
                 unsigned long arg5);
int
__wrap_prctl(int option, unsigned long arg2, unsigned long arg3, unsigned long arg4,
             unsigned long arg5)
{
	if (option == PR_GET_NO_NEW_PRIVS) {
		return 1;
	}
	return __real_prctl(option, arg2, arg3, arg4, arg5);
}

/* src/main.c is compiled with -Dmain=sessd_main, otherwise its main() collides
 * with this test's one. */
int sessd_main(int argc, char **argv);

int  __wrap_sessd_config_load(const char *path, struct sessd_config *out);
int  __wrap_daemon_detach(void);
int  __wrap_sessd_log_init(bool foreground, int priority);
int  __wrap_sessd_log_shutdown(void);
void __wrap_sessd_log_error(const char *format, ...);
void __wrap_sessd_log_warn(const char *format, ...);
void __wrap_sessd_log_info(const char *format, ...);
void __wrap_sessd_log_debug(const char *format, ...);
int  __wrap_sessd_db_open(const char *path, struct sessd_db **out);
int  __wrap_sessd_db_session_close_all_open(struct sessd_db *db, int64_t *out_closed);
int  __wrap_sessd_db_close(struct sessd_db *db);
int  __wrap_sessd_session_init(struct sessd_session_manager *manager, struct sessd_db *db,
                               int64_t pending_timeout_us);
void __wrap_sessd_session_configure_db_health(struct sessd_session_manager *manager,
                                              struct sessd_db *db, bool was_clean);
int  __wrap_sessd_live_state_init(enum sessd_live_state_mode mode, struct sessd_db *db,
                                  struct sessd_session_manager      *session,
                                  const struct sessd_live_state_ops *ops,
                                  struct sessd_live_state          **out);
void __wrap_sessd_live_state_destroy(struct sessd_live_state *live);
int  __wrap_sessd_daemon_spool_replay(struct sessd_db *db, struct sessd_session_manager *session,
                                      const char *spool_dir);
int  __wrap_sessd_pid_monitor_init(struct sessd_pid_monitor *monitor, struct sessd_db *db,
                                   struct sessd_session_manager *session, int64_t now_ms);
void __wrap_sessd_pid_monitor_destroy(struct sessd_pid_monitor *monitor);
int  __wrap_sessd_varlink_server_init(struct sessd_varlink_server **out, struct sessd_db *db,
                                      struct sessd_session_manager *session,
                                      struct sessd_live_state *live_state, const char *socket_path,
                                      int idle_timeout_ms);
int  __wrap_sessd_varlink_server_drain(struct sessd_varlink_server *server, int timeout_ms);
void __wrap_sessd_varlink_server_destroy(struct sessd_varlink_server *server);
int  __wrap_daemon_run(struct daemon_ctx *ctx);

struct scenario {
	const char            *name;
	char                 **argv;
	size_t                 config_error_line;
	size_t                 ignored_keys;
	int                    argc;
	int                    config_rc;
	enum config_error_code config_error;
	int                    detach_rc;
	int                    log_init_rc;
	int                    db_open_rc;
	int                    session_init_rc;
	int                    live_state_rc;
	int                    spool_rc;
	int                    pid_monitor_rc;
	int                    varlink_rc;
	int                    run_rc;
	int                    drain_rc;
	int                    db_close_rc;
	int                    log_shutdown_rc;
};

static struct {
	char                   sequence[4096];
	char                   logs[4096];
	const struct scenario *scenario;
} state;

static void
sequence_add(const char *name)
{
	size_t used = strlen(state.sequence);

	if (used != 0U) {
		(void)snprintf(state.sequence + used, sizeof(state.sequence) - used, ",");
		used = strlen(state.sequence);
	}
	(void)snprintf(state.sequence + used, sizeof(state.sequence) - used, "%s", name);
}

static void
log_add(const char *level, const char *format, va_list args)
{
	char   message[1024];
	size_t used = strlen(state.logs);
	size_t length;

	if (vsnprintf(message, sizeof(message), format, args) < 0) {
		return;
	}
	length = strlen(message);
	while (length > 0U && (message[length - 1U] == '\n' || message[length - 1U] == '\r')) {
		message[length - 1U] = '\0';
		length -= 1U;
	}
	/* This warning depends on whether the test runner itself is a container
	 * with a private PID namespace, so it would make the goldens flaky between
	 * host and CI. The containerized-sessd VM job covers it instead. */
	if (strcmp(message, "running in a container without --pid=host; netlink and SO_PEERCRED "
	                    "report namespace-local PIDs, so sessions will not be tracked "
	                    "correctly") == 0) {
		return;
	}
	if (used != 0U && used + 1U < sizeof(state.logs)) {
		state.logs[used] = '\n';
		used += 1U;
		state.logs[used] = '\0';
	}
	(void)snprintf(state.logs + used, sizeof(state.logs) - used, "%s: %s", level, message);
}

int
__wrap_sessd_config_load(const char *path, struct sessd_config *out)
{
	(void)path;
	sequence_add("config_load");
	memset(out, 0, sizeof(*out));
	(void)snprintf(out->db_path, sizeof(out->db_path), ":memory:");
	(void)snprintf(out->socket_path, sizeof(out->socket_path), ":memory:");
	out->log_level = LOG_DEBUG;
	out->live_state = SESSD_LIVE_STATE_STANDALONE;
	out->ignored_keys = state.scenario->ignored_keys;
	out->error_code = state.scenario->config_error;
	out->error_line = state.scenario->config_error_line;
	return state.scenario->config_rc;
}

int
__wrap_daemon_detach(void)
{
	sequence_add("daemon_detach");
	return state.scenario->detach_rc;
}

int
__wrap_sessd_log_init(bool foreground, int priority)
{
	(void)foreground;
	(void)priority;
	sequence_add("log_init");
	return state.scenario->log_init_rc;
}

int
__wrap_sessd_log_shutdown(void)
{
	sequence_add("log_shutdown");
	return state.scenario->log_shutdown_rc;
}

void
__wrap_sessd_log_error(const char *format, ...)
{
	va_list args;

	va_start(args, format);
	log_add("error", format, args);
	va_end(args);
}

void
__wrap_sessd_log_warn(const char *format, ...)
{
	va_list args;

	va_start(args, format);
	log_add("warn", format, args);
	va_end(args);
}

void
__wrap_sessd_log_info(const char *format, ...)
{
	va_list args;

	va_start(args, format);
	log_add("info", format, args);
	va_end(args);
}

void
__wrap_sessd_log_debug(const char *format, ...)
{
	va_list args;

	va_start(args, format);
	log_add("debug", format, args);
	va_end(args);
}

int
__wrap_sessd_db_open(const char *path, struct sessd_db **out)
{
	(void)path;
	sequence_add("db_open");
	if (state.scenario->db_open_rc == 0) {
		*out = (struct sessd_db *)0x1;
	}
	return state.scenario->db_open_rc;
}

int
__wrap_sessd_db_session_close_all_open(struct sessd_db *db, int64_t *out_closed)
{
	(void)db;
	if (out_closed != NULL) {
		*out_closed = 0;
	}
	return 0;
}

int
__wrap_sessd_db_close(struct sessd_db *db)
{
	(void)db;
	sequence_add("db_close");
	return state.scenario->db_close_rc;
}

int
__wrap_sessd_session_init(struct sessd_session_manager *manager, struct sessd_db *db,
                          int64_t pending_timeout_us)
{
	(void)manager;
	(void)db;
	(void)pending_timeout_us;
	sequence_add("session_init");
	return state.scenario->session_init_rc;
}

void
__wrap_sessd_session_configure_db_health(struct sessd_session_manager *manager, struct sessd_db *db,
                                         bool was_clean)
{
	(void)manager;
	(void)db;
	(void)was_clean;
	sequence_add("db_health");
}

int
__wrap_sessd_live_state_init(enum sessd_live_state_mode mode, struct sessd_db *db,
                             struct sessd_session_manager      *session,
                             const struct sessd_live_state_ops *ops, struct sessd_live_state **out)
{
	(void)mode;
	(void)db;
	(void)session;
	(void)ops;
	sequence_add("live_state_init");
	if (state.scenario->live_state_rc == 0) {
		*out = (struct sessd_live_state *)0x2;
	}
	return state.scenario->live_state_rc;
}

void
__wrap_sessd_live_state_destroy(struct sessd_live_state *live)
{
	(void)live;
	sequence_add("live_state_destroy");
}

int
__wrap_sessd_daemon_spool_replay(struct sessd_db *db, struct sessd_session_manager *session,
                                 const char *spool_dir)
{
	(void)db;
	(void)session;
	(void)spool_dir;
	sequence_add("spool_replay");
	return state.scenario->spool_rc;
}

int
__wrap_sessd_pid_monitor_init(struct sessd_pid_monitor *monitor, struct sessd_db *db,
                              struct sessd_session_manager *session, int64_t now_ms)
{
	(void)monitor;
	(void)db;
	(void)session;
	(void)now_ms;
	sequence_add("pid_monitor_init");
	return state.scenario->pid_monitor_rc;
}

void
__wrap_sessd_pid_monitor_destroy(struct sessd_pid_monitor *monitor)
{
	(void)monitor;
	sequence_add("pid_monitor_destroy");
}

int
__wrap_sessd_varlink_server_init(struct sessd_varlink_server **out, struct sessd_db *db,
                                 struct sessd_session_manager *session,
                                 struct sessd_live_state *live_state, const char *socket_path,
                                 int idle_timeout_ms)
{
	(void)db;
	(void)session;
	(void)live_state;
	(void)socket_path;
	(void)idle_timeout_ms;
	sequence_add("varlink_init");
	if (state.scenario->varlink_rc == 0) {
		*out = (struct sessd_varlink_server *)0x4;
	}
	return state.scenario->varlink_rc;
}

int
__wrap_sessd_varlink_server_drain(struct sessd_varlink_server *server, int timeout_ms)
{
	(void)server;
	(void)timeout_ms;
	sequence_add("varlink_drain");
	return state.scenario->drain_rc;
}

void
__wrap_sessd_varlink_server_destroy(struct sessd_varlink_server *server)
{
	(void)server;
	sequence_add("varlink_destroy");
}

int
__wrap_daemon_run(struct daemon_ctx *ctx)
{
	sigset_t blocked;
	bool     deferred = false;

	(void)ctx;
	if (sigprocmask(SIG_BLOCK, NULL, &blocked) == 0) {
		deferred = sigismember(&blocked, SIGTERM) == 1;
	}
	sequence_add(deferred ? "daemon_run[signals_blocked]" : "daemon_run[signals_open]");
	return state.scenario->run_rc;
}

static char  arg_program[] = "sessd";
static char  arg_help[] = "--help";
static char  arg_version[] = "--version";
static char  arg_unknown[] = "--unknown";
static char  arg_foreground[] = "--foreground";
static char  arg_config[] = "--config";
static char  arg_mock_config[] = "mock.conf";
static char *help_argv[] = { arg_program, arg_help, NULL };
static char *version_argv[] = { arg_program, arg_version, NULL };
static char *bad_argv[] = { arg_program, arg_unknown, NULL };
static char *foreground_argv[] = { arg_program, arg_foreground, arg_config, arg_mock_config, NULL };
static char *daemon_argv[] = { arg_program, arg_config, arg_mock_config, NULL };

static const struct scenario scenarios[] = {
	{ .name = "help", .argv = help_argv, .argc = 2 },
	{ .name = "version", .argv = version_argv, .argc = 2 },
	{ .name = "bad_flag", .argv = bad_argv, .argc = 2 },
	{ .name = "foreground_normal", .argv = foreground_argv, .argc = 4 },
	{ .name = "config_missing",
	  .argv = foreground_argv,
	  .argc = 4,
	  .config_rc = -ENOENT,
	  .config_error = CONFIG_ERR_IO },
	{ .name = "log_init_fail", .argv = foreground_argv, .argc = 4, .log_init_rc = -EIO },
	{ .name = "detach_fail", .argv = daemon_argv, .argc = 3, .detach_rc = -EIO },
	{ .name = "db_open_fail", .argv = foreground_argv, .argc = 4, .db_open_rc = -EACCES },
	{ .name = "db_open_fail_after_detach",
	  .argv = daemon_argv,
	  .argc = 3,
	  .db_open_rc = -EACCES },
	{ .name = "varlink_fail", .argv = foreground_argv, .argc = 4, .varlink_rc = -EADDRINUSE },
	{ .name = "live_state_fail",
	  .argv = foreground_argv,
	  .argc = 4,
	  .live_state_rc = -ECONNREFUSED },
	{ .name = "pid_monitor_fail",
	  .argv = foreground_argv,
	  .argc = 4,
	  .pid_monitor_rc = -EPERM },
	{ .name = "daemon_run_ok", .argv = foreground_argv, .argc = 4 },
	{ .name = "daemon_run_fail", .argv = foreground_argv, .argc = 4, .run_rc = -EIO },
	{ .name = "daemonized_normal", .argv = daemon_argv, .argc = 3 },
	{ .name = "config_invalid_log",
	  .argv = foreground_argv,
	  .argc = 4,
	  .config_rc = -EINVAL,
	  .config_error = CONFIG_ERR_INVALID_LOG_LEVEL,
	  .config_error_line = 3 },
	{ .name = "db_migrate_fail", .argv = foreground_argv, .argc = 4, .db_open_rc = -ENOTSUP },
	{ .name = "spool_replay_fail", .argv = foreground_argv, .argc = 4, .spool_rc = -EIO },
};

static const struct scenario *
find_scenario(const char *name)
{
	for (size_t index = 0; index < SESSD_ARRAY_SIZE(scenarios); ++index) {
		if (strcmp(scenarios[index].name, name) == 0) {
			return &scenarios[index];
		}
	}
	return NULL;
}

int
main(int argc, char **argv)
{
	const struct scenario *scenario;

	if (argc != 3 || strcmp(argv[1], "--scenario") != 0) {
		return 2;
	}
	scenario = find_scenario(argv[2]);
	if (scenario == NULL) {
		return 2;
	}
	state.scenario = scenario;
	state.sequence[0] = '\0';
	state.logs[0] = '\0';
	{
		int rc = sessd_main(scenario->argc, scenario->argv);

		printf("scenario=%s\n", scenario->name);
		printf("sequence=%s\n", state.sequence);
		printf("logs=%s\n", state.logs);
		return rc;
	}
}

// NOLINTEND(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
