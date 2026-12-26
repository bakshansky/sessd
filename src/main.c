/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <unistd.h>

#include "sessd-version.h"
#include "sessd/cli.h"
#include "sessd/common.h"
#include "sessd/config.h"
#include "sessd/daemon.h"
#include "sessd/db.h"
#include "sessd/live_state.h"
#include "sessd/log.h"
#include "sessd/pid_monitor.h"
#include "sessd/session.h"
#include "sessd/spool.h"
#include "sessd/spool_replay.h"
#include "sessd/util_string.h"
#include "sessd/util_time.h"
#include "sessd/varlink.h"

/* Linux >= 6.5 introduced SO_PEERPIDFD, which the PID monitor needs for
 * capability-free process-exit detection. Checked at startup so older kernels
 * fail closed before any database or socket is touched. */
#define SESSD_MIN_KERNEL_MAJOR 6U
#define SESSD_MIN_KERNEL_MINOR 5U

/* Names of the five capability sets in /proc/self/status that must all be
 * empty; a stray bit in any of them could leak into PAM helpers or be gained
 * across exec. */
static const char *const capability_fields[] = {
	"CapInh:",
	"CapPrm:",
	"CapEff:",
	"CapAmb:",
};

/**
 * parse_cap_line() - parse one `Cap<Name>:\t<hex>` line from /proc/self/status.
 *
 * The prefix is matched at the start of the line, not with strstr() over the
 * whole file: a different field's value could otherwise contain the pattern.
 */
static int
parse_cap_line(const char *line, const char *name, uint64_t *out)
{
	const char        *cursor = line;
	size_t             name_length = strlen(name);
	char              *end = NULL;
	unsigned long long value;

	if (strncmp(cursor, name, name_length) != 0) {
		return -ENOENT;
	}
	cursor += name_length;
	while (*cursor == ' ' || *cursor == '\t') {
		++cursor;
	}
	errno = 0;
	value = strtoull(cursor, &end, 16);
	if (end == cursor || errno != 0) {
		return errno == 0 ? -EINVAL : -errno;
	}
	while (*end == ' ' || *end == '\t' || *end == '\n' || *end == '\r') {
		++end;
	}
	if (*end != '\0') {
		return -EINVAL;
	}
	*out = (uint64_t)value;
	return 0;
}

/**
 * read_capability_field() - read one capability set from /proc/self/status.
 *
 * A single read() is not guaranteed to return the whole file, so read in a
 * loop and split into lines explicitly. Each line is matched at its start,
 * never with strstr() over the whole buffer. close() runs before the
 * caller sees the result, but a read failure keeps its original errno.
 */
static int
read_capability_field(const char *name, uint64_t *out)
{
	char    buffer[4096];
	size_t  used = 0U;
	size_t  line_start = 0U;
	ssize_t count;
	int     fd;
	int     rc = -ENOENT;

	if (name == NULL || out == NULL) {
		return -EINVAL;
	}
	fd = open("/proc/self/status", O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		return -errno;
	}
	for (;;) {
		char *newline;

		if (used == sizeof(buffer) - 1U) {
			/* A single status line longer than the buffer is malformed;
			 * continue reading here would truncate the value and could make
			 * a short capability mask look valid. */
			rc = -E2BIG;
			break;
		}
		count = read(fd, buffer + used, sizeof(buffer) - 1U - used);
		if (count < 0) {
			if (errno == EINTR) {
				continue;
			}
			rc = -errno;
			break;
		}
		if (count == 0) {
			break;
		}
		used += (size_t)count;
		buffer[used] = '\0';

		/* Process only complete lines: a partial line at the buffer end
		 * may still grow on the next read, so parsing it early would
		 * mistake a truncated value for the real one. */
		while ((newline = strchr(buffer + line_start, '\n')) != NULL) {
			*newline = '\0';
			if (parse_cap_line(buffer + line_start, name, out) == 0) {
				rc = 0;
			}
			line_start = (size_t)(newline - buffer) + 1U;
			if (rc == 0) {
				break;
			}
		}
		if (rc == 0) {
			break;
		}
	}
	(void)close(fd);
	return rc;
}

/**
 * kernel_supports_peer_pidfd() - check uname().release for Linux >= 6.5.
 *
 * Parse the major and minor version numerically instead of comparing strings:
 * "6.10" must sort after "6.5", while a vendor suffix such as "-arch1-1" and
 * any patch component are ignored. A malformed or non-Linux release fails
 * closed.
 *
 * @return true when the running kernel is at least SESSD_MIN_KERNEL_MAJOR.
 *         SESSD_MIN_KERNEL_MINOR, false otherwise.
 */
static bool
kernel_supports_peer_pidfd(void)
{
	struct utsname info;
	unsigned long  major = 0UL;
	unsigned long  minor = 0UL;
	char          *end = NULL;

	if (uname(&info) != 0 || strcmp(info.sysname, "Linux") != 0) {
		return false;
	}
	errno = 0;
	(void)strtoul(info.release, &end, 10);
	if (errno != 0 || end == info.release || *end != '.') {
		return false;
	}
	major = strtoul(info.release, NULL, 10);
	errno = 0;
	minor = strtoul(end + 1U, &end, 10);
	if (errno != 0 || end == info.release || (*end != '\0' && *end != '.' && *end != '-')) {
		return false;
	}
	return major > SESSD_MIN_KERNEL_MAJOR ||
	       (major == SESSD_MIN_KERNEL_MAJOR && minor >= SESSD_MIN_KERNEL_MINOR);
}

/**
 * require_unprivileged() - enforce the zero-capability privilege contract.
 *
 * The daemon must never run as UID 0 and needs no Linux capabilities: the peer
 * pidfd from SO_PEERPIDFD replaces CAP_SYS_PTRACE and netlink. Verify all three
 * UIDs are nonzero, NoNewPrivs is set, all four inheritable/permitted/effective/
 * ambient capability sets in /proc/self/status are empty, and the kernel is >= 6.5
 * before any database,
 * socket, or spool operation. A failure is fatal, not a warning: silently
 * continuing could leak a capability into PAM helpers.
 *
 * @return 0 on success, a negative errno describing the first failure.
 */
static int
require_unprivileged(void)
{
	uid_t    ruid;
	uid_t    euid;
	uid_t    suid;
	uint64_t mask = 0;
	size_t   index;
	int      rc;

	if (getresuid(&ruid, &euid, &suid) != 0) {
		rc = -errno;
		sessd_log_fatal("sessd: cannot read process UIDs: %s\n", strerror(-rc));
		return rc;
	}
	if (ruid == 0 || euid == 0 || suid == 0) {
		sessd_log_fatal(
			"sessd must not run as root (ruid=%u euid=%u suid=%u). Start it via "
			"the service manager as the unprivileged 'sessd' user with no capabilities "
			"and NoNewPrivs=1; for manual testing use `setpriv "
			"--reuid=sessd --regid=sessd --clear-groups --bounding-set=-all "
			"--no-new-privs -- ./sessd ...`\n",
			(unsigned int)ruid, (unsigned int)euid, (unsigned int)suid);
		return -EPERM;
	}
	if (prctl(PR_GET_NO_NEW_PRIVS, 0UL, 0UL, 0UL, 0UL) != 1) {
		int         saved_errno = errno;
		const char *reason = saved_errno != 0 ? strerror(saved_errno) : "flag is not set";

		sessd_log_fatal("sessd requires NoNewPrivs=1 on Linux >= 6.5 with no capabilities "
		                "(prctl(PR_GET_NO_NEW_PRIVS): %s). Start it with "
		                "NoNewPrivileges=yes or `setpriv --no-new-privs`\n",
		                reason);
		return saved_errno != 0 ? -saved_errno : -EPERM;
	}
	for (index = 0; index < SESSD_ARRAY_SIZE(capability_fields); ++index) {
		rc = read_capability_field(capability_fields[index], &mask);
		if (rc != 0) {
			sessd_log_fatal("sessd: cannot read %s from /proc/self/status: %s\n",
			                capability_fields[index], strerror(-rc));
			return rc;
		}
		if (mask != 0U) {
			sessd_log_fatal(
				"sessd requires zero Linux capabilities "
				"(CapInh=CapPrm=CapEff=CapAmb=0) on Linux >= 6.5 with "
				"NoNewPrivs=1; %s is %016llx. Start it as a non-root user with "
				"`setpriv --bounding-set=-all --no-new-privs`\n",
				capability_fields[index], (unsigned long long)mask);
			return -EPERM;
		}
	}
	if (!kernel_supports_peer_pidfd()) {
		sessd_log_fatal(
			"sessd requires Linux >= 6.5 for SO_PEERPIDFD with zero capabilities "
			"and NoNewPrivs=1; upgrade the kernel\n");
		return -ENOTSUP;
	}
	return 0;
}

/**
 * block_shutdown_signals() - defer TERM/INT/HUP until daemon_run installs
 * handlers.
 *
 * Startup is synchronous. A signal delivered before daemon_run would use the
 * default disposition and skip cleanup, so keep it pending; setup_signals()
 * unblocks it after the handler and self-pipe exist.
 */
static void
block_shutdown_signals(void)
{
	sigset_t set;

	(void)sigemptyset(&set);
	(void)sigaddset(&set, SIGTERM);
	(void)sigaddset(&set, SIGINT);
	(void)sigaddset(&set, SIGHUP);
	(void)sigprocmask(SIG_BLOCK, &set, NULL);
}

/**
 * print_stdout() - best-effort output before any logger exists.
 *
 * --help and --version run before sessd_log_init(); a closed stdout must not
 * turn a successful query into a failure.
 */
static void
print_stdout(const char *text)
{
	/* A closed stdout must not turn a successful --help/--version into a
	 * failure, so the return value is deliberately ignored here. */
	(void)fputs(text, stdout);
}

/**
 * print_stdoutf() - format the version line before logging is initialized.
 *
 * The version string is built at runtime; using stdio here avoids creating a
 * logger for a process that is about to exit.
 */
static void
print_stdoutf(const char *format, ...)
{
	va_list ap;

	va_start(ap, format);
	if (vfprintf(stdout, format, ap) < 0) {
		/* stdout may be closed; there is no logger yet, and a failed
		 * version print must not fail the process. */
	}
	va_end(ap);
}

/**
 * print_stderr() - formatted stderr output for pre-init failures.
 *
 * This is the documented pre-init exception: main.c may report CLI,
 * daemonize, and log-init failures before sessd_log_init().
 */
static void
print_stderr(const char *format, ...)
{
	va_list ap;

	va_start(ap, format);
	if (vfprintf(stderr, format, ap) < 0) {
		/* stderr may be closed too; there is no logger yet, so a failed
		 * pre-init print simply goes unreported. */
	}
	va_end(ap);
}

/**
 * print_cli_error() - render a CLI parse error and the short usage hint.
 */
static void
print_cli_error(const struct cli_options *options)
{
	const char *argument = options->error_arg;

	switch (options->error_code) {
	case CLI_ERR_MISSING_VALUE:
		print_stderr("sessd: option '--config' requires a value (use --config PATH)\n");
		break;
	case CLI_ERR_UNSUPPORTED_SYNTAX:
		print_stderr("sessd: not --config=: use --config PATH, not '%s'\n",
		             argument != NULL ? argument : "");
		break;
	case CLI_ERR_PATH_TOO_LONG:
		print_stderr("sessd: option '--config' requires a shorter path: '%s'\n",
		             argument != NULL ? argument : "");
		break;
	case CLI_ERR_UNEXPECTED_POSITIONAL:
		print_stderr("sessd: positional arguments are not accepted: '%s' (use --help)\n",
		             argument != NULL ? argument : "");
		break;
	case CLI_ERR_UNKNOWN_OPTION:
		if (argument != NULL && argument[0] == '-' && argument[1] != '-') {
			print_stderr("sessd: short options are not supported: '%s'; use --help\n",
			             argument);
		} else {
			print_stderr("sessd: unknown option '%s'; use --help\n",
			             argument != NULL ? argument : "");
		}
		break;
	default:
		print_stderr("sessd: unknown option or invalid argument; use --help\n");
		break;
	}
	print_stderr("%s", cli_usage_short());
}

/**
 * restrict_database_permissions() - keep the history database private.
 *
 * SQLite creates the main file, WAL, and SHM according to the process umask.
 * The daemon sets umask 0077 before opening the database, but an existing
 * database may still carry a permissive mode from an older install. chmod is
 * the final, explicit guard: the history is private to the daemon account,
 * while the Varlink socket and spool have their own documented modes.
 */
static int
restrict_database_permissions(const char *path)
{
	static const char *const suffixes[] = { "", "-wal", "-shm" };
	char                     auxiliary[SESSD_MAX_PATH_LEN + 5U];
	size_t                   index;

	if (path[0] == ':') {
		return 0;
	}
	for (index = 0; index < sizeof(suffixes) / sizeof(suffixes[0]); ++index) {
		size_t path_length = strlen(path);
		size_t suffix_length = strlen(suffixes[index]);

		if (path_length + suffix_length + 1U > sizeof(auxiliary)) {
			return -ENAMETOOLONG;
		}
		for (size_t offset = 0; offset < path_length; ++offset) {
			auxiliary[offset] = path[offset];
		}
		for (size_t offset = 0; offset <= suffix_length; ++offset) {
			auxiliary[path_length + offset] = suffixes[index][offset];
		}
		if (chmod(auxiliary, 0600) != 0 && errno != ENOENT) {
			return -errno;
		}
	}
	return 0;
}

#define SESSD_CLEAN_SHUTDOWN_NAME "/.clean_shutdown"

static int
clean_shutdown_path(const char *db_path, char *out, size_t size)
{
	static const char name[] = SESSD_CLEAN_SHUTDOWN_NAME;
	const size_t      name_length = sizeof(name) - 1U;
	const char       *slash;
	size_t            directory_length;
	size_t            index;

	if (strcmp(db_path, ":memory:") == 0) {
		return 1;
	}
	slash = strrchr(db_path, '/');
	directory_length = slash == NULL ? 0U : (size_t)(slash - db_path);
	if (slash == NULL) {
		if (2U + name_length + 1U > size) {
			return -ENAMETOOLONG;
		}
		out[0] = '.';
		index = 1U;
	} else if (directory_length == 0U) {
		if (name_length + 1U > size) {
			return -ENAMETOOLONG;
		}
		index = 0U;
	} else {
		if (directory_length + name_length + 1U > size) {
			return -ENAMETOOLONG;
		}
		for (index = 0; index < directory_length; ++index) {
			out[index] = db_path[index];
		}
	}
	for (size_t offset = 0; offset < name_length; ++offset) {
		out[index + offset] = name[offset];
	}
	out[index + name_length] = '\0';
	return 0;
}

static int
mark_clean_shutdown(const char *db_path)
{
	char path[SESSD_MAX_PATH_LEN + 32U];
	int  fd;
	int  path_rc = clean_shutdown_path(db_path, path, sizeof(path));

	if (path_rc == 1) {
		/* In-memory databases have no directory for the marker; their
		 * clean-state is tracked only for this process lifetime anyway. */
		return 0;
	}
	if (path_rc != 0) {
		return -ENAMETOOLONG;
	}
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
	if (fd < 0) {
		return -errno;
	}
	if (close(fd) != 0) {
		return -errno;
	}
	return 0;
}

struct main_state {
	struct cli_options           cli;
	struct sessd_config          config;
	struct sessd_db             *db;
	struct sessd_session_manager session;
	struct sessd_live_state     *live_state;
	struct sessd_pid_monitor     pid_monitor;
	bool                         pid_monitor_ready;
	struct sessd_varlink_server *varlink;
	struct daemon_ctx            ctx;
	bool                         was_clean;
};

static bool
parse_cli_and_config(int argc, char **argv, struct main_state *state, int *exit_code)
{
	char clean_flag[SESSD_MAX_PATH_LEN + 32U];
	int  rc = cli_parse(argc, argv, &state->cli);

	if (rc != 0) {
		print_cli_error(&state->cli);
		*exit_code = SESSD_EXIT_USAGE;
		return false;
	}
	if (state->cli.show_help) {
		print_stdout(cli_usage());
		*exit_code = SESSD_EXIT_OK;
		return false;
	}
	if (state->cli.show_version) {
		print_stdoutf("sessd %s\n", SESSD_VERSION_STRING);
		*exit_code = SESSD_EXIT_OK;
		return false;
	}

	/* --help and --version are informational; every daemon start is gated.
	 * Skipping the check for them keeps a locked-down host usable enough to
	 * read the instructions. */
	if (require_unprivileged() != 0) {
		*exit_code = SESSD_EXIT_FAILURE;
		return false;
	}

	/* Apply the private umask in both foreground and daemonized modes. The
	 * database, WAL, and SHM inherit it; the Varlink server temporarily relaxes
	 * the umask when creating the socket directory and binding the socket. */
	(void)umask((mode_t)SESSD_DAEMON_UMASK);

	rc = sessd_config_load(state->cli.config_path, &state->config);
	if (rc != 0) {
		print_stderr("sessd: configuration error: %s",
		             sessd_config_error_string(state->config.error_code));
		if (state->config.error_line != 0U) {
			print_stderr(" at line %zu", state->config.error_line);
		}
		print_stderr("\n");
		*exit_code = SESSD_EXIT_USAGE;
		return false;
	}

	if (clean_shutdown_path(state->config.db_path, clean_flag, sizeof(clean_flag)) == 0) {
		state->was_clean = access(clean_flag, F_OK) == 0;
		(void)unlink(clean_flag);
	}
	return true;
}

static bool
init_daemon(struct main_state *state, int *exit_code)
{
	int rc;

	if (!state->cli.foreground) {
		rc = daemon_detach();
		if (rc != 0) {
			print_stderr("sessd: daemon startup failed: %s\n", strerror(-rc));
			*exit_code = SESSD_EXIT_FAILURE;
			return false;
		}
	}

	rc = sessd_log_init(state->cli.foreground, state->config.log_level);
	if (rc != 0) {
		if (state->cli.foreground) {
			print_stderr("sessd: logging initialization failed: %s\n", strerror(-rc));
			*exit_code = SESSD_EXIT_FAILURE;
			return false;
		}
		/* After daemon_detach() the original process has already _exit(0)ed;
		 * the grandchild must not unwind into main and exit through the old
		 * process's cleanup path. */
		_exit(SESSD_EXIT_FAILURE);
	}
	if (state->config.ignored_keys != 0U) {
		sessd_log_warn("config: %zu unknown configuration key(s) ignored\n",
		               state->config.ignored_keys);
	}
	return true;
}

static bool
init_database(struct main_state *state, int *exit_code)
{
	int rc = sessd_db_open(state->config.db_path, &state->db);

	if (rc != 0) {
		sessd_log_error("database open failed: %s\n", strerror(-rc));
		(void)sessd_log_shutdown();
		*exit_code = SESSD_EXIT_FAILURE;
		return false;
	}
	rc = restrict_database_permissions(state->config.db_path);
	if (rc != 0) {
		sessd_log_error("database permissions failed: %s\n", strerror(-rc));
		(void)sessd_db_close(state->db);
		(void)sessd_log_shutdown();
		*exit_code = SESSD_EXIT_FAILURE;
		return false;
	}
	rc = sessd_session_init(&state->session, state->db, SESSD_SESSION_DEFAULT_TIMEOUT_US);
	if (rc != 0) {
		sessd_log_error("session init failed: %s\n", strerror(-rc));
		(void)sessd_db_close(state->db);
		(void)sessd_log_shutdown();
		*exit_code = SESSD_EXIT_FAILURE;
		return false;
	}
	/* Apply the configured retention at startup. Without this, the session
	 * manager keeps its 365-day default until a SIGHUP changes the value, so
	 * `prune_after_days` from the config file is silently ignored on boot,
	 * which is exactly the kind of bug nobody notices for months. */
	sessd_session_set_retention_days(&state->session, state->config.prune_after_days);
	sessd_session_configure_db_health(&state->session, state->db, state->was_clean);
	return true;
}

static bool
init_live_state(struct main_state *state, int *exit_code)
{
	int rc = sessd_live_state_init(state->config.live_state, state->db, &state->session, NULL,
	                               &state->live_state);

	if (rc != 0) {
		sessd_log_error("live-state init failed: %s\n", strerror(-rc));
		(void)sessd_db_close(state->db);
		(void)sessd_log_shutdown();
		*exit_code = SESSD_EXIT_FAILURE;
		return false;
	}
	state->ctx.live_state = state->live_state;
	return true;
}

static void
replay_spool(struct main_state *state)
{
	int rc = sessd_daemon_spool_replay(state->db, &state->session, SESSD_SPOOL_DEFAULT_DIR);

	if (rc != 0) {
		sessd_log_warn("spool replay failed: %s\n", strerror(-rc));
	}
}

/**
 * reconcile_restart() - close stale open sessions before serving.
 *
 * A restart loses all pidfds from the previous daemon process, so no live
 * process identity exists for rows left open in the database. Close them
 * fail-closed before the Varlink listener can start a new session; a failure
 * is fatal rather than leaving stale open rows behind.
 */
static bool
reconcile_restart(struct main_state *state, int *exit_code)
{
	int64_t closed = 0;
	int     rc = sessd_db_session_close_all_open(state->db, &closed);

	if (rc != 0) {
		sessd_log_error("restart reconciliation failed: %s\n", strerror(-rc));
		sessd_live_state_destroy(state->live_state);
		(void)sessd_db_close(state->db);
		(void)sessd_log_shutdown();
		*exit_code = SESSD_EXIT_FAILURE;
		return false;
	}
	if (closed > 0) {
		sessd_log_info("restart reconciliation: closed %lld stale open session(s)\n",
		               (long long)closed);
	}
	return true;
}

static bool
init_pid_monitor(struct main_state *state, int *exit_code)
{
	int rc = sessd_pid_monitor_init(&state->pid_monitor, state->db, &state->session, 0);

	if (rc != 0) {
		sessd_log_error("pid monitor init failed: %s\n", strerror(-rc));
		sessd_live_state_destroy(state->live_state);
		(void)sessd_db_close(state->db);
		(void)sessd_log_shutdown();
		*exit_code = SESSD_EXIT_FAILURE;
		return false;
	}
	state->pid_monitor_ready = true;
	state->ctx.pid_monitor = &state->pid_monitor;
	return true;
}

static bool
init_varlink(struct main_state *state, int *exit_code)
{
	int rc = sessd_varlink_server_init(&state->varlink, state->db, &state->session,
	                                   state->live_state, &state->pid_monitor,
	                                   state->config.socket_path, SESSD_CLIENT_IDLE_TIMEOUT_MS);

	if (rc != 0) {
		sessd_log_error("varlink init failed: %s\n", strerror(-rc));
		if (state->pid_monitor_ready) {
			sessd_pid_monitor_destroy(&state->pid_monitor);
		}
		sessd_live_state_destroy(state->live_state);
		(void)sessd_db_close(state->db);
		(void)sessd_log_shutdown();
		*exit_code = SESSD_EXIT_FAILURE;
		return false;
	}
	state->ctx.varlink = state->varlink;
	return true;
}

static int
run_daemon(struct main_state *state)
{
	int rc = daemon_run(&state->ctx);

	if (rc != 0) {
		sessd_log_error("daemon loop failed: %s\n", strerror(-rc));
	}
	return rc;
}

static int
shutdown_all(struct main_state *state, int rc)
{
	int db_close_rc;
	int shutdown_rc;

	/* daemon_run() already drains the Varlink server on every exit path,
	 * including setup and poll failures. Draining again here would double
	 * the bounded shutdown wait, so destroy and close remaining clients
	 * directly. */
	sessd_varlink_server_destroy(state->varlink);
	if (state->pid_monitor_ready) {
		sessd_pid_monitor_destroy(&state->pid_monitor);
	}
	sessd_live_state_destroy(state->live_state);
	db_close_rc = sessd_db_close(state->db);
	if (rc == 0 && db_close_rc == 0) {
		if (mark_clean_shutdown(state->config.db_path) != 0) {
			sessd_log_warn("cannot write clean-shutdown marker\n");
		}
	}
	shutdown_rc = sessd_log_shutdown();
	if (rc == 0 && shutdown_rc != 0) {
		rc = shutdown_rc;
	}
	return rc == 0 ? SESSD_EXIT_OK : SESSD_EXIT_FAILURE;
}

/**
 * keep_restart_only_config() - restore fields that cannot be reloaded.
 *
 * db_path, socket_path, and live_state require reopening resources owned by
 * the event loop, so a SIGHUP must not swap them mid-run. Rewriting them into
 * `next` keeps state->config consistent with the subsystems that are actually
 * still running; otherwise a later reload would compare against a config
 * that describes resources we never opened.
 */
static void
keep_restart_only_config(struct sessd_config *next, const struct sessd_config *current)
{
	if (strcmp(next->db_path, current->db_path) != 0) {
		sessd_log_warn("config reload: db_path is restart-only; ignored\n");
		(void)sessd_strlcpy(next->db_path, sizeof(next->db_path), current->db_path);
	}
	if (strcmp(next->socket_path, current->socket_path) != 0) {
		sessd_log_warn("config reload: socket_path is restart-only; ignored\n");
		(void)sessd_strlcpy(next->socket_path, sizeof(next->socket_path),
		                    current->socket_path);
	}
	if (next->live_state != current->live_state) {
		sessd_log_warn("config reload: live_state is restart-only; ignored\n");
		next->live_state = current->live_state;
	}
}

static int
apply_runtime_reload(struct main_state *state, const struct sessd_config *next, bool *log_changed,
                     bool *retention_changed)
{
	*log_changed = next->log_level != state->config.log_level;
	*retention_changed = next->prune_after_days != state->config.prune_after_days;
	if (*log_changed) {
		int rc = sessd_log_set_level(next->log_level);

		if (rc != 0) {
			sessd_log_warn("config reload: invalid log level; keeping current\n");
			return rc;
		}
	}
	if (*retention_changed) {
		sessd_session_set_retention_days(&state->session, next->prune_after_days);
	}
	return 0;
}

static int
reload_config(void *userdata)
{
	struct main_state  *state = userdata;
	struct sessd_config next;
	bool                log_changed;
	bool                retention_changed;
	int                 rc = sessd_config_load(state->cli.config_path, &next);

	if (rc != 0) {
		sessd_log_warn("config reload failed: %s",
		               sessd_config_error_string(next.error_code));
		if (next.error_line != 0U) {
			sessd_log_warn(" at line %zu", next.error_line);
		}
		sessd_log_warn("; keeping current configuration\n");
		return rc;
	}
	keep_restart_only_config(&next, &state->config);
	rc = apply_runtime_reload(state, &next, &log_changed, &retention_changed);
	if (rc != 0) {
		return rc;
	}
	state->config = next;
	if (!log_changed && !retention_changed) {
		sessd_log_info("config reload: no changes\n");
	} else {
		sessd_log_info("config reload: applied log_level=%d retention_days=%u\n",
		               state->config.log_level, state->config.prune_after_days);
	}
	return 0;
}

int
main(int argc, char **argv)
{
	struct main_state state = { 0 };
	int               exit_code = 0;
	int               rc;

	block_shutdown_signals();
	if (!parse_cli_and_config(argc, argv, &state, &exit_code)) {
		return exit_code;
	}
	if (!init_daemon(&state, &exit_code)) {
		return exit_code;
	}
	if (!init_database(&state, &exit_code)) {
		return exit_code;
	}
	if (!init_live_state(&state, &exit_code)) {
		return exit_code;
	}
	if (!reconcile_restart(&state, &exit_code)) {
		return exit_code;
	}
	replay_spool(&state);
	if (!init_pid_monitor(&state, &exit_code)) {
		return exit_code;
	}
	if (!init_varlink(&state, &exit_code)) {
		return exit_code;
	}
	state.ctx.reload = reload_config;
	state.ctx.reload_userdata = &state;
	rc = run_daemon(&state);
	return shutdown_all(&state, rc);
}
