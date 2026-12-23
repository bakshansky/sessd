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
#include "sessd/shadow.h"
#include "sessd/spool.h"
#include "sessd/spool_replay.h"
#include "sessd/util_string.h"
#include "sessd/util_time.h"
#include "sessd/varlink.h"

/* The test escape hatch must never reach a release binary. Meson defines
 * SESSD_TEST_ALLOW_UNPRIVILEGED=1 only for the non-installed sessd-test
 * helper and the unit-test entry points. A release build that defines the
 * macro at all (for example `-DSESSD_TEST_ALLOW_UNPRIVILEGED=0`, or with a
 * different value) is rejected here. */
#ifdef SESSD_TEST_ALLOW_UNPRIVILEGED
#	if SESSD_TEST_ALLOW_UNPRIVILEGED != 1
#		error "SESSD_TEST_ALLOW_UNPRIVILEGED is only valid in a test build (value must be 1)"
#	endif
#	ifndef BUILD_TESTING
/* A value of 1 is the meson test-build marker; promote it to BUILD_TESTING
 * so the release gate below stays explicit. */
#		define BUILD_TESTING 1
#	endif
#endif

/* Linux capability numbers are stable ABI values (capability.h). 12 and 19
 * will still be NetAdmin and Ptrace long after your favourite init system has
 * been replaced twice. Libcap is not worth dependency for two integers. */
#define SESSD_CAP_NET_ADMIN 12U
#define SESSD_CAP_SYS_PTRACE 19U
#define SESSD_REQUIRED_CAPS                                                                        \
	((UINT64_C(1) << SESSD_CAP_NET_ADMIN) | (UINT64_C(1) << SESSD_CAP_SYS_PTRACE))

#if defined(__GNUC__) || defined(__clang__)
#	define SESSD_MAYBE_UNUSED __attribute__((unused))
#else
#	define SESSD_MAYBE_UNUSED
#endif

/**
 * struct cap_state - the four capability sets that matter for the contract.
 *
 * CapEff must equal SESSD_REQUIRED_CAPS; CapPrm must not grant more than
 * CapEff; CapBnd must contain exactly the required bits; CapAmb must be empty
 * (systemd grants the required pair as ambient capabilities, but a stray
 * ambient bit would be silently inherited by PAM helpers).
 */
struct cap_state {
	uint64_t effective;
	uint64_t permitted;
	uint64_t bounding;
	uint64_t ambient;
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
 * read_effective_capabilities() - compatibility wrapper used by unit tests.
 *
 * Kept as a distinct entry point because test_main_helpers.c wraps read() and
 * close() to check that a read failure's errno survives cleanup; inlining it
 * would remove the seam the test needs.
 */
static int read_effective_capabilities(uint64_t *out) SESSD_MAYBE_UNUSED;
static int
read_effective_capabilities(uint64_t *out)
{
	return read_capability_field("CapEff:", out);
}

static bool has_effective_capability(uint64_t     capabilities,
                                     unsigned int capability) SESSD_MAYBE_UNUSED;
static bool
has_effective_capability(uint64_t capabilities, unsigned int capability)
{
	return (capabilities & (UINT64_C(1) << capability)) != 0U;
}

/**
 * read_capabilities() - read all four capability sets from /proc/self/status.
 */
static int
read_capabilities(struct cap_state *out)
{
	if (out == NULL) {
		return -EINVAL;
	}
	*out = (struct cap_state){ 0 };
	if (read_effective_capabilities(&out->effective) != 0) {
		return -ENOENT;
	}
	if (read_capability_field("CapPrm:", &out->permitted) != 0 ||
	    read_capability_field("CapBnd:", &out->bounding) != 0 ||
	    read_capability_field("CapAmb:", &out->ambient) != 0) {
		return -ENOENT;
	}
	return 0;
}

/**
 * drop_extra_capabilities() - shrink the bounding set to the required pair.
 *
 * prctl(PR_CAPBSET_DROP) is permitted for the current process without
 * CAP_SETPCAP as long as the bit being dropped is in its bounding set. Errors
 * are fatal: leaving an extra bound capability would allow a PAM helper to
 * regain it later.
 *
 * An exception is EPERM when the kernel has already restricted CapBnd to
 * SESSD_REQUIRED_CAPS (as systemd's CapabilityBoundingSet= does): dropping a
 * bit that is not in the bounding set fails with EPERM, so the loop would
 * otherwise crash-loop the service. Verify CapBnd from /proc/self/status
 * before treating EPERM as benign; any wider bounding set stays fatal.
 */
static int
drop_extra_capabilities(void)
{
	for (unsigned int capability = 0U; capability < 64U; ++capability) {
		uint64_t bit = UINT64_C(1) << capability;

		if ((bit & SESSD_REQUIRED_CAPS) != 0U) {
			continue;
		}
		if (prctl(PR_CAPBSET_DROP, capability, 0UL, 0UL, 0UL) != 0) {
			int saved_errno = errno;

			if (saved_errno == EINVAL) {
				/* Capability not compiled into this kernel: nothing to
				 * drop, and treating it as fatal would break older
				 * kernels that never had the bit in the first place. */
				continue;
			}
			if (saved_errno == EPERM) {
				uint64_t bounding = 0;

				/* Re-read CapBnd on EPERM: the bounding set shrinks as
				 * bits are dropped, so a cached value could hide a
				 * stray capability. */
				if (read_capability_field("CapBnd:", &bounding) == 0 &&
				    (bounding & ~SESSD_REQUIRED_CAPS) == 0U) {
					continue;
				}
			}
			sessd_log_fatal("sessd: cannot drop capability %u from bounding set: %s\n",
			                capability, strerror(saved_errno));
			return -saved_errno;
		}
	}
	return 0;
}

/**
 * require_privileges() - enforce the non-root capability contract.
 *
 * The daemon must never run as UID 0; systemd starts it as `sessd` and grants
 * only CAP_NET_ADMIN and CAP_SYS_PTRACE as ambient capabilities. Verify the
 * exact effective mask (not just two bits), check the permitted/bounding/
 * ambient sets for strays, then drop every other bit from the bounding set
 * before any database, socket, or spool operation. A failure is fatal, not a
 * warning: silently continuing would run with an unexpected privilege set.
 */
static int require_privileges(void) SESSD_MAYBE_UNUSED;
static int
require_privileges(void)
{
	struct cap_state caps;
	int              rc;

	if (geteuid() == 0) {
		sessd_log_fatal(
			"sessd must not run as root. Start it via systemd "
			"(sessd.service) which drops privileges to user 'sessd' and sets required "
			"capabilities. For manual testing, use `setpriv --reuid=sessd "
			"--regid=sessd --clear-groups --bounding-set=-all "
			"--caps=cap_net_admin,cap_sys_ptrace+eip "
			"--ambient-caps=cap_net_admin,cap_sys_ptrace -- ./sessd ...`\n");
		return -EPERM;
	}
	rc = read_capabilities(&caps);
	if (rc != 0) {
		sessd_log_fatal("sessd: cannot read capabilities from /proc/self/status: %s\n",
		                strerror(-rc));
		return rc;
	}
	if (caps.effective != SESSD_REQUIRED_CAPS) {
		sessd_log_fatal(
			"sessd requires CAP_NET_ADMIN and CAP_SYS_PTRACE as the exact "
			"effective capability set (got %016llx, expected %016llx). Start it via "
			"sessd.service, or use `setpriv "
			"--ambient-caps=cap_net_admin,cap_sys_ptrace` "
			"or `capsh --caps=cap_net_admin,cap_sys_ptrace+eip "
			"--addamb=cap_net_admin,cap_sys_ptrace --user=sessd -- -c './sessd ...'`\n",
			(unsigned long long)caps.effective,
			(unsigned long long)SESSD_REQUIRED_CAPS);
		return -EPERM;
	}
	if ((caps.permitted & ~SESSD_REQUIRED_CAPS) != 0U ||
	    (caps.bounding & ~SESSD_REQUIRED_CAPS) != 0U ||
	    (caps.ambient & ~SESSD_REQUIRED_CAPS) != 0U) {
		sessd_log_fatal(
			"sessd rejects extra capabilities: permitted=%016llx "
			"bounding=%016llx ambient=%016llx; only CAP_NET_ADMIN and CAP_SYS_PTRACE "
			"are allowed\n",
			(unsigned long long)caps.permitted, (unsigned long long)caps.bounding,
			(unsigned long long)caps.ambient);
		return -EPERM;
	}
	if ((caps.bounding & SESSD_REQUIRED_CAPS) != SESSD_REQUIRED_CAPS) {
		sessd_log_fatal(
			"sessd requires CAP_NET_ADMIN and CAP_SYS_PTRACE in its bounding set\n");
		return -EPERM;
	}
	rc = drop_extra_capabilities();
	if (rc != 0) {
		return rc;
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
	struct sessd_shadow         *shadow;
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

#ifndef SESSD_TEST_ALLOW_UNPRIVILEGED
	/* --help and --version are informational; every daemon start is gated.
	 * Skipping the check for them keeps a locked-down host usable enough to
	 * read the instructions. */
	if (require_privileges() != 0) {
		*exit_code = SESSD_EXIT_FAILURE;
		return false;
	}
#endif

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
path_exists(const char *path)
{
	return access(path, F_OK) == 0;
}

static bool
environ_has_container_marker(void)
{
	char        buffer[8192];
	const char *cursor;
	const char *end;
	ssize_t     count;
	int         fd = open("/proc/1/environ", O_RDONLY | O_CLOEXEC);

	if (fd < 0) {
		return false;
	}
	count = read(fd, buffer, sizeof(buffer) - 1U);
	(void)close(fd);
	if (count <= 0) {
		return false;
	}
	buffer[count] = '\0';
	cursor = buffer;
	end = buffer + count;
	while (cursor < end) {
		size_t length = strlen(cursor);

		if (length > 10U && memcmp(cursor, "container=", 10U) == 0) {
			return true;
		}
		cursor += length + 1U;
	}
	return false;
}

static bool
in_container(void)
{
	return path_exists("/.dockerenv") || path_exists("/run/.containerenv") ||
	       path_exists("/run/systemd/container") || path_exists("/dev/.lxc-boot-id") ||
	       environ_has_container_marker();
}

/**
 * warn_if_private_pid_namespace() - detect a container without --pid=host.
 *
 * A container with a private PID namespace sees /proc/1 as its own init, so
 * /proc/1/root is the same inode as /. With --pid=host, /proc/1 is the host
 * init and the stat is normally denied by ptrace policy (or resolves to a
 * different root). This is a warning, not a startup failure: the daemon still
 * serves reads and explicit PAM logouts, but netlink and SO_PEERCRED cannot
 * match host processes.
 */
static void
warn_if_private_pid_namespace(void)
{
	struct stat root_stat;
	struct stat init_root_stat;

	if (!in_container()) {
		return;
	}
	if (stat("/", &root_stat) != 0 || stat("/proc/1/root", &init_root_stat) != 0) {
		return;
	}
	if (root_stat.st_dev != init_root_stat.st_dev ||
	    root_stat.st_ino != init_root_stat.st_ino) {
		return;
	}
	sessd_log_warn("running in a container without --pid=host; netlink and SO_PEERCRED report "
	               "namespace-local PIDs, so sessions will not be tracked correctly\n");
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
	warn_if_private_pid_namespace();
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

static bool
init_shadow(struct main_state *state, int *exit_code)
{
#ifdef HAVE_SHADOW
	struct sessd_shadow_config shadow_config = {
		.wtmp_enabled = state->config.shadow_wtmp,
		.btmp_enabled = state->config.shadow_btmp,
	};

	if (sessd_strlcpy(shadow_config.wtmp_path, sizeof(shadow_config.wtmp_path),
	                  state->config.shadow_wtmp_path) != 0 ||
	    sessd_strlcpy(shadow_config.btmp_path, sizeof(shadow_config.btmp_path),
	                  state->config.shadow_btmp_path) != 0) {
		sessd_log_error("shadow path exceeds the internal buffer\n");
		sessd_shadow_destroy(state->shadow);
		sessd_live_state_destroy(state->live_state);
		(void)sessd_db_close(state->db);
		(void)sessd_log_shutdown();
		*exit_code = SESSD_EXIT_FAILURE;
		return false;
	}
	if (sessd_shadow_init(&shadow_config, &state->shadow) != 0) {
		sessd_log_warn("shadow init failed, continuing without legacy files\n");
	}
	state->ctx.shadow = state->shadow;
#else
	(void)state;
	(void)exit_code;
#endif
	return true;
}

static void
replay_spool(struct main_state *state)
{
	int rc = sessd_daemon_spool_replay(state->db, &state->session, state->shadow,
	                                   SESSD_SPOOL_DEFAULT_DIR);

	if (rc != 0) {
		sessd_log_warn("spool replay failed: %s\n", strerror(-rc));
	}
}

static void
init_pid_monitor(struct main_state *state)
{
	if (sessd_pid_monitor_init(&state->pid_monitor, state->db, &state->session, NULL, 0) == 0) {
		state->pid_monitor_ready = true;
		state->ctx.pid_monitor = &state->pid_monitor;
	} else {
		sessd_log_warn("pid monitor init failed, continuing without monitoring\n");
	}
}

static bool
init_varlink(struct main_state *state, int *exit_code)
{
	int rc = sessd_varlink_server_init(&state->varlink, state->db, &state->session,
	                                   state->live_state, state->shadow,
	                                   state->config.socket_path, SESSD_CLIENT_IDLE_TIMEOUT_MS);

	if (rc != 0) {
		sessd_log_error("varlink init failed: %s\n", strerror(-rc));
		if (state->pid_monitor_ready) {
			sessd_pid_monitor_destroy(&state->pid_monitor);
		}
		sessd_shadow_destroy(state->shadow);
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
	sessd_shadow_destroy(state->shadow);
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

#ifdef HAVE_SHADOW
static int
shadow_config_from(const struct sessd_config *config, struct sessd_shadow_config *out)
{
	*out = (struct sessd_shadow_config){ 0 };
	out->wtmp_enabled = config->shadow_wtmp;
	out->btmp_enabled = config->shadow_btmp;
	if (sessd_strlcpy(out->wtmp_path, sizeof(out->wtmp_path), config->shadow_wtmp_path) != 0 ||
	    sessd_strlcpy(out->btmp_path, sizeof(out->btmp_path), config->shadow_btmp_path) != 0) {
		return -ENAMETOOLONG;
	}
	return 0;
}
#endif

static bool
shadow_config_equal(const struct sessd_config *left, const struct sessd_config *right)
{
	return left->shadow_wtmp == right->shadow_wtmp && left->shadow_btmp == right->shadow_btmp &&
	       strcmp(left->shadow_wtmp_path, right->shadow_wtmp_path) == 0 &&
	       strcmp(left->shadow_btmp_path, right->shadow_btmp_path) == 0;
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
prepare_shadow_reload(struct main_state *state, struct sessd_config *next,
                      struct sessd_shadow **out, bool *changed)
{
	*out = NULL;
	*changed = !shadow_config_equal(next, &state->config);
	if (!*changed) {
		return 0;
	}
#ifdef HAVE_SHADOW
	{
		struct sessd_shadow_config shadow_config;
		int                        rc = shadow_config_from(next, &shadow_config);

		if (rc == 0) {
			rc = sessd_shadow_init(&shadow_config, out);
		}
		if (rc != 0) {
			sessd_log_warn(
				"config reload: cannot apply shadow changes: %s; keeping current\n",
				strerror(-rc));
		}
		return rc;
	}
#else
	sessd_log_warn("config reload: shadow support is not built; shadow changes ignored\n");
	next->shadow_wtmp = state->config.shadow_wtmp;
	next->shadow_btmp = state->config.shadow_btmp;
	(void)sessd_strlcpy(next->shadow_wtmp_path, sizeof(next->shadow_wtmp_path),
	                    state->config.shadow_wtmp_path);
	(void)sessd_strlcpy(next->shadow_btmp_path, sizeof(next->shadow_btmp_path),
	                    state->config.shadow_btmp_path);
	*changed = false;
	return 0;
#endif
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

static void
commit_shadow_reload(struct main_state *state, struct sessd_shadow *next_shadow)
{
	struct sessd_shadow *old_shadow = state->shadow;

	state->shadow = next_shadow;
	state->ctx.shadow = next_shadow;
	sessd_varlink_server_set_shadow(state->varlink, next_shadow);
	sessd_shadow_destroy(old_shadow);
}

static int
reload_config(void *userdata)
{
	struct main_state   *state = userdata;
	struct sessd_shadow *next_shadow = NULL;
	struct sessd_config  next;
	bool                 shadow_changed;
	bool                 log_changed;
	bool                 retention_changed;
	int                  rc = sessd_config_load(state->cli.config_path, &next);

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
	rc = prepare_shadow_reload(state, &next, &next_shadow, &shadow_changed);
	if (rc != 0) {
		return rc;
	}
	rc = apply_runtime_reload(state, &next, &log_changed, &retention_changed);
	if (rc != 0) {
		sessd_shadow_destroy(next_shadow);
		return rc;
	}
	if (shadow_changed) {
		commit_shadow_reload(state, next_shadow);
	}
	state->config = next;
	if (next.ignored_keys != 0U) {
		sessd_log_warn("config: %zu unknown configuration key(s) ignored\n",
		               next.ignored_keys);
	}
	if (!shadow_changed && !log_changed && !retention_changed) {
		sessd_log_info("config reload: no changes\n");
	} else {
		sessd_log_info("config reload: applied log_level=%d retention_days=%u shadow=%s\n",
		               state->config.log_level, state->config.prune_after_days,
		               shadow_changed ? "changed" : "unchanged");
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
	if (!init_shadow(&state, &exit_code)) {
		return exit_code;
	}
	replay_spool(&state);
	init_pid_monitor(&state);
	if (!init_varlink(&state, &exit_code)) {
		return exit_code;
	}
	state.ctx.reload = reload_config;
	state.ctx.reload_userdata = &state;
	rc = run_daemon(&state);
	return shutdown_all(&state, rc);
}
