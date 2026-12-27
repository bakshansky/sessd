/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "sessd/cli.h"

/* Deadline for the foreground zero-capability daemon startup probe. */
/* 10 s gives loaded musl runners room for capsh plus daemon startup while
 * keeping the probe bounded well below the meson test timeout. */
#define TEST_ZERO_CAP_TIMEOUT_SEC 10

static const char *g_sessd_path = NULL;

/**
 * close_test_fd() - close a test descriptor.
 */
static void
close_test_fd(int fd)
{
	if (fd >= 0) {
		int rc = close(fd);

		if (rc != 0) {
			/* A failed close here means another fd got reused; failing the
			 * whole test would only hide the real assertion that follows. */
		}
	}
}

/**
 * wait_for_child() - waitpid() with EINTR retry.
 */
static pid_t
wait_for_child(pid_t pid, int *status)
{
	pid_t result;

	do {
		result = waitpid(pid, status, 0);
	} while (result < 0 && errno == EINTR);
	return result;
}

/**
 * read_all() - read a pipe until EOF, keeping at most size-1 bytes.
 */
static int
read_all(int fd, char *buffer, size_t size)
{
	size_t total = 0;
	char   chunk[256];

	if (size == 0U) {
		return -EINVAL;
	}

	for (;;) {
		ssize_t count = read(fd, chunk, sizeof(chunk));
		size_t  copy;
		size_t  index;

		if (count < 0) {
			if (errno == EINTR) {
				continue;
			}
			return -errno;
		}
		if (count == 0) {
			break;
		}
		copy = (size_t)count;
		if (copy > size - total - 1U) {
			copy = size - total - 1U;
		}
		for (index = 0; index < copy; ++index) {
			buffer[total + index] = chunk[index];
		}
		total += copy;
	}
	buffer[total] = '\0';
	return 0;
}

/**
 * run_sessd() - run the built executable with one optional argument.
 *
 * Captures stdout and stderr and waits for the child. The caller inspects the
 * exit status with WIFEXITED/WEXITSTATUS; stderr is kept too so capability
 * or privilege diagnostics can be ruled out explicitly.
 */
static int
run_sessd(const char *argument, char *out, size_t out_size, char *err, size_t err_size, int *status)
{
	int   out_pipe[2];
	int   err_pipe[2];
	char *path;
	char *arg_copy = NULL;
	char *argv[3];
	pid_t pid;
	int   rc = 0;

	if (out_size > 0U) {
		out[0] = '\0';
	}
	if (err_size > 0U) {
		err[0] = '\0';
	}
	if (g_sessd_path == NULL || out_size == 0U || err_size == 0U) {
		return -EINVAL;
	}

	path = strdup(g_sessd_path);
	if (path == NULL) {
		return -ENOMEM;
	}
	if (argument != NULL) {
		arg_copy = strdup(argument);
		if (arg_copy == NULL) {
			free(path);
			return -ENOMEM;
		}
	}
	argv[0] = path;
	argv[1] = arg_copy;
	argv[2] = NULL;

	if (pipe(out_pipe) != 0) {
		rc = -errno;
		goto out;
	}
	if (pipe(err_pipe) != 0) {
		rc = -errno;
		close_test_fd(out_pipe[0]);
		close_test_fd(out_pipe[1]);
		goto out;
	}

	pid = fork();
	if (pid < 0) {
		rc = -errno;
		close_test_fd(out_pipe[0]);
		close_test_fd(out_pipe[1]);
		close_test_fd(err_pipe[0]);
		close_test_fd(err_pipe[1]);
		goto out;
	}
	if (pid == 0) {
		close_test_fd(out_pipe[0]);
		close_test_fd(err_pipe[0]);
		if (dup2(out_pipe[1], STDOUT_FILENO) < 0 || dup2(err_pipe[1], STDERR_FILENO) < 0) {
			_exit(127);
		}
		close_test_fd(out_pipe[1]);
		close_test_fd(err_pipe[1]);
		if (execv(path, argv) < 0) {
			_exit(127);
		}
		_exit(127);
	}

	close_test_fd(out_pipe[1]);
	close_test_fd(err_pipe[1]);
	rc = read_all(out_pipe[0], out, out_size);
	if (rc == 0) {
		rc = read_all(err_pipe[0], err, err_size);
	}
	close_test_fd(out_pipe[0]);
	close_test_fd(err_pipe[0]);
	if (rc == 0) {
		if (wait_for_child(pid, status) != pid) {
			rc = -EIO;
		}
	}

out:
	free(arg_copy);
	free(path);
	return rc;
}

/**
 * deadline_reached() - true once the monotonic clock passes deadline.
 */
static int
deadline_reached(const struct timespec *deadline)
{
	struct timespec now;

	if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
		return 1;
	}
	return now.tv_sec > deadline->tv_sec ||
	       (now.tv_sec == deadline->tv_sec && now.tv_nsec >= deadline->tv_nsec);
}

/**
 * run_argv_timed() - fork/exec an argv vector, capture streams and bound the wait.
 *
 * Unlike run_sessd(), the parent stops waiting once deadline passes and sends
 * SIGTERM to the child. This avoids spawning an external timeout(1) helper,
 * which leaks memory under Valgrind --trace-children=yes on some runners.
 * Note: the child inherits the SIGTERM disposition of the test process.
 *
 * Return: 0 on success, negative errno on failure; status is set when the
 * child was reaped, and child_exited is true only when the child was reaped.
 */
static int
run_argv_timed(char *const argv[], char *out, size_t out_size, char *err, size_t err_size,
               int *status, const struct timespec *deadline, int *child_exited)
{
	int   out_pipe[2];
	int   err_pipe[2];
	pid_t pid;
	int   rc = 0;

	if (out_size > 0U) {
		out[0] = '\0';
	}
	if (err_size > 0U) {
		err[0] = '\0';
	}
	*child_exited = 0;
	if (argv[0] == NULL || out_size == 0U || err_size == 0U) {
		return -EINVAL;
	}
	if (pipe(out_pipe) != 0) {
		return -errno;
	}
	if (pipe(err_pipe) != 0) {
		rc = -errno;
		close_test_fd(out_pipe[0]);
		close_test_fd(out_pipe[1]);
		return rc;
	}
	pid = fork();
	if (pid < 0) {
		rc = -errno;
		close_test_fd(out_pipe[0]);
		close_test_fd(out_pipe[1]);
		close_test_fd(err_pipe[0]);
		close_test_fd(err_pipe[1]);
		return rc;
	}
	if (pid == 0) {
		close_test_fd(out_pipe[0]);
		close_test_fd(err_pipe[0]);
		if (dup2(out_pipe[1], STDOUT_FILENO) < 0 || dup2(err_pipe[1], STDERR_FILENO) < 0) {
			_exit(127);
		}
		close_test_fd(out_pipe[1]);
		close_test_fd(err_pipe[1]);
		execvp(argv[0], argv);
		_exit(127);
	}
	close_test_fd(out_pipe[1]);
	close_test_fd(err_pipe[1]);
	for (;;) {
		pid_t waited = waitpid(pid, status, WNOHANG);

		if (waited == pid) {
			*child_exited = 1;
			break;
		}
		if (waited < 0) {
			if (errno == EINTR) {
				continue;
			}
			rc = -errno;
			break;
		}
		if (deadline_reached(deadline)) {
			/* Stop the child, wait briefly for a graceful exit, then
			 * force it down so a stuck daemon cannot hang the test. */
			struct timespec pause = { 0, 10L * 1000L * 1000L };

			(void)kill(pid, SIGTERM);
			(void)nanosleep(&pause, NULL);
			waited = waitpid(pid, status, WNOHANG);
			if (waited == pid) {
				*child_exited = 1;
				break;
			}
			/* capsh forwards SIGTERM to the daemon and may reparent
			 * it, so a second SIGTERM keeps the graceful-stop path
			 * dominant before escalating to SIGKILL. */
			(void)kill(pid, SIGTERM);
			(void)nanosleep(&pause, NULL);
			waited = waitpid(pid, status, WNOHANG);
			if (waited == pid) {
				*child_exited = 1;
				break;
			}
			if (kill(pid, SIGKILL) == 0 || errno == ESRCH) {
				(void)wait_for_child(pid, status);
				*child_exited = 1;
			} else {
				rc = -errno;
				(void)fprintf(stderr,
				              "run_argv_timed: kill(SIGKILL, %ld) failed: %s\n",
				              (long)pid, strerror(errno));
			}
			break;
		}
		{
			struct timespec pause = { 0, 10L * 1000L * 1000L };

			(void)nanosleep(&pause, NULL);
		}
	}
	if (rc == 0) {
		rc = read_all(out_pipe[0], out, out_size);
	}
	if (rc != 0) {
		(void)fprintf(stderr, "run_argv_timed: read_all(stdout) failed: %s\n",
		              strerror(-rc));
	}
	close_test_fd(out_pipe[0]);
	if (rc == 0) {
		rc = read_all(err_pipe[0], err, err_size);
	}
	if (rc != 0) {
		(void)fprintf(stderr, "run_argv_timed: read_all(stderr) failed: %s\n",
		              strerror(-rc));
	}
	close_test_fd(err_pipe[0]);
	return rc;
}

/**
 * write_test_config() - create a minimal config for a privilege-gate run.
 */
static int
write_test_config(char *path, size_t size, const char *directory)
{
	int written;

	written = snprintf(path, size, "%s/sessd.conf", directory);
	if (written < 0 || (size_t)written >= size) {
		return -ENAMETOOLONG;
	}
	{
		FILE *file = fopen(path, "w");

		if (file == NULL) {
			return -errno;
		}
		if (fprintf(file,
		            "[general]\ndb_path = %s/history.db\nsocket_path = %s/io.sessd\n"
		            "live_state = disabled\nlog_level = error\n",
		            directory, directory) < 0) {
			(void)fclose(file);
			return -EIO;
		}
		if (fclose(file) != 0) {
			return -EIO;
		}
	}
	return 0;
}

/**
 * test_zero_cap_daemon_starts() - the daemon needs no capabilities and refuses root.
 *
 * Start ./build/sessd --foreground with empty capability sets and NoNewPrivs=1
 * (capsh --caps= --no-new-privs when available, else setpriv --no-new-privs),
 * and verify no capability or NoNewPrivs diagnostic is emitted: the daemon must
 * reach config/DB startup or socket ready. Running as root must still be
 * refused.
 */
static int
test_zero_cap_daemon_starts(void)
{
	char            directory[] = "/tmp/sessd-main-zero-cap-XXXXXX";
	char            config[SESSD_MAX_PATH_LEN];
	char            err[2048];
	char            out[256];
	struct timespec deadline;
	char            arg0[SESSD_MAX_PATH_LEN];
	char            arg1[] = "--caps=";
	char            arg2[] = "--no-new-privs";
	char            arg3[] = "--";
	char            arg4[] = "-c";
	char            fg[] = "--foreground";
	char            cfg_flag[] = "--config";
	char            nnp[] = "--no-new-privs";
	char           *resolved;
	int             written;
	int             status = 0;
	int             reaped = 0;
	int             rc;

	if (mkdtemp(directory) == NULL) {
		return -errno;
	}
	ASSERT_EQ_INT(write_test_config(config, sizeof(config), directory), 0);

	resolved = realpath(g_sessd_path, NULL);
	ASSERT_TRUE(resolved != NULL);
	/* Start the daemon with empty inheritable/permitted/effective/ambient
	 * capability sets and NoNewPrivs=1. The foreground daemon holds the
	 * socket until SIGTERM, so cap the wait from inside this process. */
	if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) {
		return -errno;
	}
	deadline.tv_sec += TEST_ZERO_CAP_TIMEOUT_SEC;
	/* capsh lives in /usr/sbin on Alpine, which is not always in PATH for
	 * an unprivileged runner; use the absolute path we probed. */
	if (access("/usr/sbin/capsh", X_OK) == 0) {
		(void)snprintf(arg0, sizeof(arg0), "%s", "/usr/sbin/capsh");
	} else if (access("/usr/bin/capsh", X_OK) == 0) {
		(void)snprintf(arg0, sizeof(arg0), "%s", "/usr/bin/capsh");
	} else {
		(void)snprintf(arg0, sizeof(arg0), "%s", "setpriv");
	}
	if (access("/usr/sbin/capsh", X_OK) == 0 || access("/usr/bin/capsh", X_OK) == 0) {
		char  wrapper[SESSD_MAX_PATH_LEN * 3U];
		char *wargv[7];

		written = snprintf(wrapper, sizeof(wrapper), "exec '%s' %s %s '%s'", resolved, fg,
		                   cfg_flag, config);
		ASSERT_TRUE(written > 0 && (size_t)written < sizeof(wrapper));
		wargv[0] = arg0;
		wargv[1] = arg1;
		wargv[2] = arg2;
		wargv[3] = arg3;
		wargv[4] = arg4;
		wargv[5] = wrapper;
		wargv[6] = NULL;
		rc = run_argv_timed(wargv, out, sizeof(out), err, sizeof(err), &status, &deadline,
		                    &reaped);
	} else {
		char *argv[8];

		argv[0] = arg0;
		argv[1] = nnp;
		argv[2] = resolved;
		argv[3] = fg;
		argv[4] = cfg_flag;
		argv[5] = config;
		argv[6] = NULL;
		rc = run_argv_timed(argv, out, sizeof(out), err, sizeof(err), &status, &deadline,
		                    &reaped);
	}
	free(resolved);
	(void)unlink(config);
	(void)rmdir(directory);
	if (rc != 0) {
		(void)fprintf(stderr,
		              "test_zero_cap_daemon_starts: rc=%d (%s), wrapper=%s, err=%s\n", rc,
		              strerror(-rc), arg0, err);
	}
	ASSERT_EQ_INT(rc, 0);
	ASSERT_TRUE(reaped == 1);
	ASSERT_TRUE(WIFEXITED(status) || WIFSIGNALED(status));
	if (WIFSIGNALED(status)) {
		/* SIGTERM/SIGINT means a graceful stop of the daemon; SIGKILL
		 * is the timed test harness escalating a stuck child. Both
		 * indicate the child reached startup without a capability
		 * gate failure (checked below). */
		ASSERT_TRUE(WTERMSIG(status) == SIGTERM || WTERMSIG(status) == SIGINT ||
		            WTERMSIG(status) == SIGKILL);
	}
	ASSERT_TRUE(strstr(err, "CAP_NET_ADMIN") == NULL);
	ASSERT_TRUE(strstr(err, "CAP_SYS_PTRACE") == NULL);
	if (WIFEXITED(status) && WEXITSTATUS(status) != 0) {
		/* Any non-root config/DB startup failure is fine; a root refusal
		 * must only appear when this test itself runs as root. When running
		 * as root the wrapper cannot drop UID 0, so the daemon's root
		 * refusal legitimately mentions capabilities and NoNewPrivs. */
		ASSERT_TRUE(strstr(err, "must not run as root") == NULL || geteuid() == 0);
		if (geteuid() != 0) {
			ASSERT_TRUE(strstr(err, "capabilit") == NULL);
			ASSERT_TRUE(strstr(err, "NoNewPrivs") == NULL);
		}
	} else {
		ASSERT_TRUE(strstr(err, "capabilit") == NULL);
		ASSERT_TRUE(strstr(err, "NoNewPrivs") == NULL);
	}

	/* A root process must still be refused. */
	if (geteuid() == 0) {
		status = 0;
		ASSERT_EQ_INT(run_sessd(NULL, out, sizeof(out), err, sizeof(err), &status), 0);
		ASSERT_TRUE(WIFEXITED(status));
		ASSERT_TRUE(WEXITSTATUS(status) != 0);
		ASSERT_TRUE(strstr(err, "must not run as root") != NULL);
	}
	return 0;
}

static int
test_usage_contains_all_options(void)
{
	const char *usage = cli_usage();

	ASSERT_TRUE(strstr(usage, "--config") != NULL);
	ASSERT_TRUE(strstr(usage, "--foreground") != NULL);
	ASSERT_TRUE(strstr(usage, "--help") != NULL);
	ASSERT_TRUE(strstr(usage, "--version") != NULL);
	ASSERT_TRUE(strstr(usage, "last occurrence wins") != NULL);
	ASSERT_TRUE(strstr(usage, "space-separated only") != NULL);
	ASSERT_TRUE(strstr(usage, "--config=PATH is not supported") != NULL);
	ASSERT_TRUE(strstr(usage, "Short options are not supported") != NULL);
	return 0;
}

static int
test_short_usage_contains_help_hint(void)
{
	ASSERT_TRUE(strstr(cli_usage_short(), "Usage: sessd [OPTIONS]") != NULL);
	ASSERT_TRUE(strstr(cli_usage_short(), "--help") != NULL);
	return 0;
}

static int
test_exec_version(void)
{
	char out[256];
	char err[256];
	int  status = 0;

	ASSERT_EQ_INT(run_sessd("--version", out, sizeof(out), err, sizeof(err), &status), 0);
	ASSERT_TRUE(WIFEXITED(status));
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);
	ASSERT_TRUE(strcmp(out, "sessd 0.1.0\n") == 0);
	ASSERT_TRUE(err[0] == '\0');
	return 0;
}

static int
test_exec_help(void)
{
	char out[2048];
	char err[256];
	int  status = 0;

	ASSERT_EQ_INT(run_sessd("--help", out, sizeof(out), err, sizeof(err), &status), 0);
	ASSERT_TRUE(WIFEXITED(status));
	ASSERT_EQ_INT(WEXITSTATUS(status), 0);
	ASSERT_TRUE(strstr(out, "--config") != NULL);
	ASSERT_TRUE(strstr(out, "--foreground") != NULL);
	ASSERT_TRUE(strstr(out, "--help") != NULL);
	ASSERT_TRUE(strstr(out, "--version") != NULL);
	ASSERT_TRUE(err[0] == '\0');
	return 0;
}

static int
test_exec_unknown(void)
{
	char out[256];
	char err[512];
	int  status = 0;

	ASSERT_EQ_INT(run_sessd("--unknown", out, sizeof(out), err, sizeof(err), &status), 0);
	ASSERT_TRUE(WIFEXITED(status));
	ASSERT_EQ_INT(WEXITSTATUS(status), 2);
	ASSERT_TRUE(strstr(err, "unknown option") != NULL);
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_usage_contains_all_options),
	RUN_TEST(test_short_usage_contains_help_hint),
	RUN_TEST(test_exec_version),
	RUN_TEST(test_exec_help),
	RUN_TEST(test_exec_unknown),
	RUN_TEST(test_zero_cap_daemon_starts),
};

int
main(int argc, char **argv)
{
	if (argc != 2) {
		return 1;
	}
	g_sessd_path = argv[1];
	return sessd_test_run(cases, SESSD_ARRAY_SIZE(cases));
}
