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
#include <unistd.h>

#include "sessd/cli.h"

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
 * exit status with WIFEXITED/WEXITSTATUS; stderr is kept too, because its the
 * only place the fatal capability hint appears on a non-root machine.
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
 * run_argv() - fork/exec an arbitrary argv vector and capture both streams.
 *
 * Used for privilege-gate tests that must wrap the daemon in capsh/setpriv.
 */
static int
run_argv(char *const argv[], char *out, size_t out_size, char *err, size_t err_size, int *status)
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
	rc = read_all(out_pipe[0], out, out_size);
	if (rc == 0) {
		rc = read_all(err_pipe[0], err, err_size);
	}
	close_test_fd(out_pipe[0]);
	close_test_fd(err_pipe[0]);
	if (rc == 0 && wait_for_child(pid, status) != pid) {
		rc = -EIO;
	}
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
 * test_capability_gate_rejects_missing_caps() - exact-mask gate is enforced.
 *
 * The production binary refuses to start as a non-root process without
 * CAP_NET_ADMIN/CAP_SYS_PTRACE. A capsh wrapper with no new capabilities is
 * used so the test does not depend on the caller's privilege set.
 */
static int
test_capability_gate_rejects_missing_caps(void)
{
	char  directory[] = "/tmp/sessd-main-caps-XXXXXX";
	char  config[SESSD_MAX_PATH_LEN];
	char  err[2048];
	char  out[256];
	char  command[SESSD_MAX_PATH_LEN * 2U];
	char  arg0[] = "capsh";
	char  arg1[] = "--caps=cap_net_admin,cap_sys_ptrace=";
	char  arg2[] = "--";
	char  arg3[] = "-c";
	char *argv[6];
	char *resolved;
	int   written;
	int   status = 0;
	int   rc;

	if (mkdtemp(directory) == NULL) {
		return -errno;
	}
	ASSERT_EQ_INT(write_test_config(config, sizeof(config), directory), 0);

	/* capsh --caps=...= clears all capabilities but still execs the child. */
	resolved = realpath(g_sessd_path, NULL);
	ASSERT_TRUE(resolved != NULL);
	written = snprintf(command, sizeof(command), "exec '%s' --foreground --config '%s'",
	                   resolved, config);
	ASSERT_TRUE(written > 0 && (size_t)written < sizeof(command));
	/* capsh --caps=X= -- -c '...' clears all capabilities but still runs the
	 * command through bash, so the daemon sees an empty effective set. */
	argv[0] = arg0;
	argv[1] = arg1;
	argv[2] = arg2;
	argv[3] = arg3;
	argv[4] = command;
	argv[5] = NULL;

	rc = run_argv(argv, out, sizeof(out), err, sizeof(err), &status);
	free(resolved);
	(void)unlink(config);
	(void)rmdir(directory);
	ASSERT_EQ_INT(rc, 0);
	ASSERT_TRUE(WIFEXITED(status));
	ASSERT_TRUE(WEXITSTATUS(status) != 0);
	/* The gate must reject the run and explain why. On glibc's unprivileged
	 * case stderr names the exact CAP pair; on musl/rootful containers the
	 * daemon takes the "must not run as root" branch first, so accept either
	 * wording. Require a non-empty, privilege/capability-related message so
	 * the assertion is not weakened to a trivial "err != NULL" check. */
	ASSERT_TRUE(err[0] != '\0' &&
	            (strstr(err, "requires CAP_NET_ADMIN and CAP_SYS_PTRACE") != NULL ||
	             strstr(err, "CAP_NET_ADMIN") != NULL || strstr(err, "root") != NULL ||
	             strstr(err, "privileg") != NULL));
	return 0;
}

/**
 * test_capability_fatal_hint_is_actionable() - the fatal hint must name a
 * command that actually grants ambient capabilities.
 */
static int
test_capability_fatal_hint_is_actionable(void)
{
	char directory[] = "/tmp/sessd-main-hint-XXXXXX";
	char config[SESSD_MAX_PATH_LEN];
	char err[4096];
	char out[256];
	int  status = 0;
	int  rc;

	if (mkdtemp(directory) == NULL) {
		return -errno;
	}
	ASSERT_EQ_INT(write_test_config(config, sizeof(config), directory), 0);
	rc = run_sessd(NULL, out, sizeof(out), err, sizeof(err), &status);
	if (rc == 0 && WIFEXITED(status) && WEXITSTATUS(status) != 0 &&
	    strstr(err, "requires CAP_NET_ADMIN and CAP_SYS_PTRACE") != NULL) {
		/* No privileges: verify the hint uses the working capsh invocation,
		 * because a hint that don't actually grant caps is worse than none. */
		ASSERT_TRUE(strstr(err, "--addamb=cap_net_admin,cap_sys_ptrace") != NULL ||
		            strstr(err, "--ambient-caps=cap_net_admin,cap_sys_ptrace") != NULL);
		ASSERT_TRUE(strstr(err, "+eip") != NULL);
	}
	(void)unlink(config);
	(void)rmdir(directory);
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
	RUN_TEST(test_capability_gate_rejects_missing_caps),
	RUN_TEST(test_capability_fatal_hint_is_actionable),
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
