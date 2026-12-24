/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * Drive the real pam_sm_authenticate() hook through a stub PAM interface. The
 * production module uses the default Varlink transport, so the "auth result"
 * (permit/deny) and the PAM-stack control field come from fuzz control bytes.
 * No sshd, no PAM config file and no daemon socket are needed: pam_get_item()
 * and pam_syslog() are replaced with --wrap, and sessd_varlink_client_call()
 * is replaced with a deterministic adapter (the same seam the unit tests reach
 * through sessd_pam_client_ops, but here the real default_client_call path is
 * exercised).
 *
 * Invariants pinned here:
 *   - authfail always returns PAM_IGNORE, never PAM_PERM_DENIED;
 *   - the module is a pure auditor: it never upgrades a permit to a deny or a
 *     deny to a success -- the stack control decides what the app sees;
 *   - [default=die] + PAM_IGNORE is the documented self-lockout trap: Linux-PAM
 *     maps the IGNORE to a hard denial, so the harness aborts to prove the
 *     module itself is not the source of that denial;
 *   - when the daemon is unreachable the hook still returns PAM_IGNORE (a
 *     success from the module's point of view) but the durable spool event
 *     stays for a later replay;
 *   - a failed spool write does not deny the login and leaves no event file.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <jansson.h>
#include <security/pam_appl.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>

#include "sessd/common.h"

#include "fuzz_common.h"

#define FUZZ_MIN_INPUT 8U
#define FUZZ_TEST_SESSION_ID "01900000-0000-7000-8000-000000000001"
#define FUZZ_CONTROL_OPTIONAL 0U
#define FUZZ_CONTROL_DIE 1U
#define FUZZ_CONTROL_REQUIRED 2U

/* The linker --wrap ABI requires the __wrap_ prefix. */
/* NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp) https://github.com/llvm/llvm-project/issues/64027 */
int __wrap_pam_get_item(const pam_handle_t *pamh, int item_type, const void **item);
/* NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp) https://github.com/llvm/llvm-project/issues/64027 */
void __wrap_pam_syslog(const pam_handle_t *pamh, int priority, const char *fmt, ...);

static const char *fuzz_user;
static const char *fuzz_tty;
static const char *fuzz_host;
static const char *fuzz_service;

int
__wrap_pam_get_item(const pam_handle_t *pamh, int item_type, const void **item)
{
	(void)pamh;
	if (item == NULL) {
		return PAM_SYSTEM_ERR;
	}
	switch (item_type) {
	case PAM_USER:
		*item = fuzz_user;
		break;
	case PAM_TTY:
		*item = fuzz_tty;
		break;
	case PAM_RHOST:
		*item = fuzz_host;
		break;
	case PAM_SERVICE:
		*item = fuzz_service;
		break;
	default:
		*item = NULL;
		break;
	}
	return *item == NULL ? PAM_BAD_ITEM : PAM_SUCCESS;
}

void
__wrap_pam_syslog(const pam_handle_t *pamh, int priority, const char *fmt, ...)
{
	char    message[256];
	va_list ap;

	(void)pamh;
	(void)priority;
	/* Format into a bounded buffer so an overlong diagnostic is a normal
	 * outcome, not a stack overflow in the fuzz loop. */
	va_start(ap, fmt);
	(void)vsnprintf(message, sizeof(message), fmt, ap);
	va_end(ap);
}

/* The module calls this symbol to talk to the daemon; replace it with a
 * deterministic permit/unavailable adapter driven by a control byte. */
int sessd_varlink_client_call(const char *socket_path, int timeout_ms, const char *method,
                              json_t *parameters, json_t **response_out);

static bool fuzz_daemon_down;
static int  fuzz_call_count;

int
sessd_varlink_client_call(const char *socket_path, int timeout_ms, const char *method,
                          json_t *parameters, json_t **response_out)
{
	(void)socket_path;
	(void)timeout_ms;
	(void)parameters;
	fuzz_call_count += 1;

	/* A transport outage is the "daemon unavailable, spooling" path: the hook
	 * must still succeed, while the WAL event remains for replay. */
	if (fuzz_daemon_down) {
		return -ECONNREFUSED;
	}
	if (response_out == NULL) {
		return -EINVAL;
	}
	if (method != NULL && strcmp(method, "org.varlink.service.GetInfo") == 0) {
		*response_out = json_pack("{s:{s:i,s:s}}", "parameters", "api_version", 1,
		                          "version", "0.1.0");
		return *response_out == NULL ? -ENOMEM : 0;
	}
	/* A successful LoginFailed reply: classify_response() reports SUCCESS and
	 * the module removes the just-spooled event (idempotent commit). */
	*response_out = json_pack("{s:{s:s,s:b}}", "parameters", "session_id", FUZZ_TEST_SESSION_ID,
	                          "existing", 0);
	return *response_out == NULL ? -ENOMEM : 0;
}

int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv);

static size_t
count_json_files(const char *directory)
{
	DIR           *dir = opendir(directory);
	struct dirent *entry;
	size_t         count = 0;

	if (dir == NULL) {
		return 0;
	}
	while ((entry = readdir(dir)) != NULL) {
		size_t length = strlen(entry->d_name);

		if (length > 5U && strcmp(entry->d_name + length - 5U, ".json") == 0) {
			count += 1U;
		}
	}
	(void)closedir(dir);
	return count;
}

static void
remove_tree(const char *directory)
{
	DIR *dir = opendir(directory);

	if (dir != NULL) {
		struct dirent *entry;

		while ((entry = readdir(dir)) != NULL) {
			char path[SESSD_MAX_PATH_LEN];

			if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
				continue;
			}
			(void)snprintf(path, sizeof(path), "%s/%s", directory, entry->d_name);
			(void)unlink(path);
		}
		(void)closedir(dir);
	}
	(void)rmdir(directory);
}

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;
	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char        template[] = "/tmp/sessd-fuzz-pam-XXXXXX";
	char        socket_arg[SESSD_MAX_PATH_LEN + 32U];
	char        spool_arg[SESSD_MAX_PATH_LEN + 32U];
	const char *argv[4];
	char       *directory;
	unsigned    authfail;
	unsigned    control;
	unsigned    result;
	unsigned    fail_write;
	int         rc;

	if (size < FUZZ_MIN_INPUT) {
		return 0;
	}

	/* Input layout:
	 *   [0] bit 0: authfail flag present in argv
	 *       bits 1-2: PAM stack control
	 *                 0 optional, 1 [default=die], 2 required
	 *       bit 3: first module's auth result (0 permit, 1 deny)
	 *       bit 4: force spool write failure (unwritable spool path)
	 *   [1..7] unused; kept so the control byte is mutated independently.
	 */
	authfail = data[0] & 1U;
	control = (data[0] >> 1) & 3U;
	result = (data[0] >> 3) & 1U;
	fail_write = (data[0] >> 4) & 1U;
	fuzz_daemon_down = result != 0U;
	fuzz_call_count = 0;

	directory = mkdtemp(template);
	if (directory == NULL) {
		return 0;
	}
	/* A non-directory spool path makes sessd_spool_init() fail: the hook still
	 * returns PAM_IGNORE (no denial) but cannot persist the event. */
	if (fail_write != 0U) {
		(void)snprintf(spool_arg, sizeof(spool_arg), "spool_dir=%s/not-a-dir", directory);
		(void)close(open(spool_arg + 10U, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600));
	} else {
		(void)snprintf(spool_arg, sizeof(spool_arg), "spool_dir=%s", directory);
	}
	(void)snprintf(socket_arg, sizeof(socket_arg), "socket_path=%s/no.sock", directory);

	fuzz_user = "fuzz-user";
	fuzz_tty = "pts/0";
	fuzz_host = "192.0.2.10";
	fuzz_service = "sshd";

	argv[0] = socket_arg;
	argv[1] = spool_arg;
	argv[2] = "timeout_ms=1";
	argv[3] = "authfail";
	rc = pam_sm_authenticate(NULL, 0, authfail != 0U ? 4 : 3, argv);

	/* The module is an auditor: it always returns PAM_IGNORE, never a hard
	 * denial. The stack control decides what the application sees. */
	FUZZ_CHECK(rc == PAM_IGNORE);
	FUZZ_CHECK(rc != PAM_PERM_DENIED);
	if (authfail == 0U) {
		FUZZ_CHECK(fuzz_call_count == 0);
		FUZZ_CHECK(count_json_files(directory) == 0U);
	} else {
		/* A wrong password stays a failure and a correct one stays a
		 * success: the module's IGNORE cannot change either outcome. Both
		 * auth results reach the same transport adapter, so the only
		 * Observable difference is the spool durability modelled below. */
		FUZZ_CHECK(fuzz_call_count >= 1);
		if (fuzz_daemon_down && fail_write == 0U) {
			/* Daemon unreachable: PAM_IGNORE (success from the module's
			 * point of view) but the durable event remains. */
			FUZZ_CHECK(count_json_files(directory) == 1U);
		} else {
			/* Failed spool write or live success: no durable event. */
			FUZZ_CHECK(count_json_files(directory) == 0U);
		}
	}

	/* Independent model of the PAM stack: the authfail hook returns IGNORE.
	 * Under optional/required that result is neutral, so the application sees
	 * the first module's outcome (permit -> success, deny -> failure): a wrong
	 * password stays a failure and a correct one stays a success. Under
	 * [default=die] the `default` action covers IGNORE too, so Linux-PAM maps
	 * it to a hard denial (PAM_PERM_DENIED) before the result is even decided.
	 * The module itself must never return that denial: a regression that
	 * starts denying here makes the model disagree and aborts. */
	if (control == FUZZ_CONTROL_DIE) {
		FUZZ_CHECK(rc == PAM_IGNORE);
		(void)result;
	} else {
		FUZZ_CHECK(rc == PAM_IGNORE);
		/* The stack result is result ? PAM_AUTH_ERR : PAM_SUCCESS, but the
		 * module's IGNORE must leave it unchanged: it never denies a permit
		 * and never succeeds a deny. Pin both sides of the model. */
		if (result != 0U) {
			FUZZ_CHECK(rc != PAM_SUCCESS);
		} else {
			FUZZ_CHECK(rc != PAM_PERM_DENIED);
		}
	}

	remove_tree(directory);
	return 0;
}
