/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include <security/pam_appl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int
conversation(int count, const struct pam_message **messages, struct pam_response **responses,
             void *data)
{
	const char          *password = data;
	struct pam_response *replies;

	if (password == NULL) {
		return PAM_CONV_ERR;
	}
	replies = calloc((size_t)count, sizeof(*replies));
	if (replies == NULL) {
		return PAM_BUF_ERR;
	}
	for (int index = 0; index < count; ++index) {
		if (messages[index]->msg_style == PAM_PROMPT_ECHO_OFF ||
		    messages[index]->msg_style == PAM_PROMPT_ECHO_ON) {
			/* PAM takes ownership of resp and frees it in pam_end, so
			 * every prompt needs its own copy, not a borrowed pointer. */
			replies[index].resp = strdup(password);
			if (replies[index].resp == NULL) {
				for (int previous = 0; previous < index; ++previous) {
					free(replies[previous].resp);
				}
				free(replies);
				return PAM_BUF_ERR;
			}
		}
	}
	*responses = replies;
	return PAM_SUCCESS;
}

int
main(int argc, char **argv)
{
	struct pam_conv conv = { .conv = conversation, .appdata_ptr = NULL };
	pam_handle_t   *pamh = NULL;
	int             rc;

	if (argc == 5 && strcmp(argv[1], "auth") == 0) {
		const char *confdir = getenv("PAM_CONFDIR");

		conv.appdata_ptr = (void *)argv[4];
		if (confdir != NULL) {
			rc = pam_start_confdir(argv[2], argv[3], &conv, confdir, &pamh);
		} else {
			rc = pam_start(argv[2], argv[3], &conv, &pamh);
		}
		if (rc != PAM_SUCCESS) {
			return 3;
		}
		(void)pam_set_item(pamh, PAM_TTY, "tty-test");
		rc = pam_authenticate(pamh, 0);
		if (rc != PAM_SUCCESS) {
			(void)fprintf(stderr, "pam-harness: auth failed rc=%d user=%s\n", rc,
			              argv[3]);
		}
		(void)pam_end(pamh, rc);
		return rc == PAM_SUCCESS ? 0 : 1;
	}
	if (argc == 4 && strcmp(argv[1], "hold") == 0) {
		const char *confdir = getenv("PAM_CONFDIR");
		const char *deadline = getenv("PAM_HARNESS_HOLD_SECONDS");

		if (confdir != NULL) {
			rc = pam_start_confdir(argv[2], argv[3], &conv, confdir, &pamh);
		} else {
			rc = pam_start(argv[2], argv[3], &conv, &pamh);
		}
		if (rc != PAM_SUCCESS) {
			return 3;
		}
		(void)pam_set_item(pamh, PAM_TTY, "tty-hold");
		rc = pam_open_session(pamh, 0);
		if (rc != PAM_SUCCESS) {
			(void)pam_end(pamh, rc);
			return 4;
		}
		/* Fail-closed internal timeout for the hold mode: avoids relying on
		 * an external timeout(1) utility (some images ship a Rust wrapper
		 * that cannot exec under AppArmor). */
		if (deadline != NULL && deadline[0] != '\0') {
			long seconds = strtol(deadline, NULL, 10);

			if (seconds > 0) {
				(void)alarm((unsigned int)seconds);
			}
		}
		{
			/* Signal readiness on stderr with a plain write: the caller
			 * wait for this line before killing the session, and stdio
			 * buffering could hide it until the process is gone. */
			static const char ready[] = "pam-harness: holding session\n";
			ssize_t           ignored = write(STDERR_FILENO, ready, sizeof(ready) - 1U);

			(void)ignored;
		}
		for (;;) {
			(void)pause();
		}
	}
	if (argc != 3) {
		static const char usage[] = "usage: pam-harness SERVICE USER\n"
					    "       pam-harness auth SERVICE USER PASSWORD\n"
					    "       pam-harness hold SERVICE USER\n";
		ssize_t           ignored = write(STDERR_FILENO, usage, sizeof(usage) - 1U);

		(void)ignored;
		return 2;
	}
	{
		const char *confdir = getenv("PAM_CONFDIR");

		if (confdir != NULL) {
			rc = pam_start_confdir(argv[1], argv[2], &conv, confdir, &pamh);
		} else {
			rc = pam_start(argv[1], argv[2], &conv, &pamh);
		}
	}
	if (rc != PAM_SUCCESS) {
		return 3;
	}
	(void)pam_set_item(pamh, PAM_TTY, "tty-test");
	rc = pam_open_session(pamh, 0);
	if (rc != PAM_SUCCESS) {
		(void)pam_end(pamh, rc);
		return 4;
	}
	sleep(1);
	rc = pam_close_session(pamh, 0);
	(void)pam_end(pamh, rc);
	return rc == PAM_SUCCESS ? 0 : 5;
}
