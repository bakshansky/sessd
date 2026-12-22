/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <dirent.h>
#include <errno.h>
#include <security/pam_appl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *pam_module_path;

static int
conversation(int count, const struct pam_message **messages, struct pam_response **responses,
             void *data)
{
	(void)count;
	(void)messages;
	(void)responses;
	(void)data;
	return PAM_CONV_ERR;
}

static int
join_path(char *out, size_t size, const char *directory, const char *name)
{
	int written;

	written = snprintf(out, size, "%s/%s", directory, name);
	return written < 0 || (size_t)written >= size ? -1 : 0;
}

static int
write_service(const char *directory, const char *first_module)
{
	char  path[SESSD_MAX_PATH_LEN];
	FILE *file;
	int   result = 0;

	if (join_path(path, sizeof(path), directory, "sshd") != 0) {
		return -1;
	}
	file = fopen(path, "w");
	if (file == NULL) {
		return -1;
	}
	if (fprintf(file, "auth [success=done default=ignore] %s\n", first_module) < 0 ||
	    fprintf(file,
	            "auth [default=die] %s authfail socket_path=%s/no.sock "
	            "spool_dir=%s/spool timeout_ms=100\n",
	            pam_module_path, directory, directory) < 0) {
		result = -1;
	}
	if (fclose(file) != 0) {
		result = -1;
	}
	return result;
}

static int
count_spool(const char *directory)
{
	char           path[SESSD_MAX_PATH_LEN];
	DIR           *dir;
	struct dirent *entry;
	int            count = 0;

	if (join_path(path, sizeof(path), directory, "spool") != 0) {
		return -1;
	}
	dir = opendir(path);
	if (dir == NULL) {
		return 0;
	}
	while ((entry = readdir(dir)) != NULL) {
		size_t length = strlen(entry->d_name);

		if (length > 5U && strcmp(entry->d_name + length - 5U, ".json") == 0) {
			count += 1;
		}
	}
	(void)closedir(dir);
	return count;
}

static void
remove_directory(const char *directory)
{
	DIR           *dir;
	struct dirent *entry;

	dir = opendir(directory);
	if (dir == NULL) {
		return;
	}
	while ((entry = readdir(dir)) != NULL) {
		char path[SESSD_MAX_PATH_LEN];

		if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
			continue;
		}
		if (join_path(path, sizeof(path), directory, entry->d_name) == 0) {
			(void)unlink(path);
		}
	}
	(void)closedir(dir);
	(void)rmdir(directory);
}

static int
run_auth(const char *directory, const char *first_module, bool expect_success, int expected_spool)
{
	struct pam_conv conv = { .conv = conversation, .appdata_ptr = NULL };
	pam_handle_t   *pamh = NULL;
	int             rc;

	if (write_service(directory, first_module) != 0) {
		return 1;
	}
	rc = pam_start_confdir("sshd", "alice", &conv, directory, &pamh);
	if (rc != PAM_SUCCESS) {
		return 1;
	}
	rc = pam_authenticate(pamh, 0);
	(void)pam_end(pamh, rc);
	if ((rc == PAM_SUCCESS) != expect_success) {
		return 1;
	}
	return count_spool(directory) == expected_spool ? 0 : 1;
}

static int
test_authfail_stack(void)
{
	char  template[] = "/tmp/sessd-pam-stack-XXXXXX";
	char *directory = mkdtemp(template);
	char  spool[SESSD_MAX_PATH_LEN];
	int   rc;

	if (directory == NULL) {
		return 1;
	}
	if (join_path(spool, sizeof(spool), directory, "spool") != 0 || mkdir(spool, 0700) != 0) {
		return 1;
	}
	rc = run_auth(directory, "pam_permit.so", true, 0);
	/* pam_permit must let the first stack entry succeed with no spooled event. */
	ASSERT_EQ_INT(rc, 0);
	if (rc == 0) {
		rc = run_auth(directory, "pam_deny.so", false, 1);
	}
	/* pam_deny must be overridden by the authfail module: auth fails and
	 * exactly one event lands in the spool. */
	ASSERT_EQ_INT(rc, 0);
	remove_directory(spool);
	remove_directory(directory);
	return rc;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_authfail_stack),
};

int
main(int argc, char **argv)
{
	if (argc != 2) {
		return 1;
	}
	pam_module_path = argv[1];
	return sessd_test_run(cases, SESSD_ARRAY_SIZE(cases));
}
